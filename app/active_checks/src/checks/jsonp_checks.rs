//! JSONP (WebProbe's own; Burp has no issue type for it, so it runs only
//! with WebProbe extra checks on).
//!
//! An endpoint that answers JSON and wraps it in a function of the caller's
//! choosing can be read by any site with a `<script>` element, past the
//! same-origin policy. It matters where the answer depends on the user's
//! cookies.

use super::*;

pub const JSONP_ISSUE: &str = "JSONP callback accepted";

const PARAMETER: &str = "callback";

/// The GET request `raw` with the query parameter `callback` set to `name`.
fn with_callback(raw: &str, name: &str) -> Option<String> {
    let (line, rest) = raw.split_once("\r\n")?;
    let mut words = line.split(' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if method != "GET" {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut pairs: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty() && p.split('=').next() != Some(PARAMETER))
        .collect();
    let added = format!("{PARAMETER}={name}");
    pairs.push(&added);
    Some(format!(
        "{method} {path}?{} {version}\r\n{rest}",
        pairs.join("&")
    ))
}

/// The content type and body of a response with status 200.
fn ok_answer(resp: &[u8]) -> Option<(String, String)> {
    let parts = util::parse_http(resp);
    if parts.status != "200" {
        return None;
    }
    let head = String::from_utf8_lossy(&resp[..parts.head_len.min(resp.len())]);
    let content_type = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-type")
                .then(|| value.trim().to_ascii_lowercase())
        })
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).into_owned();
    Some((content_type, body))
}

/// The data `body` hands to the function `name`, if it is a call of it:
/// plain, or behind the guard some frameworks write first.
fn wrapped<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = body.trim_start();
    rest = rest.strip_prefix("/**/").unwrap_or(rest).trim_start();
    let guard = format!("typeof {name} === 'function' && ");
    rest = rest.strip_prefix(&guard).unwrap_or(rest);
    rest.strip_prefix(name)?
        .strip_prefix('(')?
        .trim_end()
        .trim_end_matches(';')
        .strip_suffix(')')
}

pub struct JsonpCallback;

impl RequestCheck for JsonpCallback {
    fn id(&self) -> &'static str {
        "active.jsonp-callback"
    }
    fn issue(&self) -> &'static str {
        JSONP_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !crate::scan_config::run_extra_checks(&cx.shared)
        {
            return;
        }
        // Only an endpoint that answers JSON by itself is asked.
        let Some((content_type, _)) = cx.baseline.resp.as_deref().and_then(ok_answer) else {
            return;
        };
        if !content_type.contains("json") {
            return;
        }
        let name = format!("wp{}", util::rnd_id(8));
        let Some(request) = with_callback(&cx.req, &name) else {
            return;
        };
        let Some(resp) = cx.send(request.as_bytes()) else {
            return;
        };
        let Some((content_type, body)) = ok_answer(&resp) else {
            return;
        };
        // A browser runs it only as a script.
        let Some(data) = wrapped(&body, &name).filter(|_| !content_type.contains("json")) else {
            return;
        };
        // With a cookie: is the data this user's, or anybody's?
        let head = request.split("\r\n\r\n").next().unwrap_or_default();
        let has_cookie = |line: &str| line.to_ascii_lowercase().starts_with("cookie:");
        let mut private = false;
        if head.split("\r\n").any(has_cookie) {
            let kept: Vec<&str> = head.split("\r\n").filter(|l| !has_cookie(l)).collect();
            let anonymous = format!("{}\r\n\r\n", kept.join("\r\n"));
            private = cx.send(anonymous.as_bytes()).is_some_and(|other| {
                ok_answer(&other)
                    .and_then(|(_, body)| wrapped(&body, &name).map(str::to_string))
                    .as_deref()
                    != Some(data)
            });
        }
        let detail = format!(
            "The response to the request with <b>{PARAMETER}={name}</b> is a call of that function with the endpoint's data, so another site can read it with a script element.{}",
            if private {
                " The data differs without the request's cookies: a site the user visits can read it as that user, wherever the browser sends the cookies with a cross-site script."
            } else {
                " The answer did not depend on a cookie, so what is exposed is what anybody can ask for."
            }
        );
        let severity = if private { "medium" } else { "info" };
        let mut issue = mk(severity, self.issue(), &cx.entry, detail)
            .with_evidence(vec![ScanEvidence::new(request.as_bytes(), Some(&resp))]);
        issue.confidence = "Firm".into();
        cx.report(vec![issue]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callback_is_added_to_a_get_and_replaces_one_already_there() {
        let line = |raw: &str| {
            with_callback(raw, "f").map(|r| r.split("\r\n").next().unwrap().to_string())
        };
        assert_eq!(
            line("GET /a HTTP/1.1\r\nHost: t\r\n\r\n").as_deref(),
            Some("GET /a?callback=f HTTP/1.1")
        );
        assert_eq!(
            line("GET /a?x=1&callback=old HTTP/1.1\r\nHost: t\r\n\r\n").as_deref(),
            Some("GET /a?x=1&callback=f HTTP/1.1")
        );
        assert_eq!(line("POST /a HTTP/1.1\r\nHost: t\r\n\r\n"), None);
    }

    #[test]
    fn only_a_call_of_the_callback_counts() {
        assert_eq!(wrapped("f({\"a\":1});", "f"), Some("{\"a\":1}"));
        assert_eq!(
            wrapped("/**/ typeof f === 'function' && f([1]);", "f"),
            Some("[1]")
        );
        // The name shown in the data, or another function, is no call of it.
        assert_eq!(wrapped("{\"callback\":\"f\"}", "f"), None);
        assert_eq!(wrapped("fx({})", "f"), None);
    }
}
