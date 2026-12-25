//! Editing a saved request as text: its URL with the query on it, and the
//! whole request as bytes.
//!
//! The Raw view is a template: `{{variables}}` stay as written, except in
//! the URL's origin, which has to be real for there to be a message at all.
//! What is typed there is compared with what was shown, so that only what
//! changed is taken over; the rest of the structured request (disabled rows,
//! descriptions, body mode, `{{base}}` in the URL) stays as it was.

use webprobe_support::util;

use super::raw::{split_query, url_parts};
use super::{ApiClientError, Auth, Param, ReadFile, SavedRequest};
use crate::api_workbench::{Vars, resolve};

/// Stands in for an origin whose variables nothing answers.
const NO_ORIGIN: &str = "https://unresolved.invalid";

/// The URL with its enabled query parameters, as a URL field shows it.
pub fn full_url(r: &SavedRequest) -> String {
    let (main, fragment) = match r.url.find('#') {
        Some(i) => r.url.split_at(i),
        None => (r.url.as_str(), ""),
    };
    let query: Vec<String> = r
        .params
        .iter()
        .filter(|p| p.enabled)
        .map(|p| {
            if p.no_value {
                p.name.clone()
            } else {
                format!("{}={}", p.name, p.value)
            }
        })
        .collect();
    if query.is_empty() {
        format!("{main}{fragment}")
    } else {
        format!("{main}?{}{fragment}", query.join("&"))
    }
}

/// Take over a URL typed with its query: the query becomes the parameters.
/// Disabled parameters are not in the field, so they are kept, and a
/// parameter keeps its description.
pub fn set_url(r: &mut SavedRequest, typed: &str) {
    let (url, mut params) = split_query(typed);
    for p in &mut params {
        if let Some(old) = r.params.iter().find(|o| o.enabled && o.name == p.name) {
            p.description.clone_from(&old.description);
        }
    }
    params.extend(r.params.iter().filter(|p| !p.enabled).cloned());
    r.url = url;
    r.params = params;
}

/// The names between `{{` and `}}` in `text`.
pub fn variable_names(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        let Some(j) = after.find("}}") else { break };
        let name = after[..j].trim();
        if !name.is_empty() && !name.contains('{') && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
        rest = &after[j + 2..];
    }
    out
}

/// The URL's origin as written, and what it stands for under `vars`.
fn origin(url: &str, vars: &Vars) -> (String, String) {
    let (_, _, rest) = url_parts(url);
    let written = url[..url.len() - rest.len()].to_string();
    let mut real = resolve(&written, vars);
    if real.contains('{') || real.is_empty() {
        real = NO_ORIGIN.to_string();
    } else if !real.contains("://") {
        real = format!("http://{real}");
    }
    (written, real)
}

/// The request as the Raw view shows it. The request's auth is left out: it
/// is added when the request is sent.
pub fn raw_template(
    r: &SavedRequest,
    vars: &Vars,
    read_file: ReadFile<'_>,
) -> Result<Vec<u8>, ApiClientError> {
    if r.method.is_empty() {
        return Ok(r.raw.clone().unwrap_or_default());
    }
    let (written, real) = origin(&r.url, vars);
    let mut shown = r.clone();
    shown.url = format!("{real}{}", &r.url[written.len()..]);
    shown.auth = Auth::None;
    // Every name answers with itself, the built-in ones included.
    let mut same = Vars::default();
    let text = serde_json::to_string(r).unwrap_or_default();
    for name in variable_names(&text) {
        same.set(&name, &format!("{{{{{name}}}}}"));
    }
    shown
        .to_raw_with(&same, &Auth::None, read_file)
        // GraphQL variables such as {"n": {{n}}} are only JSON once resolved.
        .or_else(|_| shown.to_raw_with(vars, &Auth::None, read_file))
}

/// Line endings of the head as HTTP writes them: an editor's Enter types a
/// bare line feed. The body is left as typed.
pub(super) fn crlf_head(typed: &str) -> String {
    let mut out = String::with_capacity(typed.len() + 8);
    let mut rest = typed;
    while let Some(i) = rest.find('\n') {
        let line = rest[..i].strip_suffix('\r').unwrap_or(&rest[..i]);
        out.push_str(line);
        out.push_str("\r\n");
        rest = &rest[i + 1..];
        if line.is_empty() {
            break;
        }
    }
    out.push_str(rest);
    out
}

/// A `Content-Length` that says something else than the body does.
pub(super) fn wrong_length(raw: &[u8]) -> bool {
    let parts = util::parse_http(raw);
    util::get_header(&parts.headers, "content-length").is_some_and(|v| {
        v.trim().parse::<usize>().ok() != Some(raw.len().saturating_sub(parts.head_len))
    })
}

/// `base` with what was typed in its Raw view. Text that does not parse as a
/// request leaves it raw, to be sent as typed.
pub fn apply_raw_edit(
    base: &SavedRequest,
    vars: &Vars,
    read_file: ReadFile<'_>,
    typed: &str,
) -> SavedRequest {
    let typed = crlf_head(typed).into_bytes();
    let (https, host, port) = base
        .destination(vars)
        .unwrap_or_else(|_| (true, "unresolved.invalid".to_string(), 443));
    let new = SavedRequest::from_raw(&typed, https, &host, port);
    let mut out = base.clone();
    if new.method.is_empty() {
        out.method = String::new();
        if out.url.is_empty() {
            out.url = new.url;
        }
        out.raw = Some(typed);
        return out;
    }
    let shown = raw_template(base, vars, read_file)
        .ok()
        .map(|bytes| SavedRequest::from_raw(&bytes, https, &host, port))
        .filter(|s| !s.method.is_empty());
    let (written, real) = origin(&base.url, vars);
    out.method = new.method;
    if shown.as_ref().is_none_or(|s| s.url != new.url) {
        out.url = match new.url.strip_prefix(real.trim_end_matches('/')) {
            Some(rest) if !written.is_empty() => format!("{written}{rest}"),
            _ => new.url,
        };
        out.path_variables.clear();
    }
    if shown.as_ref().is_none_or(|s| s.params != new.params) {
        out.params = new.params;
        out.params
            .extend(base.params.iter().filter(|p| !p.enabled).cloned());
    }
    let body_changed = shown.as_ref().is_none_or(|s| s.body != new.body);
    if shown.as_ref().is_none_or(|s| s.headers != new.headers) {
        // Headers the builder adds by itself (Content-Type) are not the
        // request's own while the body that causes them is unchanged.
        let added = |h: &Param| {
            !body_changed
                && !base.headers.contains(h)
                && shown.as_ref().is_some_and(|s| s.headers.contains(h))
        };
        let mut headers: Vec<Param> = new.headers.into_iter().filter(|h| !added(h)).collect();
        // A typed credential header wins over the Auth tab.
        let typed_auth = headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("authorization")
                || matches!(&base.auth, Auth::ApiKey { name, .. } if h.name.eq_ignore_ascii_case(name))
        });
        if typed_auth {
            out.auth = Auth::None;
        }
        headers.extend(base.headers.iter().filter(|h| !h.enabled).cloned());
        out.headers = headers;
    }
    if body_changed {
        out.body = new.body;
    }
    // The exact bytes are kept while there is nothing in them to resolve and
    // their length is right.
    let keep = util::find_sub(&typed, b"{{").is_none() && !wrong_length(&typed);
    out.raw = keep.then_some(typed);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::Body;

    fn no_files(_: &str) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn login() -> SavedRequest {
        let mut r = SavedRequest {
            method: "POST".into(),
            url: "{{base}}/login".into(),
            body: Body::Raw {
                text: "{\"user\":\"{{user}}\"}".into(),
                content_type: "application/json".into(),
            },
            ..SavedRequest::default()
        };
        r.params.push(Param {
            enabled: false,
            ..Param::new("debug", "1")
        });
        r
    }

    fn vars() -> Vars {
        let mut v = Vars::default();
        v.set("base", "https://api.test/v1");
        v.set("user", "tester");
        v
    }

    #[test]
    fn a_url_with_a_query_is_split_and_put_together_again() {
        let mut r = login();
        set_url(&mut r, "{{base}}/login?next=a&flag");
        assert_eq!(r.url, "{{base}}/login");
        assert_eq!(r.params.len(), 3);
        assert_eq!(full_url(&r), "{{base}}/login?next=a&flag");
    }

    #[test]
    fn a_raw_edit_takes_over_what_changed_and_keeps_the_rest() {
        let base = login();
        let shown = String::from_utf8(raw_template(&base, &vars(), &no_files).unwrap()).unwrap();
        assert!(shown.starts_with("POST /v1/login HTTP/1.1\r\n"), "{shown}");
        assert!(shown.contains("{{user}}"), "{shown}");
        let same = apply_raw_edit(&base, &vars(), &no_files, &shown);
        assert_eq!(same.url, base.url);
        assert_eq!(same.headers, base.headers);
        assert_eq!(same.params, base.params);
        assert_eq!(same.body, base.body);

        let typed = shown.replacen("/v1/login", "/v1/logout?all=1", 1);
        let edited = apply_raw_edit(&base, &vars(), &no_files, &typed);
        assert_eq!(edited.url, "{{base}}/logout");
        assert_eq!(edited.params.len(), 2);
        assert_eq!(edited.body, base.body);
        let sent = edited.to_raw(&vars()).unwrap();
        assert!(sent.starts_with(b"POST /v1/logout?all=1 HTTP/1.1\r\n"));
    }

    #[test]
    fn what_does_not_parse_stays_raw_and_is_sent_as_typed() {
        let typed = "GET  /two-spaces HTTP/1.1\r\nbroken\r\n\r\n";
        let edited = apply_raw_edit(&login(), &vars(), &no_files, typed);
        assert!(edited.method.is_empty());
        assert_eq!(edited.to_raw(&vars()).unwrap(), typed.as_bytes());
        assert_eq!(edited.destination(&vars()).unwrap().1, "api.test");
    }
}
