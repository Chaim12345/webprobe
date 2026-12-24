//! JWT handling checks Burp has no issue type for (WebProbe extras: they
//! run and report only with "WebProbe extra checks" on).
//!
//! Both start by proving the token is a credential: the request with the
//! token, with its signature corrupted and without it get three answers
//! where the first differs from the other two. A token the server never
//! reads, or one whose absence it answers the same way, grants nothing.
//!
//! 1. JWT credential insufficiently protected: the credential travels in
//!    the URL, or in a cookie the response sets without HttpOnly.
//! 2. JWT signature truncated at null byte: the signature followed by
//!    `%00` and junk is accepted while the same junk without `%00` is
//!    refused, so the verifier stops reading at the NUL.

use super::*;

pub const JWT_EXPOSED_ISSUE: &str = "JWT credential insufficiently protected";
pub const JWT_NUL_ISSUE: &str = "JWT signature truncated at null byte";

fn b64url(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// The first three-segment JWT (`eyJ...` header and payload) in `text`.
pub fn find_jwt(text: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = text[from..].find("eyJ") {
        let start = from + i;
        let tail = &text[start..];
        let end = tail
            .find(|c: char| !(b64url(c) || c == '.'))
            .unwrap_or(tail.len());
        let cand = &tail[..end];
        let segs: Vec<&str> = cand.split('.').collect();
        if segs.len() == 3
            && segs[1].starts_with("eyJ")
            && segs[2].len() >= 16
            && (start == 0 || !b64url(text[..start].chars().last().unwrap_or(' ')))
        {
            return Some(cand.to_string());
        }
        from = start + 3;
    }
    None
}

/// Where the request carries `tok`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtPlace {
    Url,
    Cookie,
    Header,
    Body,
}

fn jwt_place(raw: &str, tok: &str) -> JwtPlace {
    let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut lines = head.split("\r\n");
    if lines.next().is_some_and(|l| l.contains(tok)) {
        return JwtPlace::Url;
    }
    for l in lines {
        if l.contains(tok) {
            return if l.to_ascii_lowercase().starts_with("cookie:") {
                JwtPlace::Cookie
            } else {
                JwtPlace::Header
            };
        }
    }
    JwtPlace::Body
}

/// The cookie name the request gives `tok` under.
fn cookie_name(raw: &str, tok: &str) -> Option<String> {
    raw.split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))?
        .split_once(':')?
        .1
        .split(';')
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(_, v)| *v == tok)
        .map(|(k, _)| k.to_string())
}

/// The Set-Cookie line `resp` gives cookie `name`, if any.
fn set_cookie_for(resp: &[u8], name: &str) -> Option<String> {
    let p = util::parse_http(resp);
    p.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        .map(|(_, v)| v.clone())
        .find(|v| v.split_once('=').is_some_and(|(k, _)| k.trim() == name))
}

fn answer_of(resp: &[u8], tok: &str) -> (String, String) {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).replace(tok, "");
    (p.status, body)
}

/// `tok` with another character in the middle of its signature. The last
/// character will not do: some of its bits stand for nothing, and many
/// decoders ignore them, so the token may still be valid (#1837).
fn corrupt(tok: &str) -> String {
    let start = tok.rfind('.').map_or(0, |i| i + 1);
    let at = start + (tok.len() - start) / 2;
    let other = if tok[at..].starts_with('A') { "B" } else { "A" };
    let rest = tok.get(at + 1..).unwrap_or("");
    format!("{}{other}{rest}", &tok[..at])
}

/// JWT credential exposure and NUL-truncated signature verification.
pub struct JwtHandling;

impl RequestCheck for JwtHandling {
    fn id(&self) -> &'static str {
        "active.jwt-handling"
    }
    fn issue(&self) -> &'static str {
        JWT_EXPOSED_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(tok) = find_jwt(&cx.req) else {
            return;
        };
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        let send = |t: &str| -> Option<(String, Vec<u8>)> {
            let req = cx.req.replace(&tok, t);
            let req =
                String::from_utf8_lossy(&util::update_content_length(req.as_bytes())).into_owned();
            let resp = cx.send(req.as_bytes())?;
            Some((req, resp))
        };
        let ok = answer_of(base, &tok);
        let Some((_, bad)) = send(&corrupt(&tok)) else {
            return;
        };
        let Some((_, none)) = send("") else {
            return;
        };
        let bad_a = answer_of(&bad, &corrupt(&tok));
        if ok == bad_a || ok == answer_of(&none, &tok) {
            return;
        }
        let place = jwt_place(&cx.req, &tok);
        let mut issues = Vec::new();
        let exposed = match place {
            JwtPlace::Url => Some("in the URL, where browsers, proxies and server logs keep it and the Referer header sends it to other sites".to_string()),
            JwtPlace::Cookie => cookie_name(&cx.req, &tok).and_then(|name| {
                let sc = set_cookie_for(base, &name)?;
                let lower = sc.to_ascii_lowercase();
                (!lower.contains("httponly")).then(|| {
                    format!(
                        "in the cookie <b>{}</b>, which the response sets without the HttpOnly flag{}, so any script on the site can read it",
                        util::html_encode(&name),
                        if lower.contains("secure") { "" } else { " or the Secure flag" }
                    )
                })
            }),
            JwtPlace::Header | JwtPlace::Body => None,
        };
        if let Some(where_) = exposed {
            let mut i = mk(
                "medium",
                JWT_EXPOSED_ISSUE,
                &cx.entry,
                format!(
                    "The request carries a JWT that the application verifies (a corrupted signature and a missing token are both answered differently), {where_}."
                ),
            );
            i.confidence = "Firm".into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(cx.req.as_bytes(), Some(base))]));
        }
        let nul = format!("{tok}%00wpjunk");
        let junk = format!("{tok}wpjunk");
        if let (Some((nreq, nresp)), Some((_, jresp))) = (send(&nul), send(&junk))
            && answer_of(&nresp, &nul) == ok
            && answer_of(&jresp, &junk) != ok
        {
            let mut i = mk(
                "high",
                JWT_NUL_ISSUE,
                &cx.entry,
                "The JWT's signature followed by <b>%00wpjunk</b> was accepted, while the same signature followed by <b>wpjunk</b> was refused: the verifier stops at the NUL byte, so bytes after it are never checked.".to_string(),
            );
            i.confidence = "Firm".into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(nreq.as_bytes(), Some(&nresp))]));
        }
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.dKYqiXCmVJ4GTgbZKkh_9KX2AFGidJRjQrwyh7GyhEE";

    #[test]
    fn jwts_are_found_and_placed() {
        let url = format!("GET /jx/url?access_token={T} HTTP/1.1\r\nHost: t\r\n\r\n");
        assert_eq!(find_jwt(&url).as_deref(), Some(T));
        assert_eq!(jwt_place(&url, T), JwtPlace::Url);
        let ck = format!("GET / HTTP/1.1\r\nHost: t\r\nCookie: a=1; session={T}\r\n\r\n");
        assert_eq!(jwt_place(&ck, T), JwtPlace::Cookie);
        assert_eq!(cookie_name(&ck, T).as_deref(), Some("session"));
        assert_eq!(find_jwt("GET /?x=eyJhbGci HTTP/1.1\r\n\r\n"), None);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nSet-Cookie: other=1\r\nSet-Cookie: session={T}; Path=/\r\n\r\n"
        );
        assert!(
            set_cookie_for(resp.as_bytes(), "session").is_some_and(|v| !v.contains("HttpOnly"))
        );
        // Changed in the middle of the signature, where every bit counts.
        for signature in ["AAAA", "dKYqiXCmVJ4", "dKYqiXCAVJ4", "x"] {
            let token = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.{signature}");
            let changed = corrupt(&token);
            let (head, bad) = changed.rsplit_once('.').unwrap();
            assert_eq!(head, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0");
            let differs: Vec<usize> = (0..signature.len())
                .filter(|&i| bad.as_bytes()[i] != signature.as_bytes()[i])
                .collect();
            assert_eq!(bad.len(), signature.len());
            assert_eq!(differs, [signature.len() / 2], "{changed}");
        }
    }
}
