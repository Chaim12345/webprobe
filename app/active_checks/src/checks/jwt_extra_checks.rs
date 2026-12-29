//! JWT handling checks Burp has no issue type for (WebProbe extras: they
//! run and report only with "WebProbe extra checks" on).
//!
//! Both start by proving the token is a credential: the request with the
//! token, with its signature corrupted and without it get three answers
//! where the first differs from the other two. A token the server never
//! reads, or one whose absence it answers the same way, grants nothing.
//!
//! 1. JWT credential insufficiently protected: the credential travels in
//!    the URL, or in a cookie set without HttpOnly. The answer that set the
//!    cookie is looked for in the host's traffic when this one does not set
//!    it: an application sets its session once, at the login (#1459).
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
        let mut set_at = None;
        let exposed = match place {
            JwtPlace::Url => Some("in the URL, where browsers, proxies and server logs keep it and the Referer header sends it to other sites".to_string()),
            JwtPlace::Cookie => cookie_name(&cx.req, &tok).and_then(|name| {
                let (line, setter) = match set_cookie_for(base, &name) {
                    Some(line) => (line, "the response"),
                    None => {
                        let earlier = token_cookie_set_earlier(cx, &name, &tok)?;
                        let line = earlier.line.clone();
                        set_at = Some(earlier);
                        (line, "an earlier response of this site")
                    }
                };
                let has = |flag: &str| {
                    let mut attributes = line.split(';').skip(1);
                    attributes.any(|a| a.trim().eq_ignore_ascii_case(flag))
                };
                // Every page takes the cookie of the login: one issue is enough.
                let first = || {
                    let mark = format!("jwt-cookie|{}:{}|{name}", cx.host, cx.port);
                    set_at.is_none() || cx.state().openapi_hosts.lock().insert(mark)
                };
                (!has("HttpOnly") && first()).then(|| {
                    format!(
                        "in the cookie <b>{}</b>, which {setter} sets without the HttpOnly flag{}, so any script on the site can read it",
                        util::html_encode(&name),
                        if has("Secure") { "" } else { " or the Secure flag" }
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
            let mut evidence = vec![ScanEvidence::new(cx.req.as_bytes(), Some(base))];
            if let Some(at) = &set_at {
                evidence.push(ScanEvidence::new(&at.request, Some(&at.response_head)));
            }
            issues.push(i.with_evidence(evidence));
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

    const HTTP_ONLY: &str = "; Path=/; Secure; HttpOnly";
    const OPEN: &str = "; Path=/; Secure";

    /// The issues for `GET /me` with [`T`] in the cookie `session`, on a site
    /// whose earlier answers set the cookies `set`. The check runs on `pages`
    /// pages in turn.
    fn audit(set: &[String], pages: usize) -> Vec<crate::scan::ScanIssue> {
        let good = format!("session={T}");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            let signed_in = (raw.lines())
                .filter_map(|l| l.strip_prefix("Cookie: "))
                .any(|c| c.trim() == good);
            let (status, body) = match signed_in {
                true => ("200 OK", "Welcome, alice"),
                false => ("401 Unauthorized", "sign in first"),
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let extra = &shared.scan_cfg.extra_checks;
        extra.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        for (i, cookie) in set.iter().enumerate() {
            let answer = format!("HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\n\r\nsigned in");
            shared.history.push(crate::net::HistEntry {
                id: i as u64 + 1,
                req_raw: b"POST /login HTTP/1.1\r\nHost: t\r\n\r\n".to_vec().into(),
                resp_raw: Some(answer.into_bytes().into()),
                ..cx.entry.clone()
            });
        }
        cx.req = format!("GET /me HTTP/1.1\r\nHost: t\r\nCookie: session={T}\r\n\r\n");
        std::sync::Arc::make_mut(&mut cx.baseline).resp = Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nWelcome, alice"
                .to_vec()
                .into(),
        );
        for _ in 0..pages {
            JwtHandling.run(&cx);
        }
        let mut found = shared.issues.lock().clone();
        found.retain(|i| i.name == JWT_EXPOSED_ISSUE);
        found
    }

    /// #1459: a site sets its session cookie at the login, and every other
    /// page only reads it.
    #[test]
    fn the_cookie_of_an_earlier_login_is_judged() {
        let set = |token: &str, flags: &str| format!("session={token}{flags}");
        let found = audit(&[set(T, OPEN)], 2);
        assert_eq!(found.len(), 1, "one issue for the cookie, not one a page");
        assert!(
            found[0]
                .detail
                .contains("an earlier response of this site sets")
        );
        assert!(
            !found[0].detail.contains("Secure flag"),
            "{}",
            found[0].detail
        );
        assert!(audit(&[set(T, HTTP_ONLY)], 1).is_empty());
        assert!(audit(&[], 1).is_empty());
        assert!(audit(&[format!("other={T}{OPEN}")], 1).is_empty());
        // Another login gave another token: this one's own answer counts.
        let other = T.replace("dKYq", "eKYq");
        assert!(audit(&[set(T, HTTP_ONLY), set(&other, OPEN)], 1).is_empty());
        assert_eq!(audit(&[set(T, OPEN), set(&other, HTTP_ONLY)], 1).len(), 1);
        // This token's answer was not seen: the newest login speaks for it.
        assert_eq!(audit(&[set(&other, OPEN)], 1).len(), 1);
        assert!(audit(&[set(&other, HTTP_ONLY)], 1).is_empty());
        // A word that only looks like the flag.
        assert_eq!(audit(&[set(T, "; Path=/httponly")], 1).len(), 1);
    }
}
