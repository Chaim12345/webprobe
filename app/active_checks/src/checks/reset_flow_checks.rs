//! Password reset flow checks that need the mailed link (WebProbe extras,
//! run only with "WebProbe extra checks" on and a test mailbox set:
//! [`crate::scan_config::ScanConfig::reset_mailbox`]).
//!
//! The reset request is sent three times (the first with a made-up
//! X-Forwarded-Host); after each, the mailbox is read and the link that
//! appeared is taken. From those links:
//!
//! - Password reset poisoning: the link's host is the made-up one.
//! - Password reset link over unencrypted HTTP: an `http://` link mailed
//!   for a request sent over HTTPS.
//! - Password reset token without expiry: a JWT token with no `exp`.
//! - Predictable password reset token: a token that decodes to text
//!   holding the current Unix time.
//! - Password reset token with insufficient entropy: the part of the
//!   tokens that changes between them holds under 64 bits.
//! - Reusable password reset token: the reset page's form, submitted twice
//!   with the same token, is accepted both times.
//! - Password reset token leaked via Referer: the reset page asks for
//!   `unsafe-url` (or `no-referrer-when-downgrade`) and loads a resource
//!   from another host, so the browser sends that host the token's URL.

use super::*;

pub const RESET_POISON_ISSUE: &str = "Password reset poisoning";
pub const RESET_PLAIN_ISSUE: &str = "Password reset link over unencrypted HTTP";
pub const RESET_NO_EXPIRY_ISSUE: &str = "Password reset token without expiry";
pub const RESET_PREDICTABLE_ISSUE: &str = "Predictable password reset token";
pub const RESET_ENTROPY_ISSUE: &str = "Password reset token with insufficient entropy";
pub const RESET_REUSE_ISSUE: &str = "Reusable password reset token";
pub const RESET_REFERER_ISSUE: &str = "Password reset token leaked via Referer";

/// Absolute links in `text` (HTML-unescaped, JSON escapes undone).
pub fn links_in(text: &str) -> Vec<String> {
    let t = text
        .replace("\\u0026", "&")
        .replace("\\/", "/")
        .replace("&amp;", "&")
        .replace("\\\"", "\"");
    let mut out = Vec::new();
    for scheme in ["https://", "http://"] {
        let mut rest = t.as_str();
        while let Some(i) = rest.find(scheme) {
            let tail = &rest[i..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\'))
                .unwrap_or(tail.len());
            out.push(tail[..end].to_string());
            rest = &tail[end..];
        }
    }
    out
}

/// The value of query parameter `token` (or the last parameter whose name
/// contains "token", or the last parameter) of `link`.
pub fn token_of(link: &str) -> Option<String> {
    let q = link.split_once('?')?.1.split('#').next()?;
    let pairs: Vec<(String, String)> = q
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_ascii_lowercase(), util::url_decode(v)))
        .collect();
    pairs
        .iter()
        .find(|(k, _)| k == "token")
        .or_else(|| pairs.iter().rev().find(|(k, _)| k.contains("token")))
        .or_else(|| pairs.last())
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty())
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut t: String = s.trim().replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    util::b64_decode(&t).ok()
}

/// A JWT token whose payload has no `exp` claim.
pub fn jwt_without_exp(tok: &str) -> bool {
    let segs: Vec<&str> = tok.split('.').collect();
    if segs.len() != 3 || !segs[0].starts_with("eyJ") {
        return false;
    }
    b64url_decode(segs[1])
        .and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok())
        .is_some_and(|v| v.is_object() && v.get("exp").is_none())
}

/// A token holding the Unix time `now` (within ten minutes), in clear or
/// base64-encoded.
pub fn holds_time(tok: &str, now: u64) -> bool {
    let decoded = b64url_decode(tok)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    [tok.to_string(), decoded].iter().any(|t| {
        t.split(|c: char| !c.is_ascii_digit())
            .filter(|d| (10..=13).contains(&d.len()))
            .filter_map(|d| d.parse::<u64>().ok())
            .map(|n| if n > 10_000_000_000 { n / 1000 } else { n })
            .any(|n| n.abs_diff(now) <= 600)
    })
}

/// Bits in the part of `tokens` that changes between them: the tokens
/// less their common prefix and suffix, sized by the characters used.
pub fn varying_bits(tokens: &[String]) -> f64 {
    if tokens.len() < 2 {
        return f64::INFINITY;
    }
    let chars: Vec<Vec<char>> = tokens.iter().map(|t| t.chars().collect()).collect();
    let min = chars.iter().map(Vec::len).min().unwrap_or(0);
    let pre = (0..min)
        .take_while(|&i| chars.iter().all(|c| c[i] == chars[0][i]))
        .count();
    let suf = (0..min - pre)
        .take_while(|&i| {
            chars
                .iter()
                .all(|c| c[c.len() - 1 - i] == chars[0][chars[0].len() - 1 - i])
        })
        .count();
    let mid: Vec<char> = chars
        .iter()
        .flat_map(|c| c[pre..c.len() - suf].iter().copied())
        .collect();
    let len = chars.iter().map(|c| c.len() - pre - suf).max().unwrap_or(0) as f64;
    let alphabet: f64 = if mid.iter().all(char::is_ascii_digit) {
        10.0
    } else if mid.iter().all(char::is_ascii_hexdigit) {
        16.0
    } else if mid.iter().all(char::is_ascii_alphanumeric) {
        62.0
    } else {
        64.0
    };
    len * alphabet.log2()
}

/// The page's referrer policy (header, else meta) lets a cross-origin
/// request carry the full URL.
fn leaky_referrer_policy(resp: &[u8]) -> Option<String> {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).to_ascii_lowercase();
    let header = util::get_header(&p.headers, "Referrer-Policy").map(|h| h.to_ascii_lowercase());
    let meta = body
        .find("name=\"referrer\"")
        .and_then(|i| body[i..].find("content=\"").map(|j| i + j + 9))
        .and_then(|k| body[k..].find('"').map(|e| body[k..k + e].to_string()));
    let policy = header.or(meta)?;
    let last = policy
        .split(',')
        .next_back()
        .unwrap_or("")
        .trim()
        .to_string();
    matches!(last.as_str(), "unsafe-url" | "no-referrer-when-downgrade").then_some(last)
}

/// A resource the page loads from a host other than `own`: an `src`
/// attribute, or an absolute URL in a script.
fn third_party_resource(resp: &[u8], own: &str) -> Option<String> {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let lower = body.to_ascii_lowercase();
    links_in(&body).into_iter().find(|l| {
        let host = l
            .split_once("://")
            .map(|(_, r)| {
                r.split(['/', '?', '#', ':'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let i = lower.find(&l.to_ascii_lowercase()).unwrap_or(0);
        let before = &lower[lower.floor_char_boundary(i.saturating_sub(12))..i];
        !host.is_empty()
            && host != own
            && (before.contains("src=")
                || lower[..i]
                    .rfind("<script")
                    .is_some_and(|s| lower[s..i].find("</script").is_none()))
    })
}

/// The reset page's form: its action and its field names.
fn form_of(resp: &[u8]) -> Option<(String, Vec<String>)> {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let lower = body.to_ascii_lowercase();
    let f = lower.find("<form")?;
    let end = lower[f..]
        .find("</form")
        .map(|e| f + e)
        .unwrap_or(lower.len());
    let tag_end = lower[f..].find('>').map(|e| f + e)?;
    let attr = |tag: &str, name: &str| {
        let t = tag.to_ascii_lowercase();
        let i = t.find(&format!("{name}=\""))? + name.len() + 2;
        let e = t[i..].find('"')?;
        Some(tag[i..i + e].to_string())
    };
    let action = attr(&body[f..=tag_end], "action").unwrap_or_default();
    let mut names = Vec::new();
    let mut rest = f;
    while let Some(i) = lower[rest..end].find("<input") {
        let s = rest + i;
        let e = lower[s..].find('>').map(|e| s + e).unwrap_or(end);
        if let Some(n) = attr(&body[s..=e.min(body.len() - 1)], "name") {
            names.push(n);
        }
        rest = e;
    }
    Some((action, names))
}

/// The password reset flow, followed through a test mailbox.
pub struct PasswordResetFlow;

impl RequestCheck for PasswordResetFlow {
    fn id(&self) -> &'static str {
        "active.password-reset-flow"
    }
    fn issue(&self) -> &'static str {
        RESET_POISON_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        let mailbox = crate::scan_config::run_config(&cx.shared)
            .lock()
            .reset_mailbox
            .trim()
            .to_string();
        if mailbox.is_empty() || cx.stopped() || !cx.runs(self.issue()) || !reset_request(cx) {
            return;
        }
        let Some(identity) = reset_identity(cx) else {
            return;
        };
        let inbox_url = mailbox.replace("{identity}", &util::encode_url_param(&identity));
        let read_inbox = || -> Vec<String> {
            fetch_url(cx, &inbox_url)
                .map(|r| links_in(&String::from_utf8_lossy(&r)))
                .unwrap_or_default()
        };
        let tag = util::rnd_id(8).to_ascii_lowercase();
        let evil = format!("wp{tag}.test");
        let mut links = Vec::new();
        let mut first_req = String::new();
        for i in 0..3 {
            if cx.stopped() {
                return;
            }
            let before = read_inbox();
            let req = if i == 0 {
                with_request_header(&cx.req, "X-Forwarded-Host", &evil)
            } else {
                cx.req.clone()
            };
            if cx.send(req.as_bytes()).is_none() {
                return;
            }
            // Count, not compare: a token that only changes each second
            // can be mailed twice in the same form.
            let after = read_inbox();
            let new = new_mail(&before, &after);
            // Other checks may ask for resets for the same account at the
            // same time: for the first request, the link to the made-up host
            // is ours if it came at all.
            let ours = new.iter().rev().find(|l| {
                token_of(l).is_some()
                    && (i != 0 || link_host(l).split(':').next() == Some(evil.as_str()))
            });
            let Some(link) = ours
                .or_else(|| new.iter().rev().find(|l| token_of(l).is_some()))
                .cloned()
            else {
                return;
            };
            if i == 0 {
                first_req = req;
            }
            links.push(link);
        }
        let host_of = link_host;
        let mut issues = Vec::new();
        let mut add = |name: &'static str, sev: &str, conf: &str, detail: String, req: &str| {
            let mut i = mk(sev, name, &cx.entry, detail);
            i.confidence = conf.into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(req.as_bytes(), None)]));
        };
        let h = util::html_encode;
        if host_of(&links[0]).split(':').next() == Some(evil.as_str()) {
            add(
                RESET_POISON_ISSUE,
                "high",
                "Firm",
                format!(
                    "The reset request was sent with <b>X-Forwarded-Host: {evil}</b>, and the link mailed for it points there: <b>{}</b>. An attacker who asks for a reset for someone else's account gets the token when its owner clicks the link.",
                    h(&links[0])
                ),
                &first_req,
            );
        }
        if cx.entry.https && links[1].starts_with("http://") {
            add(
                RESET_PLAIN_ISSUE,
                "medium",
                "Firm",
                format!(
                    "The reset request was sent over HTTPS, but the mailed link is plain HTTP: <b>{}</b>. The token travels unencrypted when the link is opened.",
                    h(&links[1])
                ),
                &cx.req,
            );
        }
        let tokens: Vec<String> = links[1..].iter().filter_map(|l| token_of(l)).collect();
        if tokens.len() < 2 {
            if !issues.is_empty() {
                cx.report(issues);
            }
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if jwt_without_exp(&tokens[0]) {
            add(
                RESET_NO_EXPIRY_ISSUE,
                "medium",
                "Firm",
                format!(
                    "The mailed reset token is a JWT whose payload has no <b>exp</b> claim (<b>{}</b>): nothing in it makes it stop working.",
                    h(&tokens[0])
                ),
                &cx.req,
            );
        } else if tokens.iter().all(|t| holds_time(t, now)) {
            add(
                RESET_PREDICTABLE_ISSUE,
                "high",
                "Firm",
                format!(
                    "The mailed reset tokens (<b>{}</b>, <b>{}</b>) hold the server's current Unix time: an attacker who knows roughly when a reset was asked for can work the token out.",
                    h(&tokens[0]),
                    h(&tokens[1])
                ),
                &cx.req,
            );
        } else {
            let bits = varying_bits(&tokens);
            if bits < 64.0 {
                add(
                    RESET_ENTROPY_ISSUE,
                    "high",
                    "Firm",
                    format!(
                        "The part of the mailed reset tokens that changes from one to the next (<b>{}</b>, <b>{}</b>) holds about {bits:.0} bits: few enough to guess by trying them.",
                        h(&tokens[0]),
                        h(&tokens[1])
                    ),
                    &cx.req,
                );
            }
        }
        let link = &links[links.len() - 1];
        let own = host_of(link).split(':').next().unwrap_or("").to_string();
        if let Some(page) = link_in_scope(cx, link)
            .then(|| fetch_url(cx, link))
            .flatten()
        {
            if let (Some(policy), Some(res)) = (
                leaky_referrer_policy(&page),
                third_party_resource(&page, &own),
            ) {
                add(
                    RESET_REFERER_ISSUE,
                    "medium",
                    "Firm",
                    format!(
                        "The reset page, at a URL holding the token, sets the referrer policy <b>{policy}</b> and loads <b>{}</b> from another host: the browser sends that host the page's full URL, token included.",
                        h(&res)
                    ),
                    &cx.req,
                );
            }
            let form = form_of(&page).map(|(action, names)| {
                let target = if action.starts_with("http") {
                    action
                } else {
                    let origin = link
                        .split_once("://")
                        .map(|(s, r)| format!("{s}://{}", r.split('/').next().unwrap_or("")))
                        .unwrap_or_default();
                    format!("{origin}{action}")
                };
                (target, names)
            });
            if let (Some((target, names)), Some(tok)) = (form, token_of(link))
                && link_in_scope(cx, &target)
            {
                let pw = format!("Wp{tag}!9x");
                let body: Vec<String> = names
                    .iter()
                    .map(|n| {
                        let l = n.to_ascii_lowercase();
                        let v = if l.contains("token") {
                            tok.clone()
                        } else if l.contains("pass") {
                            pw.clone()
                        } else {
                            String::new()
                        };
                        format!(
                            "{}={}",
                            util::encode_url_param(n),
                            util::encode_url_param(&v)
                        )
                    })
                    .collect();
                let body = body.join("&");
                let first = post_url(cx, &target, &body);
                let second = post_url(cx, &target, &body);
                if let (Some(a), Some(b)) = (first, second) {
                    let ok = |r: &[u8]| util::parse_http(r).status.starts_with('2');
                    if ok(&a) && ok(&b) {
                        add(RESET_REUSE_ISSUE, "high", "Firm", "The reset page's form was submitted twice with the same mailed token, and both submissions were accepted: a token keeps working after it has been used.".to_string(), &cx.req);
                    }
                }
            }
        }
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

/// The links mailed since `before` was read. Mailboxes that keep only
/// their last N messages drop the oldest, so `after` is `before` less its
/// first few, plus the new ones: the smallest such shift that leaves at
/// least one new link wins. Links are compared in order, not as a set, as a
/// token that changes once a second can be mailed twice in the same form.
/// The host (and port) of an absolute link, lowercased.
fn link_host(l: &str) -> String {
    l.split_once("://")
        .map(|(_, r)| {
            r.split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

pub fn new_mail<'a>(before: &[String], after: &'a [String]) -> &'a [String] {
    // With old mail, some of it must still be there: an unchanged mailbox
    // would otherwise match with nothing kept and read as all new.
    (0..before.len().max(1))
        .find(|&s| {
            let kept = before.len() - s;
            kept < after.len() && before[s..] == after[..kept]
        })
        .map(|s| &after[before.len() - s..])
        .unwrap_or_default()
}

/// The account a reset request names.
fn reset_identity(cx: &ScanCtx) -> Option<String> {
    let (_, fields) = body_fields(&cx.req)?;
    fields
        .into_iter()
        .find(|(k, v)| !v.is_empty() && reset_user_field(k))
        .map(|(_, v)| v)
}

fn split_url(url: &str) -> Option<(bool, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    Some((https, auth.to_string(), path.to_string()))
}

/// Whether the scan may go to `url`, a link from a mail or a form on the
/// page behind it: only to the audited host, or where the target scope
/// says so. A mail can name any host.
fn link_in_scope(cx: &ScanCtx, url: &str) -> bool {
    let Some((https, authority, _)) = split_url(url) else {
        return false;
    };
    let ok = {
        let default = |https: bool| if https { 443 } else { 80 };
        let (host, port) = crate::net::split_h_p(&authority, default(https));
        let (own, _) = crate::net::split_h_p(&cx.host_hdr, cx.port);
        // Its http:// address counts for an https:// application as well.
        let audited = [cx.host.as_str(), own.as_str()]
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host))
            && (port == cx.port || (port == default(https) && cx.port == default(cx.entry.https)));
        let scope = cx.shared.scope.lock();
        !scope.excludes(url) && (audited || scope.burp_in_scope(url))
    };
    if !ok {
        cx.shared.log(&format!(
            "Password reset flow: a link to {authority} was not opened, it is outside the audited host and the target scope"
        ));
    }
    ok
}

/// GET `url` as the scanner.
fn fetch_url(cx: &ScanCtx, url: &str) -> Option<Vec<u8>> {
    let (https, auth, path) = split_url(url)?;
    let raw =
        format!("GET {path} HTTP/1.1\r\nHost: {auth}\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    crate::crawl::fetch_request(&cx.shared, https, raw.as_bytes())
        .ok()?
        .resp_raw
        .map(|b| b.to_vec())
}

/// POST a form body to `url` as the scanner.
fn post_url(cx: &ScanCtx, url: &str, body: &str) -> Option<Vec<u8>> {
    let (https, auth, path) = split_url(url)?;
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: {auth}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    crate::crawl::fetch_request(&cx.shared, https, raw.as_bytes())
        .ok()?
        .resp_raw
        .map(|b| b.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_mail_survives_a_full_mailbox() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(new_mail(&v(&["a", "b"]), &v(&["a", "b", "c"])), v(&["c"]));
        assert_eq!(
            new_mail(&v(&["a", "b", "c"]), &v(&["b", "c", "d"])),
            v(&["d"])
        );
        assert_eq!(new_mail(&v(&["t", "t"]), &v(&["t", "t", "t"])), v(&["t"]));
        assert_eq!(new_mail(&v(&["t", "t"]), &v(&["t", "t"])), v(&["t"]));
        assert!(new_mail(&v(&["a"]), &v(&[])).is_empty());
        assert!(new_mail(&v(&["a", "b"]), &v(&["a", "b"])).is_empty());
        assert_eq!(new_mail(&[], &v(&["x"])), v(&["x"]));
    }

    /// #1837: the bytes before a link may fall inside a character.
    #[test]
    fn a_page_in_any_script_is_searched_for_other_hosts() {
        for pad in 0..4 {
            let page = format!(
                "HTTP/1.1 200 OK\r\n\r\n<p>{}\u{65e5}\u{672c}\u{8a9e}\u{1f600}{}http://cdn.other.test/a</p><img src=\"http://cdn.other.test/p.png\">",
                "\u{e9}".repeat(4),
                "x".repeat(pad)
            );
            assert_eq!(
                third_party_resource(page.as_bytes(), "127.0.0.1").as_deref(),
                Some("http://cdn.other.test/p.png")
            );
        }
    }

    /// Run the flow against an application that mails links to `mailed`
    /// (its own address when None) and return the requests that host got
    /// beside the reset requests, and the names of the issues raised.
    fn flow(
        mailed: Option<&str>,
        scope: &[&str],
        form_action: Option<&str>,
    ) -> (Vec<String>, Vec<String>) {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use webprobe_support::sync::Mutex;
        let ok = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let bind = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reset_page = |action: &str| {
            format!(
                "<form action=\"{action}\"><input name=\"token\"><input name=\"password\"></form>"
            )
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (log, page) = (seen.clone(), reset_page("/confirm"));
        let other = super::super::tests::lab_serve(bind(), move |method, path, _| {
            log.lock().push(format!("other {method} {path}"));
            ok(&page)
        });
        let named = |s: &str| s.replace("OTHER", &other.to_string());
        let mails = Arc::new(Mutex::new(Vec::<String>::new()));
        let own = bind();
        let own_port = own.local_addr().unwrap().port();
        let base = mailed.map_or(format!("http://127.0.0.1:{own_port}"), named);
        let page = reset_page(&form_action.map_or("/confirm".into(), named));
        let log = seen.clone();
        let port = super::super::tests::lab_serve(own, move |method, path, _| match path {
            "/forgot" => {
                let mut mails = mails.lock();
                let n = mails.len();
                mails.push(format!("{base}/page?token=tok-{n}aaaa"));
                ok("sent")
            }
            "/inbox" => ok(&mails.lock().join("\n")),
            _ => {
                log.lock().push(format!("own {method} {path}"));
                ok(&page)
            }
        });
        let shared = crate::net::Shared::in_memory();
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
        crate::scan_config::shared_config(&shared)
            .lock()
            .reset_mailbox = format!("http://127.0.0.1:{port}/inbox");
        for url in scope {
            shared.scope.lock().add_url(&named(url), true);
        }
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.path = "/forgot".into();
        cx.req = format!(
            "POST /forgot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nemail=a@b"
        );
        PasswordResetFlow.run(&cx);
        let names = shared
            .issues
            .lock()
            .iter()
            .map(|i| i.name.clone())
            .collect();
        let seen = seen.lock().clone();
        (seen, names)
    }

    /// #1837: a mailed link, or the form behind it, takes the scan nowhere
    /// but the audited host and what the target scope holds.
    #[test]
    fn a_mailed_link_is_followed_only_in_scope() {
        let reused = |names: &[String]| names.iter().any(|n| n == RESET_REUSE_ISSUE);
        let (seen, names) = flow(None, &[], None);
        assert_eq!(
            seen,
            [
                "own GET /page?token=tok-2aaaa",
                "own POST /confirm",
                "own POST /confirm"
            ]
        );
        assert!(reused(&names), "{names:?}");

        let other = "http://localhost:OTHER";
        let (seen, names) = flow(Some(other), &[], None);
        assert!(seen.is_empty(), "{seen:?}");
        // What the links themselves show is still reported.
        assert!(names.iter().any(|n| n == RESET_ENTROPY_ISSUE), "{names:?}");
        assert!(!reused(&names), "{names:?}");

        let (seen, names) = flow(Some(other), &[other], None);
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(reused(&names), "{names:?}");

        // The page is the application's own, its form is not.
        let (seen, names) = flow(None, &[], Some("http://localhost:OTHER/confirm"));
        assert_eq!(seen, ["own GET /page?token=tok-2aaaa"]);
        assert!(!reused(&names), "{names:?}");
    }

    #[test]
    fn tokens_are_judged() {
        let body = r#"{"messages":[{"body":"<a href=\"http://127.0.0.1:3102/pwreset/weak/page?token=rst-01234\">Reset</a>"}]}"#;
        let l = links_in(body);
        assert_eq!(
            l,
            vec!["http://127.0.0.1:3102/pwreset/weak/page?token=rst-01234".to_string()]
        );
        assert_eq!(token_of(&l[0]).as_deref(), Some("rst-01234"));
        assert!(varying_bits(&["rst-01234".into(), "rst-98765".into(), "rst-11223".into()]) < 64.0);
        assert!(
            varying_bits(&[
                "2896e5343751be9ada04a5cdbd625a8c".into(),
                "b3501026f7c282f8c6b3ee7a6759f8ec".into()
            ]) >= 64.0
        );
        let now = 1_766_000_000u64;
        let clock = util::b64_encode(format!("u7:{now}").as_bytes()).replace('=', "");
        assert!(holds_time(&clock, now + 5));
        assert!(!holds_time("2896e5343751be9ada04a5cdbd625a8c", now));
        assert!(jwt_without_exp("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln"));
        assert!(!jwt_without_exp("eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.c2ln"));
        let page = b"HTTP/1.1 200 OK\r\nReferrer-Policy: unsafe-url\r\n\r\n<form method=\"POST\" action=\"/pwreset/x/confirm\"><input type=\"hidden\" name=\"token\" value=\"t\"><input type=\"password\" name=\"password\"></form><img src=\"http://cdn.other.test/p.png\">";
        assert_eq!(leaky_referrer_policy(page).as_deref(), Some("unsafe-url"));
        assert!(third_party_resource(page, "127.0.0.1").is_some());
        assert_eq!(
            form_of(page),
            Some((
                "/pwreset/x/confirm".to_string(),
                vec!["token".to_string(), "password".to_string()]
            ))
        );
    }
}
