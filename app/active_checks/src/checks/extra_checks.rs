//! WebProbe extra request checks: issue types Burp does not have, which run
//! and report only with "WebProbe extra checks" on.

use super::*;

pub const HOST_HEADER_ISSUE: &str = "Host header injection";

/// `raw` with header `name` set to `value`: an existing header of that
/// name (any case) is replaced, otherwise the header is added after the
/// request line.
pub fn with_request_header(raw: &str, name: &str, value: &str) -> String {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut lines: Vec<String> = head.split("\r\n").map(str::to_string).collect();
    let line = format!("{name}: {value}");
    let found = lines.iter_mut().skip(1).find(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
    });
    match found {
        Some(l) => *l = line,
        None => lines.insert(1, line),
    }
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// Where a response uses `host` as the authority of a URL it hands the
/// browser: the Location header, or the start of a `src`, `href` or
/// `action` attribute (absolute or scheme-relative). A host that only
/// appears in text, or inside another URL's query, is not used.
pub fn host_used_in_urls(resp: &[u8], host: &str) -> Option<String> {
    let parts = util::parse_http(resp);
    let host = host.to_ascii_lowercase();
    let authority_is = |url: &str| {
        let u = url.trim().to_ascii_lowercase();
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))
            .or_else(|| u.strip_prefix("//"));
        rest.is_some_and(|r| {
            let auth = r.split(['/', '?', '#']).next().unwrap_or("");
            let auth = auth.rsplit('@').next().unwrap_or(auth);
            auth == host || auth.split(':').next() == Some(host.as_str())
        })
    };
    if let Some(loc) = util::get_header(&parts.headers, "Location")
        && authority_is(&loc)
    {
        return Some(format!("Location: {loc}"));
    }
    let body =
        String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).to_ascii_lowercase();
    for attr in ["src", "href", "action"] {
        let mut rest = body.as_str();
        while let Some(i) = rest.find(&format!("{attr}=")) {
            let after = &rest[i + attr.len() + 1..];
            let (q, v) = match after.chars().next() {
                Some(c @ ('"' | '\'')) => (Some(c), &after[1..]),
                _ => (None, after),
            };
            let end = match q {
                Some(c) => v.find(c),
                None => v.find(|c: char| c.is_whitespace() || c == '>'),
            }
            .unwrap_or(v.len());
            if authority_is(&v[..end]) {
                return Some(format!("{attr}=\"{}\"", &v[..end]));
            }
            rest = &after[end.min(after.len())..];
        }
    }
    None
}

/// Host header injection (WebProbe extra): a made-up host is sent in the
/// Host header, then in X-Forwarded-Host; the application building its
/// own links or redirects from it lets an attacker who controls that
/// header (a poisoned cache, a password-reset email) point users at their
/// site. Only the first finding per request is reported.
pub struct HostHeaderInjection;

impl RequestCheck for HostHeaderInjection {
    fn id(&self) -> &'static str {
        "active.host-header-injection"
    }
    fn issue(&self) -> &'static str {
        HOST_HEADER_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let evil = format!("wp{}.example", util::rnd_id(8));
        for header in ["Host", "X-Forwarded-Host"] {
            if cx.stopped() {
                return;
            }
            let req = with_request_header(&cx.req, header, &evil);
            let Some(resp) = cx.send(req.as_bytes()) else {
                continue;
            };
            if let Some(used) = host_used_in_urls(&resp, &evil) {
                let mut i = mk(
                    "medium",
                    self.issue(),
                    &cx.entry,
                    format!(
                        "The {header} header was set to the made-up host <b>{evil}</b>, and the application used it as the host of a URL it returned: <b>{}</b>. An attacker who can set this header (through a shared cache, or a password-reset request) can make the application send users to a site they control.",
                        util::html_encode(&used)
                    ),
                );
                i.confidence = "Firm".into();
                cx.report(vec![i.with_evidence(vec![ScanEvidence::new(
                    req.as_bytes(),
                    Some(&resp),
                )])]);
                return;
            }
        }
    }
}

pub const IP_ACL_BYPASS_ISSUE: &str = "Access control bypass via spoofed client IP header";

/// The client-IP headers proxies set, tried in turn.
const CLIENT_IP_HEADERS: [&str; 8] = [
    "X-Forwarded-For",
    "X-Real-IP",
    "True-Client-IP",
    "X-Client-IP",
    "X-Originating-IP",
    "CF-Connecting-IP",
    "X-Cluster-Client-IP",
    "Forwarded",
];

/// The status code of a response, 0 when it has none.
fn status_code(resp: &[u8]) -> u16 {
    util::parse_http(resp)
        .status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Access control bypass via spoofed client IP header (WebProbe extra):
/// a request refused with 401 or 403 is let through when a client-IP
/// header claims a loopback address, and still refused when the same
/// header claims an outside address (a page served to any request through
/// a proxy is not a bypass).
pub struct SpoofedIpAccessBypass;

impl RequestCheck for SpoofedIpAccessBypass {
    fn id(&self) -> &'static str {
        "active.spoofed-ip-access-bypass"
    }
    fn issue(&self) -> &'static str {
        IP_ACL_BYPASS_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        let refused = |r: &[u8]| matches!(status_code(r), 401 | 403);
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        if cx.stopped() || !cx.runs(self.issue()) || !refused(base) {
            return;
        }
        let value = |h: &str, ip: &str| {
            if h == "Forwarded" {
                format!("for={ip}")
            } else {
                ip.to_string()
            }
        };
        for h in CLIENT_IP_HEADERS {
            if cx.stopped() {
                return;
            }
            let local = with_request_header(&cx.req, h, &value(h, "127.0.0.1"));
            let Some(r1) = cx.send(local.as_bytes()) else {
                continue;
            };
            if !(200..300).contains(&status_code(&r1)) {
                continue;
            }
            let outside = with_request_header(&cx.req, h, &value(h, "203.0.113.7"));
            let Some(r2) = cx.send(outside.as_bytes()) else {
                continue;
            };
            if !refused(&r2) {
                continue;
            }
            let mut i = mk(
                "high",
                self.issue(),
                &cx.entry,
                format!(
                    "The request is refused ({}) as sent, but answered ({}) when the <b>{h}</b> header claims the loopback address 127.0.0.1, and refused again when it claims 203.0.113.7: the access check trusts a client-supplied header.",
                    status_code(base),
                    status_code(&r1)
                ),
            );
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![
                ScanEvidence::new(local.as_bytes(), Some(&r1)),
                ScanEvidence::new(outside.as_bytes(), Some(&r2)),
            ])]);
            return;
        }
    }
}

pub const USER_ENUM_ISSUE: &str = "Username enumeration";

const USER_FIELDS: &[&str] = &[
    "username",
    "user",
    "login",
    "email",
    "user_name",
    "userid",
    "account",
];
/// Accounts most applications have. The name a crawl types into a login is
/// mostly one that does not exist.
const COMMON_ACCOUNTS: [&str; 4] = ["admin", "administrator", "test", "user"];
/// How often a name is tried when its answers do not agree. Each try is a wrong
/// password for an account that may be real, and many applications lock one
/// after five or more: two tries are five passwords at most.
const NAME_ATTEMPTS: usize = 2;
const PASSWORD_FIELDS: &[&str] = &["password", "pass", "pwd", "passwd"];

/// The top-level string fields of a form or JSON object body, in order.
pub(super) fn body_fields(raw: &str) -> Option<(bool, Vec<(String, String)>)> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let json = head.to_ascii_lowercase().contains("application/json");
    if json {
        let v: serde_json::Value = serde_json::from_str(body).ok()?;
        let fields = v
            .as_object()?
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();
        return Some((true, fields));
    }
    let fields = body
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (util::url_decode(k), util::url_decode(v)))
        .collect();
    Some((false, fields))
}

/// `raw` with body field `name` set to `value` (form or JSON object).
fn with_body_field(raw: &str, json: bool, name: &str, value: &str) -> Option<String> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let body = if json {
        let mut v: serde_json::Value = serde_json::from_str(body).ok()?;
        v.as_object_mut()?.insert(
            name.to_string(),
            serde_json::Value::String(value.to_string()),
        );
        v.to_string()
    } else {
        body.split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, _)) if util::url_decode(k) == name => {
                    format!("{k}={}", util::encode_url_param(value))
                }
                _ => kv.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    Some(
        String::from_utf8_lossy(&util::update_content_length(
            format!("{head}\r\n\r\n{body}").as_bytes(),
        ))
        .into_owned(),
    )
}

/// What a login or reset answer says, with the values `sent`, in this order,
/// and per-request ids (runs of six or more hex digits) taken out: status,
/// Location and body. Answers to be compared need every value taken out that
/// one of them does: "user" is also in "Invalid username".
fn login_answer(resp: &[u8], sent: &[&str]) -> (u16, String, String) {
    let p = util::parse_http(resp);
    let mut loc = util::get_header(&p.headers, "Location").unwrap_or_default();
    let mut body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    for s in sent.iter().filter(|s| !s.is_empty()) {
        body = body.replace(*s, "");
        body = body.replace(&util::encode_url_param(s), "");
        loc = loc.replace(*s, "");
    }
    let ids = |t: &str| {
        let mut out = String::new();
        let mut run = String::new();
        for c in t.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_hexdigit() {
                run.push(c);
                continue;
            }
            if run.len() >= 6 && run.chars().any(|c| c.is_ascii_digit()) {
                out.push('#');
            } else {
                out.push_str(&run);
            }
            run.clear();
            out.push(c);
        }
        out.pop();
        out
    };
    (status_code(resp), ids(&loc), ids(&body))
}

/// Username enumeration (WebProbe extra): a login (username and password
/// fields) or account-recovery request (a username or email field on a
/// reset/forgot path) is sent with names that cannot exist, then with its own
/// and the [`COMMON_ACCOUNTS`], always with a wrong password. When one of these
/// is answered differently (status, redirect or message), twice, and a made-up
/// name of the same length is not, the application tells an attacker which
/// accounts exist.
pub struct UsernameEnumeration;

impl RequestCheck for UsernameEnumeration {
    fn id(&self) -> &'static str {
        "active.username-enumeration"
    }
    fn issue(&self) -> &'static str {
        USER_ENUM_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some((json, fields)) = body_fields(&cx.req) else {
            return;
        };
        let find = |names: &[&str]| {
            fields
                .iter()
                .find(|(k, v)| !v.is_empty() && names.contains(&k.to_ascii_lowercase().as_str()))
                .cloned()
        };
        let Some((ufield, known)) = find(USER_FIELDS) else {
            return;
        };
        let pw = find(PASSWORD_FIELDS);
        let path = cx.entry.path.to_ascii_lowercase();
        let recovery = ["reset", "forgot", "recover"]
            .iter()
            .any(|w| path.contains(w));
        if pw.is_none() && !recovery {
            return;
        }
        let tag = util::rnd_id(8).to_ascii_lowercase();
        let unknown = if known.contains('@') {
            format!("wpnouser{tag}@example.invalid")
        } else {
            format!("wpnouser{tag}")
        };
        let bad_pw = format!("WpWrong{tag}!");
        let mut base = cx.req.clone();
        if let Some((pfield, _)) = &pw {
            let Some(r) = with_body_field(&base, json, pfield, &bad_pw) else {
                return;
            };
            base = r;
        }
        let domain = known.split_once('@').map(|(_, domain)| domain);
        let named = |account: &str| match domain {
            Some(domain) => format!("{account}@{domain}"),
            None => account.to_string(),
        };
        let mut names = vec![known.clone()];
        for account in COMMON_ACCOUNTS.iter().map(|account| named(account)) {
            if account != known {
                names.push(account);
            }
        }
        // A name that is part of another comes after it.
        let mut taken_out: Vec<&str> = names.iter().map(String::as_str).collect();
        taken_out.sort_by_key(|name| std::cmp::Reverse(name.len()));
        // What a name is answered with, and the exchange.
        let ask = |name: &str| {
            if cx.stopped() {
                return None;
            }
            let req = with_body_field(&base, json, &ufield, name)?;
            let resp = cx.send(req.as_bytes())?;
            let says = login_answer(&resp, &[&[name, &bad_pw][..], &taken_out[..]].concat());
            // A limit on requests says nothing about the name.
            (!throttle_answer(&resp)).then_some((says, req, resp))
        };
        let (Some(nobody), Some(nobody_else)) = (ask(&unknown), ask(&named(&rnd_letters(5))))
        else {
            return;
        };
        if nobody.0 != nobody_else.0 {
            return;
        }
        let mut found = None;
        // Another check may change the accounts meanwhile: one answer that does
        // not fit is asked again, and then has to fit twice. Not at a sign-up,
        // where asking makes the account.
        let attempts = if sign_up(&cx.entry.path) {
            1
        } else {
            NAME_ATTEMPTS
        };
        'names: for name in &names {
            let letters = name.split('@').next().unwrap_or_default().chars().count();
            for attempt in 1..=attempts {
                let Some(first) = ask(name) else { return };
                if first.0 == nobody.0 {
                    continue 'names;
                }
                let mut fits = true;
                for _ in 0..attempt.min(2) {
                    let (Some(again), Some(control)) =
                        (ask(name), ask(&named(&rnd_letters(letters.max(3)))))
                    else {
                        return;
                    };
                    fits = again.0 == first.0 && control.0 == nobody.0;
                    if !fits {
                        break;
                    }
                }
                if fits {
                    found = Some((name.clone(), first));
                    break 'names;
                }
            }
        }
        let Some((known, first)) = found else {
            return;
        };
        let (k1, u1) = (&first.0, &nobody.0);
        let what = if k1.0 != u1.0 {
            format!(
                "status {} for the existing account and {} for one that cannot exist",
                k1.0, u1.0
            )
        } else if k1.1 != u1.1 {
            format!(
                "a redirect to <b>{}</b> for the existing account and to <b>{}</b> for one that cannot exist",
                util::html_encode(&k1.1),
                util::html_encode(&u1.1)
            )
        } else {
            "a different message for the existing account than for one that cannot exist"
                .to_string()
        };
        let kind = if pw.is_some() {
            "login"
        } else {
            "account recovery request"
        };
        let mut i = mk(
            "medium",
            self.issue(),
            &cx.entry,
            format!(
                "The {kind} was sent with the username <b>{}</b> and with <b>{}</b>{}. The two answers differ: {what}. The first was given again for the same name, the second for other made-up names. An attacker can tell which accounts exist.",
                util::html_encode(&known),
                util::html_encode(&unknown),
                if pw.is_some() {
                    ", with a wrong password in both"
                } else {
                    ""
                }
            ),
        );
        i.confidence = "Firm".into();
        cx.report(vec![i.with_evidence(vec![
            ScanEvidence::new(first.1.as_bytes(), Some(&first.2)),
            ScanEvidence::new(nobody.1.as_bytes(), Some(&nobody.2)),
        ])]);
    }
}

/// Client-IP headers a reverse proxy may set, beyond the X-Forwarded-For
/// Burp's own check diffs.
const CLIENT_IP_SHOWN_HEADERS: [&str; 5] = [
    "X-Real-IP",
    "True-Client-IP",
    "X-Client-IP",
    "CF-Connecting-IP",
    "X-Cluster-Client-IP",
];

/// Where `resp` shows `ip` other than on a line that also names `header`
/// (a page echoing the request's headers reflects the value without using
/// it as the client's address).
fn ip_shown(resp: &[u8], ip: &str, header: &str) -> bool {
    let body = String::from_utf8_lossy(resp);
    let h = header.to_ascii_lowercase();
    body.lines()
        .any(|l| l.contains(ip) && !l.to_ascii_lowercase().contains(&h))
}

/// Spoofable client IP address, header-reading half (WebProbe extra: Burp
/// diffs X-Forwarded-For only). Two documentation addresses are sent in
/// one client-IP header after another; reported when the page shows each
/// address back as the client's (not on a line naming the header), while
/// the same address in a header of no meaning is not shown, so a page that
/// echoes every header does not count.
pub struct ClientIpHeaderShown;

impl RequestCheck for ClientIpHeaderShown {
    fn id(&self) -> &'static str {
        "active.client-ip-header-shown"
    }
    fn issue(&self) -> &'static str {
        "Spoofable client IP address"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !cx.runs(self.issue())
        {
            return;
        }
        let n = |s: &str| {
            s.bytes()
                .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32))
        };
        let tag = util::rnd_id(6);
        let a = format!("203.0.113.{}", 10 + n(&tag) % 200);
        let b = format!("198.51.100.{}", 10 + n(&format!("{tag}b")) % 200);
        let control = with_request_header(&cx.req, "X-Wp-Unrelated", &a);
        let Some(cresp) = cx.send(control.as_bytes()) else {
            return;
        };
        if String::from_utf8_lossy(&cresp).contains(&a) {
            return;
        }
        for h in CLIENT_IP_SHOWN_HEADERS {
            if cx.stopped() {
                return;
            }
            let ra = with_request_header(&cx.req, h, &a);
            let Some(resp_a) = cx.send(ra.as_bytes()) else {
                return;
            };
            if !ip_shown(&resp_a, &a, h) {
                continue;
            }
            let rb = with_request_header(&cx.req, h, &b);
            let Some(resp_b) = cx.send(rb.as_bytes()) else {
                return;
            };
            if !ip_shown(&resp_b, &b, h) || String::from_utf8_lossy(&resp_b).contains(&a) {
                continue;
            }
            let mut i = mk(
                "info",
                self.issue(),
                &cx.entry,
                format!(
                    "The page shows the address sent in the <b>{h}</b> header as the client's: <b>{a}</b> and then <b>{b}</b> were each shown back, while the same address in a header of no meaning was not. Any client can set this header, so the application's idea of the client's address can be spoofed."
                ),
            );
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![
                ScanEvidence::new(ra.as_bytes(), Some(&resp_a)),
                ScanEvidence::new(rb.as_bytes(), Some(&resp_b)),
            ])]);
            return;
        }
    }
}

pub const RESET_TOKEN_LEAK_ISSUE: &str = "Password reset token disclosed in response";
pub const RESET_RATE_ISSUE: &str = "Password reset requests not rate limited";

/// A password field.
pub(super) fn password_field(k: &str) -> bool {
    PASSWORD_FIELDS.contains(&k.to_ascii_lowercase().as_str())
}

/// A field naming the account (username, email, ...).
pub(super) fn reset_user_field(k: &str) -> bool {
    USER_FIELDS.contains(&k.to_ascii_lowercase().as_str())
}

/// A password reset request: a POST to a reset, forgot or recover path with
/// a username or email field.
pub(super) fn reset_request(cx: &ScanCtx) -> bool {
    let path = cx.entry.path.to_ascii_lowercase();
    cx.req.starts_with("POST ")
        && ["reset", "forgot", "recover"]
            .iter()
            .any(|w| path.contains(w))
        && body_fields(&cx.req).is_some_and(|(_, f)| {
            f.iter()
                .any(|(k, _)| USER_FIELDS.contains(&k.to_ascii_lowercase().as_str()))
        })
}

/// Token-named values in a JSON (or `name=value`) response body, CSRF
/// tokens left out: (name, value) with a value of 16 or more characters.
fn token_values(resp: &[u8]) -> Vec<(String, String)> {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let named = |k: &str| {
        let k = k.to_ascii_lowercase();
        k.contains("token") && !k.contains("csrf") && !k.contains("xsrf")
    };
    let mut out = Vec::new();
    if let Ok(serde_json::Value::Object(m)) = serde_json::from_str::<serde_json::Value>(&body) {
        for (k, v) in m {
            if let Some(v) = v.as_str()
                && named(&k)
                && v.len() >= 16
            {
                out.push((k, v.to_string()));
            }
        }
    }
    out
}

/// An answer that already says requests are being limited ("too many
/// requests", "try again later"): when the original request was itself
/// throttled, more of the same answer says nothing about a missing limit.
pub(super) fn throttle_answer(resp: &[u8]) -> bool {
    let p = util::parse_http(resp);
    if p.status.trim() == "429" {
        return true;
    }
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).to_ascii_lowercase();
    [
        "too many",
        "try again later",
        "rate limit",
        "throttl",
        "slow down",
    ]
    .iter()
    .any(|w| body.contains(w))
}

/// Password reset request checks (WebProbe extras): the reset token in the
/// request's own response (a token-named value that changes with every
/// request, CSRF tokens left out), and requests not rate limited (six more
/// requests all answered like the original one).
pub struct PasswordResetRequest;

impl RequestCheck for PasswordResetRequest {
    fn id(&self) -> &'static str {
        "active.password-reset-request"
    }
    fn issue(&self) -> &'static str {
        RESET_TOKEN_LEAK_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || !reset_request(cx) {
            return;
        }
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        let sent: Vec<String> = body_fields(&cx.req)
            .map(|(_, f)| f.into_iter().map(|(_, v)| v).collect())
            .unwrap_or_default();
        let sent: Vec<&str> = sent.iter().map(String::as_str).collect();
        let first = token_values(base);
        let mut issues = Vec::new();
        let mut answers = Vec::new();
        for _ in 0..6 {
            if cx.stopped() {
                return;
            }
            let Some(r) = cx.exchange_once(cx.req.as_bytes()).resp else {
                return;
            };
            answers.push(r);
        }
        let again = token_values(&answers[0]);
        if let Some((name, value)) = first
            .iter()
            .find(|(k, v)| again.iter().any(|(k2, v2)| k2 == k && v2 != v))
        {
            let mut i = mk(
                "high",
                RESET_TOKEN_LEAK_ISSUE,
                &cx.entry,
                format!(
                    "The response to the password reset request carries <b>{}</b> (<b>{}</b>), a value that changes with every request: the reset token itself. Anyone who can send the request for someone else's account gets the token that resets its password.",
                    util::html_encode(name),
                    util::html_encode(value)
                ),
            );
            i.confidence = "Firm".into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(cx.req.as_bytes(), Some(base))]));
        }
        let strip = |r: &[u8]| {
            let mut a = login_answer(r, &sent);
            for (_, v) in token_values(r) {
                a.2 = a.2.replace(&v, "");
            }
            a
        };
        let b = strip(base);
        if (200..300).contains(&b.0)
            && !throttle_answer(base)
            && answers.iter().all(|r| strip(r) == b)
        {
            let mut i = mk(
                "low",
                RESET_RATE_ISSUE,
                &cx.entry,
                "The password reset request was sent six more times in a row and every answer was the original's: nothing limits how often a reset can be asked for, so an attacker can flood an account's mailbox or try reset tokens at will.".to_string(),
            );
            i.confidence = "Firm".into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(
                cx.req.as_bytes(),
                Some(&answers[answers.len() - 1]),
            )]));
        }
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

pub const AUTH_RATE_ISSUE: &str = "Authentication attempts not rate limited";

/// How many wrong guesses the authentication rate check sends.
const AUTH_GUESSES: usize = 10;
/// The longest a guess may take (a tarpit past this is a limit anyway).
const AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// A one-time code field: an OTP-like name with a value of 4 to 8 digits.
fn otp_field(k: &str, v: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["otp", "code", "totp", "mfa", "pin", "token2fa", "2fa"]
        .iter()
        .any(|w| k == *w || k.ends_with(&format!("_{w}")) || k.starts_with(&format!("{w}_")))
        && (4..=8).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_digit())
}

/// The field an authentication rate check guesses: a password next to a
/// user field, or a one-time code. (name, original value).
pub fn auth_guess_field(fields: &[(String, String)]) -> Option<(String, String)> {
    if fields.iter().any(|(k, _)| reset_user_field(k))
        && let Some((k, v)) = fields.iter().find(|(k, _)| password_field(k))
    {
        return Some((k.clone(), v.clone()));
    }
    fields
        .iter()
        .find(|(k, v)| otp_field(k, v))
        .map(|(k, v)| (k.clone(), v.clone()))
}

/// Whether `path` is where an account is made.
fn sign_up(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or_default();
    path.rsplit('/').any(|part| {
        let part: String = (part.chars().filter(char::is_ascii_alphabetic))
            .collect::<String>()
            .to_ascii_lowercase();
        ["register", "registration", "signup", "createaccount"]
            .iter()
            .any(|w| part.starts_with(w))
    })
}

/// A wrong guess shaped like `original`: digits for a code, letters and
/// digits for a password; never the original.
fn wrong_guess(original: &str) -> String {
    if !original.is_empty() && original.bytes().all(|b| b.is_ascii_digit()) {
        loop {
            let g: String = (0..original.len())
                .map(|_| char::from(b'0' + rand::random::<u8>() % 10))
                .collect();
            if g != original {
                return g;
            }
        }
    }
    format!("Wp{}7x", rnd_letters(10))
}

/// Whether a run of wrong-guess answers shows a limit: an answer that
/// stops matching the first (a lockout, a 429, a CAPTCHA page), a
/// Retry-After, answers that slow down (the last two at least 150 ms and
/// twice slower than the quickest of the first three), or failures held
/// back from the start (every guess at least 500 ms and five times the
/// original request's `base_ms`: a delay already at its cap).
pub fn auth_limited(
    answers: &[(u16, String, String)],
    retry_after: bool,
    ms: &[u128],
    base_ms: u128,
) -> bool {
    if retry_after || answers.iter().any(|a| a != &answers[0]) {
        return true;
    }
    let quickest = ms.iter().copied().min().unwrap_or(0);
    if !ms.is_empty() && quickest >= 500 && quickest >= base_ms.max(1) * 5 {
        return true;
    }
    if ms.len() >= 5 {
        let first = ms[..3].iter().copied().min().unwrap_or(0);
        let last = ms[ms.len() - 2..].iter().copied().min().unwrap_or(0);
        if last >= first + 150 && last >= first * 2 {
            return true;
        }
    }
    false
}

/// Authentication attempts not rate limited (WebProbe extra): a login
/// (user and password fields) or one-time-code request is sent with
/// [`AUTH_GUESSES`] wrong guesses for the same account. The first wrong
/// answer must differ from the original's (so the endpoint checks the
/// value); reported when every later guess is answered the same, with no
/// Retry-After and no growing delay.
pub struct AuthAttemptsNotRateLimited;

impl RequestCheck for AuthAttemptsNotRateLimited {
    fn id(&self) -> &'static str {
        "active.auth-rate-limit"
    }
    fn issue(&self) -> &'static str {
        AUTH_RATE_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || !cx.req.starts_with("POST ") {
            return;
        }
        let Some((json, fields)) = body_fields(&cx.req) else {
            return;
        };
        // Nothing is guessed at a sign-up: the second time the account exists.
        if sign_up(&cx.entry.path) {
            return;
        }
        let Some((field, original)) = auth_guess_field(&fields) else {
            return;
        };
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        let others: Vec<String> = fields
            .iter()
            .filter(|(k, _)| *k != field)
            .map(|(_, v)| v.clone())
            .collect();
        let base_answer = {
            let mut sent: Vec<&str> = others.iter().map(String::as_str).collect();
            sent.push(&original);
            login_answer(base, &sent)
        };
        // The original request timed the same way as the guesses: the
        // stored baseline's time includes waiting behind other requests.
        let Some((_, base_probe)) = cx.exchange_timed(cx.req.as_bytes(), AUTH_TIMEOUT) else {
            return;
        };
        let base_ms = u128::from(base_probe.elapsed_ms.min(cx.baseline.elapsed_ms.max(1)));
        let mut answers = Vec::new();
        let mut ms = Vec::new();
        let mut retry_after = false;
        let mut last = None;
        for i in 0..AUTH_GUESSES {
            if cx.stopped() {
                return;
            }
            let guess = wrong_guess(&original);
            let Some(req) = with_body_field(&cx.req, json, &field, &guess) else {
                return;
            };
            // The transport's own measurement: time spent queued behind the
            // scan's other requests is not the server's delay.
            let Some((up, probe)) = cx.exchange_timed(req.as_bytes(), AUTH_TIMEOUT) else {
                return;
            };
            let Some(r) = up.resp else {
                return;
            };
            ms.push(u128::from(probe.elapsed_ms));
            let mut sent: Vec<&str> = others.iter().map(String::as_str).collect();
            sent.push(&guess);
            let a = login_answer(&r, &sent);
            // The endpoint must tell a wrong value from the original one.
            if i == 0 && a == base_answer {
                return;
            }
            retry_after |= util::get_header(&util::parse_http(&r).headers, "Retry-After").is_some();
            answers.push(a);
            last = Some((req, r));
            cx.progress();
        }
        if auth_limited(&answers, retry_after, &ms, base_ms) {
            return;
        }
        let Some((req, r)) = last else {
            return;
        };
        let mut i = mk(
            "low",
            AUTH_RATE_ISSUE,
            &cx.entry,
            format!(
                "The request was sent {AUTH_GUESSES} times in a row with a wrong value in <b>{}</b> for the same account, and every answer was the same rejection: no lockout, no 429, no Retry-After and no growing delay. Nothing limits how fast an attacker can guess {}.",
                util::html_encode(&field),
                if password_field(&field) {
                    "passwords"
                } else {
                    "the one-time code"
                }
            ),
        );
        i.confidence = "Firm".into();
        cx.report(vec![
            i.with_evidence(vec![ScanEvidence::new(req.as_bytes(), Some(&r))]),
        ]);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sign_up_is_known_by_its_path() {
        for path in ["/users/v1/register", "/sign-up?next=/", "/signup.php"] {
            assert!(super::sign_up(path), "{path}");
        }
        for path in ["/users/v1/login", "/sessions?from=/register", "/"] {
            assert!(!super::sign_up(path), "{path}");
        }
    }

    #[test]
    fn throttled_answers_are_recognised() {
        let r =
            |status: &str, body: &str| format!("HTTP/1.1 {status} X\r\n\r\n{body}").into_bytes();
        assert!(super::throttle_answer(&r("429", "")));
        assert!(super::throttle_answer(&r(
            "200",
            r#"{"error":"Too many reset requests, try again later"}"#
        )));
        assert!(!super::throttle_answer(&r(
            "200",
            r#"{"message":"If the account exists, a reset link has been sent."}"#
        )));
    }

    #[test]
    fn auth_rate_limits() {
        use super::{auth_guess_field, auth_limited, wrong_guess};
        let f = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            auth_guess_field(&f(&[("username", "alice"), ("password", "x")])),
            Some(("password".into(), "x".into()))
        );
        assert_eq!(
            auth_guess_field(&f(&[("email", "a@b"), ("otp", "424242")])),
            Some(("otp".into(), "424242".into()))
        );
        assert_eq!(auth_guess_field(&f(&[("password", "x")])), None);
        assert_eq!(auth_guess_field(&f(&[("code", "abc")])), None);
        let g = wrong_guess("424242");
        assert!(g.len() == 6 && g.bytes().all(|b| b.is_ascii_digit()) && g != "424242");
        assert!(wrong_guess("Wonderland").starts_with("Wp"));
        let no = (200u16, String::new(), "Invalid".to_string());
        let lock = (429u16, String::new(), "Too many".to_string());
        let same = vec![no.clone(); 10];
        let flat = vec![1u128; 10];
        assert!(!auth_limited(&same, false, &flat, 1));
        assert!(auth_limited(&same, true, &flat, 1));
        let mut locked = same.clone();
        locked[5] = lock;
        assert!(auth_limited(&locked, false, &flat, 1));
        let slow: Vec<u128> = (0..10)
            .map(|k| if k > 2 { 60 * (k - 2) } else { 1 })
            .collect();
        assert!(auth_limited(&same, false, &slow, 1));
        let jitter = vec![20, 25, 22, 30, 28, 40, 35, 30, 45, 38];
        assert!(!auth_limited(&same, false, &jitter, 20));
        // A delay already at its cap: every failure 2.4 s, the login 1 ms.
        assert!(auth_limited(&same, false, &[2400; 10], 1));
        // A slow server, not a slow failure: the original was as slow.
        assert!(!auth_limited(&same, false, &[900; 10], 800));
    }

    #[test]
    fn reset_tokens_are_named_values_not_csrf_tokens() {
        let r = |b: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        assert_eq!(
            token_values(&r(
                r#"{"message":"sent","resetToken":"2896e5343751be9ada04a5cdbd625a8c"}"#
            )),
            vec![(
                "resetToken".to_string(),
                "2896e5343751be9ada04a5cdbd625a8c".to_string()
            )]
        );
        assert!(token_values(&r(r#"{"csrfToken":"a57bc161cddf8408095c21789b851872"}"#)).is_empty());
    }

    #[test]
    fn an_echoed_header_line_is_not_the_address_shown() {
        assert!(ip_shown(
            b"HTTP/1.1 200 OK\r\n\r\nSigned in from 203.0.113.9",
            "203.0.113.9",
            "X-Real-IP"
        ));
        assert!(!ip_shown(
            b"HTTP/1.1 200 OK\r\n\r\nX-Real-Ip: 203.0.113.9\nAccept: */*",
            "203.0.113.9",
            "X-Real-IP"
        ));
    }

    #[test]
    fn login_answers_lose_echoes_and_request_ids() {
        let r = |st: &str, b: &str| {
            format!("HTTP/1.1 {st}\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        let sent = ["alice", "wpnouserab12cd34", "WpWrongab12cd34!"];
        assert_eq!(
            login_answer(
                &r(
                    "200 OK",
                    r#"{"message":"Invalid username or password for alice","request":"d8b27135fb77b572"}"#
                ),
                &sent
            ),
            login_answer(
                &r(
                    "200 OK",
                    r#"{"message":"Invalid username or password for wpnouserab12cd34","request":"480176315733afef"}"#
                ),
                &sent
            )
        );
        assert_ne!(
            login_answer(
                &r("401 Unauthorized", r#"{"error":"BAD_CREDENTIALS"}"#),
                &sent
            ),
            login_answer(
                &r("401 Unauthorized", r#"{"error":"USER_NOT_FOUND"}"#),
                &sent
            )
        );
        let form = "POST /l HTTP/1.1\r\nHost: t\r\nContent-Length: 30\r\n\r\nusername=alice&password=secret";
        let (json, f) = body_fields(form).expect("form");
        assert!(!json && f[0] == ("username".into(), "alice".into()));
        let out = with_body_field(form, false, "username", "a b").expect("set");
        assert!(
            out.ends_with("username=a%20b&password=secret")
                || out.ends_with("username=a+b&password=secret")
        );
        let j = "POST /l HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"email\":\"a@b.c\"}";
        assert!(
            with_body_field(j, true, "email", "x@y.z")
                .expect("json")
                .ends_with(r#"{"email":"x@y.z"}"#)
        );
    }

    use super::*;

    fn page(head: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_host_used_as_a_url_authority_is_found_but_not_one_in_text() {
        let e = "evil.example";
        // BurpSy /hh/home, /hh/redirect and /hh/fwd.
        assert!(
            host_used_in_urls(
                &page(
                    "",
                    r#"<script src="//evil.example/static/app.js"></script>"#
                ),
                e
            )
            .is_some()
        );
        assert!(
            host_used_in_urls(&page("Location: http://evil.example/hh/home\r\n", ""), e).is_some()
        );
        assert!(
            host_used_in_urls(
                &page("", r#"<a href="http://evil.example/hh/account">x</a>"#),
                e
            )
            .is_some()
        );
        // The safe twins: in text, or inside another URL's query.
        assert!(host_used_in_urls(
            &page("", r#"<p>Served for host evil.example. <a href="https://app.example.test/login?next=//evil.example/hh/home">Sign in</a></p>"#),
            e
        )
        .is_none());
        assert!(
            host_used_in_urls(
                &page("Location: /hh/home\r\n", "(requested host evil.example)"),
                e
            )
            .is_none()
        );
    }

    #[test]
    fn a_header_is_replaced_or_added() {
        let r = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(
            with_request_header(r, "host", "b.test"),
            "GET / HTTP/1.1\r\nhost: b.test\r\n\r\n"
        );
        assert_eq!(
            with_request_header(r, "X-Forwarded-Host", "b.test"),
            "GET / HTTP/1.1\r\nX-Forwarded-Host: b.test\r\nHost: a.test\r\n\r\n"
        );
    }
}
