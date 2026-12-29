//! Session management checks on a login request (WebProbe extras, run only
//! with "WebProbe extra checks" on).
//!
//! A login is a POST with a username and a password field whose answer
//! sets a cookie. The check first finds a page that shows the signed-in
//! user: a sibling of the login (`me`, `profile`, `home`, `account`,
//! `dashboard`) or a page beside it in the site map. The page must name the
//! user with the fresh cookie and not with a made-up one, so a page that
//! names the user to anyone is never used. Then:
//!
//! - Predictable session token: four logins' tokens, decoded (hex,
//!   base64url or plain), differ only in one number. Either it moves by a
//!   fixed step and the next login's token is the one predicted from it,
//!   or it is a Unix time (s, ms or us) at a steady offset from the
//!   scanner's clock. A login can wait for its turn, so the token's time is
//!   compared with the whole span between sending and answer.
//! - Session fixation: a login sent with a made-up cookie value, and that
//!   value then opens the user's page. Many applications refuse a value they
//!   did not issue but keep one they gave to a visitor, so that is tried as
//!   well: the cookies of a visitor open a page after the login that they did
//!   not open before.
//! - Session not invalidated after logout: the sibling logout (same path
//!   with `logout`, or `action=logout`) expires the cookie, yet the old
//!   value still opens the user's page.

use super::*;
use webprobe_session::history::Which;

pub const SESSION_PREDICT_ISSUE: &str = "Predictable session token";
pub const SESSION_FIXATION_ISSUE: &str = "Session fixation";
pub const SESSION_LOGOUT_ISSUE: &str = "Session not invalidated after logout";

/// The cookies a response sets: name, value, and whether it expires them.
pub fn set_cookies(resp: &[u8]) -> Vec<(String, String, bool)> {
    let p = util::parse_http(resp);
    p.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| {
            let mut parts = v.split(';');
            let (name, value) = parts.next()?.split_once('=')?;
            let attrs: Vec<String> = parts.map(|a| a.trim().to_ascii_lowercase()).collect();
            let expired = value.trim().is_empty()
                || attrs.iter().any(|a| {
                    a.strip_prefix("max-age=")
                        .and_then(|n| n.trim().parse::<i64>().ok())
                        .is_some_and(|n| n <= 0)
                        || a.strip_prefix("expires=").is_some_and(|d| {
                            d.contains("1970") || d.contains("1969") || d.contains(" 2000 ")
                        })
                });
            Some((name.trim().to_string(), value.trim().to_string(), expired))
        })
        .collect()
}

/// `raw` re-aimed at `target` (path and query) with `method`, its Cookie
/// header set to `name=value`, and `body` (form-less when None).
fn aimed(
    raw: &str,
    method: &str,
    target: &str,
    cookie: Option<(&str, &str)>,
    body: Option<&str>,
) -> String {
    let (head, old_body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let version = first.rsplit(' ').next().unwrap_or("HTTP/1.1");
    let body = body.unwrap_or(if method == "GET" { "" } else { old_body });
    let mut out = format!("{method} {target} {version}\r\n");
    for l in lines {
        let n = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if n == "cookie" || n == "content-length" || (body.is_empty() && n == "content-type") {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    if let Some((k, v)) = cookie {
        out.push_str(&format!("Cookie: {k}={v}\r\n"));
    }
    if !body.is_empty() || method != "GET" {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

/// The request target of `raw`.
fn target_of(raw: &str) -> String {
    raw.split(' ').nth(1).unwrap_or("/").to_string()
}

/// Pages that may show the signed-in user, and the logout, for a login at
/// `target`: siblings by name, or the same path with `action=`.
pub fn siblings(target: &str, word: &str) -> Vec<String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut out = Vec::new();
    if query.contains("action=") {
        let q: Vec<String> = query
            .split('&')
            .map(|kv| {
                if kv.starts_with("action=") {
                    format!("action={word}")
                } else {
                    kv.to_string()
                }
            })
            .collect();
        out.push(format!("{path}?{}", q.join("&")));
        out.push(format!("{}/{word}", path.trim_end_matches('/')));
    }
    if let Some((dir, last)) = path.rsplit_once('/')
        && last.to_ascii_lowercase().contains("login")
    {
        out.push(format!("{dir}/{word}"));
    }
    out
}

/// A decoded token split into its text and its numbers.
fn shape(tok: &str) -> (String, Vec<u128>) {
    let decoded = decode(tok);
    let mut text = String::new();
    let mut nums = Vec::new();
    let mut cur = String::new();
    for c in decoded.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() {
            cur.push(c);
        } else {
            if !cur.is_empty() {
                nums.push(cur.parse::<u128>().unwrap_or(0));
                text.push('#');
                cur.clear();
            }
            text.push(c);
        }
    }
    (text, nums)
}

/// `tok` as text: hex or base64url decoded when that gives printable text.
fn decode(tok: &str) -> String {
    let printable = |b: &[u8]| !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c));
    if tok.len().is_multiple_of(2) && tok.len() >= 4 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
        let b: Vec<u8> = (0..tok.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&tok[i..i + 2], 16).ok())
            .collect();
        if printable(&b) {
            return String::from_utf8_lossy(&b).into_owned();
        }
    }
    if tok.len() >= 6
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        let mut t = tok.replace('-', "+").replace('_', "/");
        while !t.len().is_multiple_of(4) {
            t.push('=');
        }
        if let Ok(b) = util::b64_decode(&t)
            && printable(&b)
        {
            return String::from_utf8_lossy(&b).into_owned();
        }
    }
    tok.to_string()
}

/// `tok` with its numbers replaced, in the same encoding.
fn rebuild(tok: &str, nums: &[u128]) -> String {
    let decoded = decode(tok);
    let mut out = String::new();
    let mut it = nums.iter();
    let mut in_num = false;
    for c in decoded.chars() {
        if c.is_ascii_digit() {
            if !in_num {
                out.push_str(&it.next().map(u128::to_string).unwrap_or_default());
                in_num = true;
            }
        } else {
            in_num = false;
            out.push(c);
        }
    }
    if decoded == tok {
        out
    } else if tok.chars().all(|c| c.is_ascii_hexdigit()) && tok.len() == decoded.len() * 2 {
        out.bytes().map(|b| format!("{b:02x}")).collect()
    } else {
        util::b64_encode(out.as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_")
    }
}

/// What the tokens' shape says: the one varying number's index and either
/// a fixed step or a clock offset (in the number's own unit).
#[derive(Debug, PartialEq)]
pub enum Pattern {
    Step { index: usize, step: i128 },
    Clock { unit: &'static str },
}

/// When a login was sent and when its answer was in: the scanner's Unix
/// time in microseconds. Its token was issued somewhere in between. In a
/// busy scan a request can wait seconds for its turn, so the span's middle
/// says little about when that was.
pub type Issued = (u128, u128);

/// How far the offsets of a clock's tokens may lie apart beyond what the
/// logins' own spans explain, in microseconds.
const CLOCK_SPREAD_US: i128 = 2_000_000;

/// The pattern in `tokens`, given when each was issued.
pub fn pattern(tokens: &[String], issued: &[Issued]) -> Option<Pattern> {
    let shapes: Vec<(String, Vec<u128>)> = tokens.iter().map(|t| shape(t)).collect();
    let first = &shapes.first()?.0;
    if shapes
        .iter()
        .any(|(t, n)| t != first || n.len() != shapes[0].1.len())
    {
        return None;
    }
    let varying: Vec<usize> = (0..shapes[0].1.len())
        .filter(|&i| shapes.iter().any(|(_, n)| n[i] != shapes[0].1[i]))
        .collect();
    let &[index] = varying.as_slice() else {
        return None;
    };
    let vals: Vec<u128> = shapes.iter().map(|(_, n)| n[index]).collect();
    for (unit, div) in [("s", 1_000_000u128), ("ms", 1_000), ("us", 1)] {
        // The lowest and the highest offset from our clock that each token
        // allows. One clock issued them all if some offset fits every one.
        let offs: Vec<(i128, i128)> = vals
            .iter()
            .zip(issued)
            .map(|(v, (sent, answered))| {
                let told = (*v as i128).saturating_mul(div as i128);
                (
                    told.saturating_sub(*answered as i128),
                    told.saturating_sub(*sent as i128),
                )
            })
            .collect();
        let near = offs.iter().all(|(low, high)| {
            low.saturating_abs().max(high.saturating_abs()) < 86_400 * 1_000_000
        });
        let apart = offs
            .iter()
            .map(|o| o.0)
            .max()?
            .saturating_sub(offs.iter().map(|o| o.1).min()?);
        if near && apart <= CLOCK_SPREAD_US {
            return Some(Pattern::Clock { unit });
        }
    }
    let steps: Vec<i128> = vals
        .windows(2)
        .map(|w| w[1] as i128 - w[0] as i128)
        .collect();
    // Other checks may log in between two of ours, so a gap can span a few
    // steps: the step is the gaps' common divisor, every gap at most
    // MAX_SKIPPED_STEPS of it and all in one direction.
    if steps.contains(&0) || !(steps.iter().all(|s| *s > 0) || steps.iter().all(|s| *s < 0)) {
        return None;
    }
    let step = steps.iter().fold(0i128, |g, s| gcd(g, s.abs())) * steps[0].signum();
    // Random numbers are almost never a few steps apart every time, so
    // step 1 with small gaps is a counter too.
    steps
        .iter()
        .all(|s| s / step <= MAX_SKIPPED_STEPS)
        .then_some(Pattern::Step { index, step })
}

/// Most steps one gap between our logins may span: other checks log in
/// between ours (every payload that keeps the login valid). Random numbers
/// are practically never this close every time.
const MAX_SKIPPED_STEPS: i128 = 1000;

fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Whether `next` is `last` moved on by one to [`MAX_SKIPPED_STEPS`] steps.
pub fn follows(last: &str, next: &str, index: usize, step: i128) -> bool {
    (1..=MAX_SKIPPED_STEPS).any(|k| predict_next(last, index, step * k) == next)
}

/// Whether one more login can settle the step. Other checks log in between
/// ours, so two gaps can both be, say, an even number of steps: the step
/// taken from them is twice the real one, and the token that follows does
/// not fit it although the tokens do count (#2183).
pub fn step_unsettled(tokens: &[String], issued: &[Issued]) -> bool {
    let n = tokens.len();
    if n < 4 {
        return false;
    }
    let Some(Pattern::Step { index, step }) = pattern(&tokens[..n - 1], &issued[..n - 1]) else {
        return false;
    };
    !follows(&tokens[n - 2], &tokens[n - 1], index, step)
        && matches!(pattern(tokens, issued), Some(Pattern::Step { .. }))
}

/// Logins sent beyond the first five while [`step_unsettled`].
const FURTHER_LOGINS: usize = 4;

/// The token predicted to follow `last` under a step pattern.
pub fn predict_next(last: &str, index: usize, step: i128) -> String {
    let (_, mut nums) = shape(last);
    nums[index] = (nums[index] as i128 + step).max(0) as u128;
    rebuild(last, &nums)
}

fn now_us() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros())
        .unwrap_or(0)
}

/// Session management on a login request.
pub struct SessionManagement;

impl RequestCheck for SessionManagement {
    fn id(&self) -> &'static str {
        "active.session-management"
    }
    fn issue(&self) -> &'static str {
        SESSION_PREDICT_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || !cx.entry.method.eq_ignore_ascii_case("POST") {
            return;
        }
        let Some((json, fields)) = body_fields(&cx.req) else {
            return;
        };
        let user = fields
            .iter()
            .find(|(k, v)| !v.is_empty() && reset_user_field(k))
            .cloned();
        let password = fields
            .iter()
            .find(|(k, v)| !v.is_empty() && password_field(k));
        let (Some((user_field, mut user)), Some((password, _))) = (user, password) else {
            return;
        };
        let target = target_of(&cx.req);
        let key = format!(
            "session|{}|{}",
            cx.entry.host,
            target.split('?').next().unwrap_or("")
        );
        if !cx.state().openapi_hosts.lock().insert(key) {
            return;
        }
        // The form as crawled holds made-up values. The scan's own account,
        // when it has one, gets a login that succeeds.
        let mut own = cx.clone();
        if let Some(account) = crate::crawl_login::own_account(&cx.shared)
            && let Some(req) = with_body_field(&cx.req, json, &user_field, &account.username)
            && let Some(req) = with_body_field(&req, json, password, &account.password)
        {
            own.req = req;
            user = account.username;
        }
        if !self.audit(&own, &user, &target) {
            visitors_session_kept(&own, &target);
        }
    }
}

/// Cookies a server gives a visitor at `target`, as a Cookie header has them.
fn visitors_cookies(send: &dyn Fn(&str) -> Option<Vec<u8>>, page: &str) -> Option<String> {
    let cookies: Vec<String> = set_cookies(&send(page)?)
        .into_iter()
        .filter(|(_, value, expired)| !expired && !value.is_empty())
        .map(|(name, value, _)| format!("{name}={value}"))
        .collect();
    (!cookies.is_empty()).then(|| cookies.join("; "))
}

/// A page for signed-in users only: it is shown, and does not ask for a
/// password.
fn is_shown(resp: &[u8]) -> bool {
    let p = util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).to_ascii_lowercase();
    let asks = ["type=\"password\"", "type='password'", "type=password"];
    p.status.trim().starts_with('2') && !asks.iter().any(|field| body.contains(field))
}

/// The path a login's answer leads to, on the same host.
fn landing(resp: &[u8], host: &str) -> Option<String> {
    let to = util::get_header(&util::parse_http(resp).headers, "Location")?;
    let path = match to.split_once("://") {
        Some((_, rest)) => {
            let (authority, _) = rest.split_once('/')?;
            if !authority.eq_ignore_ascii_case(host) {
                return None;
            }
            &rest[authority.len()..]
        }
        None => to.as_str(),
    };
    let path = path.split('#').next().unwrap_or(path);
    (path.starts_with('/') && !path.starts_with("//")).then(|| path.to_string())
}

/// Session fixation with cookies the server gave to a visitor. The login is
/// sent with them; when they, unchanged, then open the page it leads to, the
/// session was kept. The page must be closed to them before the login, and to
/// another visitor's cookies after it.
fn visitors_session_kept(cx: &ScanCtx, target: &str) {
    // As written: a session rule would sign the visitor in.
    let ctx = crate::net::SendContext::capture().for_session();
    let send = |raw: String| -> Option<Vec<u8>> {
        (!cx.stopped()).then(|| cx.exchange_with(raw.as_bytes(), &ctx).resp)?
    };
    let get = |page: &str, cookies: Option<&str>| {
        let cookies = cookies.and_then(|c| c.split_once('='));
        send(aimed(&cx.req, "GET", page, cookies, None))
    };
    let login = |cookies: &str| {
        let request = aimed(&cx.req, "POST", target, cookies.split_once('='), None);
        send(request.clone()).map(|resp| (request, resp))
    };
    let visitor = || visitors_cookies(&|page| get(page, None), target);
    let shown = |page: &str, cookies: &str| get(page, Some(cookies)).map(|r| is_shown(&r));
    // Where a login leads.
    let Some(first) = visitor() else { return };
    let Some((_, answer)) = login(&first) else {
        return;
    };
    let Some(page) = landing(&answer, &cx.host_hdr) else {
        return;
    };
    if shown(&page, &first) != Some(true) {
        return;
    }
    // From the start with a new visitor, and one who does not sign in.
    let (Some(victim), Some(other)) = (visitor(), visitor()) else {
        return;
    };
    if victim == other || shown(&page, &victim) != Some(false) {
        return;
    }
    let Some((request, answer)) = login(&victim) else {
        return;
    };
    let after = get(&page, Some(&victim));
    if !after.as_deref().is_some_and(is_shown) || shown(&page, &other) != Some(false) {
        return;
    }
    let h = util::html_encode;
    let names: Vec<&str> = victim
        .split("; ")
        .filter_map(|c| c.split('=').next())
        .collect();
    let mut i = mk(
        "high",
        SESSION_FIXATION_ISSUE,
        &cx.entry,
        format!(
            "The application does not give a new session when a user signs in. A visitor was given the cookie <b>{}</b>, which did not open <b>{}</b>. The login was sent with it, and the same unchanged value then opened that page. Another visitor's cookie still did not. An attacker who gets a victim to use a session the attacker knows takes it over once the victim logs in.",
            h(&names.join(", ")),
            h(&page)
        ),
    );
    i.confidence = "Firm".into();
    let open = aimed(&cx.req, "GET", &page, victim.split_once('='), None);
    cx.report(vec![i.with_evidence(vec![
        ScanEvidence::new(request.as_bytes(), Some(&answer)),
        ScanEvidence::new(open.as_bytes(), after.as_deref()),
    ])]);
}

impl SessionManagement {
    /// The checks that need the session of a login that names `user`. Whether
    /// session fixation was reported.
    fn audit(&self, cx: &ScanCtx, user: &str, target: &str) -> bool {
        // A fresh login: its session cookie.
        let login = |cookie: Option<(&str, &str)>| -> Option<(Vec<u8>, Issued)> {
            let t0 = now_us();
            let r = cx.send(aimed(&cx.req, "POST", target, cookie, None).as_bytes())?;
            Some((r, (t0, now_us())))
        };
        let Some((first, _)) = login(None) else {
            return false;
        };
        // Most logins redirect to the signed-in page. A refused one may do so
        // too; the page below tells whether the session is signed in.
        if !util::parse_http(&first).status.starts_with(['2', '3']) {
            return false;
        }
        let Some((name, value, _)) = set_cookies(&first)
            .into_iter()
            .find(|(_, v, e)| !e && v.len() >= 3)
        else {
            return false;
        };
        // The page that shows the user to this session, and only to it.
        let get = |path: &str, val: &str| {
            cx.send(aimed(&cx.req, "GET", path, Some((&name, val)), None).as_bytes())
        };
        let names_user = |r: &Option<Vec<u8>>| {
            r.as_deref().is_some_and(|r| {
                let p = util::parse_http(r);
                p.status.starts_with('2')
                    && String::from_utf8_lossy(&r[p.head_len.min(r.len())..]).contains(user)
            })
        };
        let made_up = util::rnd_id(32).to_ascii_lowercase();
        let mut pages: Vec<String> = ["me", "profile", "home", "account", "dashboard"]
            .iter()
            .flat_map(|w| siblings(target, w))
            .collect();
        let dir = target
            .split('?')
            .next()
            .unwrap_or("")
            .rsplit_once('/')
            .map(|(d, _)| format!("{d}/"))
            .unwrap_or_default();
        // Pages that were browsed, not the scan's own requests listed in
        // history (#1666).
        cx.shared.history.walk(Which::Proxied, |e| {
            let path = e.path();
            if e.host() == cx.entry.host
                && e.method() == "GET"
                && path.starts_with(&dir)
                && !path[dir.len()..].contains('/')
                && !pages.iter().any(|page| page == path)
            {
                pages.push(path.to_string());
            }
            std::ops::ControlFlow::Continue(())
        });
        let page = pages.into_iter().take(12).find(|p| {
            !cx.stopped() && names_user(&get(p, &value)) && !names_user(&get(p, &made_up))
        });
        let Some(page) = page else {
            return false;
        };
        let mut issues = Vec::new();
        let mut fixation = false;
        let h = util::html_encode;

        // Predictable token.
        let mut tokens = vec![value.clone()];
        let mut issued: Vec<Issued> = vec![(0, 0)];
        for sent in 0..4 + FURTHER_LOGINS {
            if sent >= 4 && !step_unsettled(&tokens[1..], &issued[1..]) {
                break;
            }
            let Some((r, t)) = login(None) else {
                return false;
            };
            if let Some((_, v, _)) = set_cookies(&r)
                .into_iter()
                .find(|(n, _, e)| *n == name && !e)
            {
                tokens.push(v);
                issued.push(t);
            }
        }
        // The first login's time is unknown (sent before timing); judge the rest.
        let (toks, times) = (&tokens[1..], &issued[1..]);
        if toks.len() >= 3 {
            match pattern(&toks[..toks.len() - 1], &times[..times.len() - 1]) {
                Some(Pattern::Step { index, step }) => {
                    let issued = &toks[toks.len() - 1];
                    if follows(&toks[toks.len() - 2], issued, index, step)
                        && names_user(&get(&page, issued))
                    {
                        let mut i = mk(
                            "high",
                            SESSION_PREDICT_ISSUE,
                            &cx.entry,
                            format!(
                                "Successive logins were given the session tokens {}. The token's number moves in steps of {step}, and the next token issued, <b>{}</b>, was one of the few predicted from the last before it was issued (it opens the signed-in page): an attacker can work out other users' session tokens.",
                                toks[..toks.len() - 1]
                                    .iter()
                                    .map(|t| format!("<b>{}</b>", h(t)))
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                h(issued)
                            ),
                        );
                        i.confidence = "Firm".into();
                        issues.push(i.with_evidence(vec![ScanEvidence::new(
                            cx.req.as_bytes(),
                            Some(&first),
                        )]));
                    }
                }
                Some(Pattern::Clock { unit }) if pattern(toks, times).is_some() => {
                    let mut i = mk(
                        "high",
                        SESSION_PREDICT_ISSUE,
                        &cx.entry,
                        format!(
                            "Successive logins were given the session tokens {}. Decoded, each holds the time it was issued (Unix time in {unit}), and nothing else in it changes: an attacker who knows roughly when someone logged in can work out their session token.",
                            toks.iter()
                                .map(|t| format!("<b>{}</b>", h(t)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                    i.confidence = "Firm".into();
                    issues.push(
                        i.with_evidence(vec![ScanEvidence::new(cx.req.as_bytes(), Some(&first))]),
                    );
                }
                _ => {}
            }
        }

        // Fixation.
        let planted = format!("wpfix{}", util::rnd_id(24).to_ascii_lowercase());
        if let Some((r, _)) = login(Some((&name, &planted))) {
            let reissued = set_cookies(&r)
                .into_iter()
                .any(|(n, v, _)| n == name && v != planted);
            if !reissued && names_user(&get(&page, &planted)) {
                fixation = true;
                let mut i = mk(
                    "high",
                    SESSION_FIXATION_ISSUE,
                    &cx.entry,
                    format!(
                        "The login was sent with the made-up session cookie <b>{name}={planted}</b>. The application kept that value and bound it to the signed-in user: <b>{}</b> then showed the user's account to it. An attacker who can plant a cookie in a victim's browser takes over the session once the victim logs in.",
                        h(&page)
                    ),
                );
                i.confidence = "Firm".into();
                issues.push(i.with_evidence(vec![ScanEvidence::new(
                    aimed(&cx.req, "POST", target, Some((&name, &planted)), None).as_bytes(),
                    Some(&r),
                )]));
            }
        }

        // Logout.
        if let Some((r, _)) = login(None)
            && let Some((_, live, _)) = set_cookies(&r)
                .into_iter()
                .find(|(n, _, e)| *n == name && !e)
            && names_user(&get(&page, &live))
        {
            for out in siblings(target, "logout") {
                let req = aimed(&cx.req, "POST", &out, Some((&name, &live)), Some(""));
                let Some(resp) = cx.send(req.as_bytes()) else {
                    continue;
                };
                let expired = set_cookies(&resp)
                    .into_iter()
                    .any(|(n, _, e)| n == name && e);
                if !expired {
                    continue;
                }
                if names_user(&get(&page, &live)) {
                    let mut i = mk(
                        "medium",
                        SESSION_LOGOUT_ISSUE,
                        &cx.entry,
                        format!(
                            "After <b>{}</b> logged the session out (it told the browser to drop the <b>{name}</b> cookie), the old cookie value still opened <b>{}</b> as the signed-in user: the session lives on at the server, and anyone holding the token can keep using it.",
                            h(&out),
                            h(&page)
                        ),
                    );
                    i.confidence = "Firm".into();
                    issues.push(
                        i.with_evidence(vec![ScanEvidence::new(req.as_bytes(), Some(&resp))]),
                    );
                }
                break;
            }
        }
        if !issues.is_empty() {
            cx.report(issues);
        }
        fixation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The issues on a login that binds the session cookie it is sent, or a
    /// new one, and answers with `status`. A wrong password gets the same
    /// answer but no signed-in session.
    fn login_issues(status: &'static str, password: &str) -> Vec<String> {
        use std::sync::Arc;
        use webprobe_support::sync::Mutex;
        let sessions = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |method, path, raw| {
            let sent = raw
                .split("Cookie: sid=")
                .nth(1)
                .and_then(|c| c.split("\r\n").next())
                .map(str::to_string);
            let mut sessions = sessions.lock();
            let (status, extra, body) = if method == "POST" && path == "/login" {
                let sid = sent.unwrap_or_else(|| util::rnd_id(32));
                let extra = format!("Set-Cookie: sid={sid}; Path=/\r\nLocation: /home\r\n");
                if raw.ends_with("password=secret") {
                    sessions.insert(sid);
                }
                (status, extra, "")
            } else if sent.is_some_and(|sid| sessions.contains(&sid)) {
                ("200 OK", String::new(), "Hello alice")
            } else {
                ("200 OK", String::new(), "Please sign in")
            };
            format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        shared
            .scan_cfg
            .extra_checks
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        let body = format!("username=alice&password={password}");
        cx.entry.method = "POST".into();
        cx.entry.path = "/login".into();
        cx.req = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        cx.parts = util::parse_http(cx.req.as_bytes());
        SessionManagement.run(&cx);
        let issues = shared.issues.lock();
        issues.iter().map(|i| i.name.clone()).collect()
    }

    /// Whether fixation is reported on a server like express-session: it takes
    /// only ids it issued, and answers a login with a redirect to a page that
    /// does not name the user. `renews`: a login gets a new id. `open`: the page
    /// is for everybody. The crawled form holds made-up values; `account` is
    /// whether the scan has one of its own.
    fn visitor_kept(renews: bool, open: bool, account: bool) -> bool {
        use std::collections::HashMap;
        use webprobe_support::sync::Mutex;
        let sessions = Mutex::new(HashMap::<String, bool>::new());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |method, path, raw| {
            let mut sessions = sessions.lock();
            let known = raw
                .split("Cookie: sid=")
                .nth(1)
                .and_then(|c| c.split("\r\n").next())
                .filter(|id| sessions.contains_key(*id))
                .map(str::to_string);
            let mut new = None;
            let mut issue = |sessions: &mut HashMap<String, bool>| {
                let id = util::rnd_id(32);
                sessions.insert(id.clone(), false);
                new = Some(id.clone());
                id
            };
            let mut id = known.unwrap_or_else(|| issue(&mut sessions));
            let (status, to) = if method == "POST" {
                if raw.ends_with("username=alice&password=secret") {
                    if renews {
                        id = issue(&mut sessions);
                    }
                    sessions.insert(id, true);
                    ("302 Found", "/start")
                } else {
                    ("302 Found", "/login?failed=1")
                }
            } else if path == "/start" && !open && !sessions[&id] {
                ("302 Found", "/login")
            } else {
                ("200 OK", "")
            };
            let cookie = new.map(|id| format!("Set-Cookie: sid={id}; Path=/\r\n"));
            let body = if path.starts_with("/login") {
                "<input type=\"password\" name=\"password\">"
            } else {
                "Your savings"
            };
            format!(
                "HTTP/1.1 {status}\r\n{}Location: {to}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                cookie.unwrap_or_default(),
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        (shared.scan_cfg.extra_checks).store(true, std::sync::atomic::Ordering::SeqCst);
        if account {
            let config = crate::scan_config::run_config(&shared);
            config.lock().crawl.login = Some(crate::crawl_login::LoginCredentials {
                username: "alice".into(),
                password: "secret".into(),
            });
        }
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.method = "POST".into();
        cx.entry.path = "/login".into();
        let body = "username=qgSuJuFS&password=madeup";
        cx.req = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        cx.parts = util::parse_http(cx.req.as_bytes());
        SessionManagement.run(&cx);
        let issues = shared.issues.lock();
        issues.iter().any(|i| i.name == SESSION_FIXATION_ISSUE)
    }

    #[test]
    fn a_visitors_session_that_a_login_keeps_is_reported() {
        assert!(visitor_kept(false, false, true));
    }

    #[test]
    fn a_new_session_an_open_page_or_a_failed_login_is_not() {
        assert!(!visitor_kept(true, false, true));
        assert!(!visitor_kept(false, true, true));
        assert!(!visitor_kept(false, false, false));
    }

    #[test]
    fn a_landing_page_is_on_the_same_host() {
        let to = |l: &str| {
            let r = format!("HTTP/1.1 302 Found\r\nLocation: {l}\r\n\r\n");
            landing(r.as_bytes(), "a.test:81")
        };
        assert_eq!(to("/home?x=1#top").as_deref(), Some("/home?x=1"));
        assert_eq!(to("http://a.test:81/home").as_deref(), Some("/home"));
        assert_eq!(to("http://b.test/home"), None);
        assert_eq!(to("//b.test/home"), None);
    }

    /// #2183: a counter that other checks also move. The first two gaps are
    /// even, so the step looks like 2 until more logins are seen.
    #[test]
    fn a_step_taken_from_even_gaps_is_settled_by_more_logins() {
        let tokens =
            |numbers: &[u32]| -> Vec<String> { numbers.iter().map(|n| format!("S-{n}")).collect() };
        // Any time that the numbers are far from: they count, not tell it.
        let clock = [(1_800_000_000_000_000u128, 1_800_000_000_000_000u128); 6];
        let unsettled = |numbers: &[u32]| step_unsettled(&tokens(numbers), &clock[..numbers.len()]);
        assert!(unsettled(&[4031, 4033, 4037, 4040]));
        assert!(!unsettled(&[4031, 4033, 4037, 4040, 4045]), "settled at 1");
        assert!(!unsettled(&[4031, 4033, 4037, 4039]), "it fits already");
        assert!(!unsettled(&[4031, 4033, 4037]), "too few to say");
        let random = ["S-81", "S-7", "S-90", "S-3"].map(String::from);
        assert!(!step_unsettled(&random, &clock[..4]), "no direction");
    }

    /// #1837: most logins answer with a redirect.
    #[test]
    fn a_login_that_redirects_is_tested_for_fixation() {
        assert_eq!(login_issues("200 OK", "secret"), [SESSION_FIXATION_ISSUE]);
        assert_eq!(
            login_issues("302 Found", "secret"),
            [SESSION_FIXATION_ISSUE]
        );
        // A refused login that redirects and sets a cookie as well.
        assert!(login_issues("302 Found", "wrong").is_empty());
    }

    #[test]
    fn token_patterns() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let at = |us: u128| (us, us);
        let t = [
            at(1_797_600_000_000_000),
            at(1_797_600_000_500_000),
            at(1_797_600_001_000_000),
        ];
        assert_eq!(
            pattern(&s(&["S-4001", "S-4002", "S-4003"]), &t),
            Some(Pattern::Step { index: 0, step: 1 })
        );
        assert_eq!(predict_next("S-4003", 0, 1), "S-4004");
        // Other logins in between: gaps of one and two steps of 37.
        assert_eq!(
            pattern(&s(&["acct-100", "acct-137", "acct-211"]), &t),
            Some(Pattern::Step { index: 0, step: 37 })
        );
        assert!(follows("acct-211", "acct-285", 0, 37));
        assert!(!follows("acct-211", "acct-290", 0, 37));
        // A counter with other logins in between.
        assert_eq!(
            pattern(&s(&["n-10", "n-11", "n-13"]), &t),
            Some(Pattern::Step { index: 0, step: 1 })
        );
        // Far apart: not a counter.
        assert_eq!(pattern(&s(&["n-10", "n-11", "n-91300"]), &t), None);
        assert_eq!(pattern(&s(&["n-10", "n-30", "n-20"]), &t), None);
        let enc = |n: u32| {
            util::b64_encode(format!("acct-{n}").as_bytes())
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        };
        let e = s(&[&enc(52037), &enc(52074), &enc(52111)]);
        assert_eq!(pattern(&e, &t), Some(Pattern::Step { index: 0, step: 37 }));
        assert_eq!(predict_next(&e[2], 0, 37), enc(52148));
        let now = 1_797_600_000_000_000u128;
        let hexed = |us: u128| {
            format!("t{us}")
                .bytes()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let c = s(&[&hexed(now + 10), &hexed(now + 900), &hexed(now + 2000)]);
        assert_eq!(
            pattern(&c, &[at(now), at(now + 880), at(now + 1990)]),
            Some(Pattern::Clock { unit: "us" })
        );
        // Logins that waited for their turn before they were sent: 5 s, not
        // at all, and 8 s. The spans' middles are 4 s apart.
        let late = s(&[
            &hexed(now + 5_000_000),
            &hexed(now + 5_010_007),
            &hexed(now + 13_010_000),
        ]);
        let waited = [
            (now, now + 5_002_000),
            (now + 5_002_000, now + 5_012_000),
            (now + 5_012_000, now + 13_012_000),
        ];
        assert_eq!(pattern(&late, &waited), Some(Pattern::Clock { unit: "us" }));
        // The same tokens from logins answered at once: no clock runs so.
        assert_eq!(
            pattern(&late, &[at(now), at(now + 10_000), at(now + 20_000)]),
            None
        );
        assert_eq!(
            pattern(&s(&["S-7001-123456", "S-7002-998877", "S-7003-000111"]), &t),
            None
        );
        assert_eq!(
            pattern(
                &s(&["a1b2c3d4e5f60718", "9f8e7d6c5b4a3921", "00112233aabbccdd"]),
                &t
            ),
            None
        );
    }

    #[test]
    fn siblings_and_cookies() {
        assert_eq!(
            siblings("/session/keep?action=login", "logout"),
            vec![
                "/session/keep?action=logout".to_string(),
                "/session/keep/logout".to_string()
            ]
        );
        assert_eq!(
            siblings("/session/fixation/login", "me"),
            vec!["/session/fixation/me".to_string()]
        );
        let r = b"HTTP/1.1 200 OK\r\nSet-Cookie: ksid=; Path=/session; Max-Age=0; HttpOnly\r\nSet-Cookie: a=b\r\n\r\n";
        assert_eq!(
            set_cookies(r),
            vec![
                ("ksid".into(), "".into(), true),
                ("a".into(), "b".into(), false)
            ]
        );
    }
}
