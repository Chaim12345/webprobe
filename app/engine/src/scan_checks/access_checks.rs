//! Broken access control across the sessions of one batch (WebProbe's own;
//! Burp has no issue type for it, so it runs only with WebProbe extra
//! checks on).
//!
//! Run once a batch's items are all audited, like the stored stage: only
//! then are the session cookies of every item known. For each item on an
//! administrative path:
//!
//! - captured with no cookie and no Authorization header, a 2xx page that
//!   is not a login form is an administrative page served to anyone;
//! - captured with a session cookie, the request is sent again with each
//!   other value of that cookie seen in the batch (another user's session)
//!   and without credentials. The same answer for the other session, while
//!   the anonymous answer differs, means the operation does not check who
//!   is asking beyond being logged in.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use webprobe_stored::stored::Item;

pub const ACCESS_CONTROL_ISSUE: &str = "Broken access control";

/// Other sessions tried per cookie.
const OTHER_SESSIONS: usize = 3;

/// A path segment naming an administrative area.
pub fn privileged_path(path: &str) -> bool {
    // Not "staff" or "internal": a staff directory or an internal-news
    // page is usually meant for everyone.
    const WORDS: [&str; 6] = [
        "admin",
        "manage",
        "superuser",
        "moderator",
        "backoffice",
        "sysop",
    ];
    path.split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .any(|seg| {
            let seg = seg.to_ascii_lowercase();
            WORDS.iter().any(|w| seg.contains(w))
        })
}

/// A cookie name that looks like it carries a session.
pub fn session_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sess", "sid", "auth", "token", "jwt", "login"]
        .iter()
        .any(|w| n.contains(w))
}

/// The cookies of a request's Cookie headers, as (name, value).
pub fn request_cookies(req: &str) -> Vec<(String, String)> {
    let head = req.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|c| c.split_once('='))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .filter(|(n, _)| !n.is_empty())
        .collect()
}

fn has_header(req: &str, name: &str) -> bool {
    let head = req.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .any(|(n, _)| n.trim().eq_ignore_ascii_case(name))
}

/// `req` with cookie `name` set to `value` (other cookies kept).
fn with_cookie(req: &str, name: &str, value: &str) -> String {
    let cookies: Vec<String> = request_cookies(req)
        .into_iter()
        .map(|(n, v)| {
            if n == name {
                format!("{n}={value}")
            } else {
                format!("{n}={v}")
            }
        })
        .collect();
    String::from_utf8_lossy(&util::replace_or_add_header(
        req.as_bytes(),
        "Cookie",
        &cookies.join("; "),
    ))
    .into_owned()
}

/// `req` without cookies or Authorization.
fn anonymous(req: &str) -> String {
    let r = util::remove_header(req.as_bytes(), "Cookie");
    String::from_utf8_lossy(&util::remove_header(&r, "Authorization")).into_owned()
}

/// (status, body) of a response.
fn answer(resp: &[u8]) -> (String, String) {
    let p = util::parse_http(resp);
    (
        p.status.trim().to_string(),
        String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned(),
    )
}

fn success(status: &str) -> bool {
    status.starts_with('2')
}

/// A page with a password field: a login form, which every administrative
/// area may show to anyone.
fn login_form(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    b.contains("type=\"password\"") || b.contains("type='password'") || b.contains("type=password")
}

/// The verdict for a request replayed with another user's session:
/// the captured answer, the other session's answer (with the two session
/// values swapped back) and the anonymous answer.
pub fn cross_session_verdict(
    own: &(String, String),
    other: &(String, String),
    anon: &(String, String),
) -> bool {
    success(&own.0) && !own.1.trim().is_empty() && other == own && anon != own
}

/// The verdict for an administrative request captured without credentials.
pub fn open_admin_verdict(ans: &(String, String)) -> bool {
    success(&ans.0) && !ans.1.trim().is_empty() && !login_form(&ans.1)
}

/// Report from a batch-end stage: issue types Burp lacks only with extra
/// checks on, and only issue types the scan configuration allows.
pub(super) fn report(shared: &Arc<Shared>, collect_gen: u64, mut issues: Vec<ScanIssue>) {
    if !crate::scan_config::run_extra_checks(shared) {
        issues.retain(|i| is_burp_issue(&i.name));
    }
    let issues: Vec<ScanIssue> = {
        let slot = crate::scan_config::run_config(shared);
        let config = slot.lock();
        issues
            .into_iter()
            .filter(|i| config.issue_allowed(&i.name, true))
            .collect()
    };
    if issues.is_empty() {
        return;
    }
    shared.scan.collect(collect_gen, &issues);
    add_issues(shared, issues);
}

/// The access-control stage of a batch: see the module documentation.
pub fn run_access_stage(shared: &Arc<Shared>, collect_gen: u64) {
    if !crate::scan_config::run_extra_checks(shared) {
        return;
    }
    {
        let slot = crate::scan_config::run_config(shared);
        let config = slot.lock();
        if !config.issue_allowed(ACCESS_CONTROL_ISSUE, true) {
            return;
        }
    }
    let items = shared.scan.run().stored.items();
    let mut sessions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in &items {
        for (n, v) in request_cookies(&item.req) {
            if session_cookie(&n) && !v.is_empty() {
                sessions.entry(n).or_default().insert(v);
            }
        }
    }
    let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
    let send = |item: &Item, req: &str| {
        let r = send_one(shared, item.https, &item.host, item.port, req.as_bytes());
        bump_progress(shared);
        r
    };
    let mut done = BTreeSet::new();
    for item in &items {
        if stopped() {
            return;
        }
        if !privileged_path(&item.entry.path) || !done.insert(item.req.clone()) {
            continue;
        }
        let own_cookies: Vec<(String, String)> = request_cookies(&item.req)
            .into_iter()
            .filter(|(n, v)| session_cookie(n) && !v.is_empty())
            .collect();
        if own_cookies.is_empty() {
            if has_header(&item.req, "Cookie") || has_header(&item.req, "Authorization") {
                continue;
            }
            let Some(resp) = send(item, &item.req) else {
                continue;
            };
            if open_admin_verdict(&answer(&resp)) {
                let mut issue = mk(
                    "high",
                    ACCESS_CONTROL_ISSUE,
                    &item.entry,
                    "This administrative page was requested with no cookie and no Authorization header, and it was served (a 2xx answer that is not a login form). Anyone can reach it; check whether it is meant to be public.",
                )
                .with_evidence(vec![ScanEvidence::new(item.req.as_bytes(), Some(&resp))]);
                issue.confidence = "Tentative".into();
                report(shared, collect_gen, vec![issue]);
            }
            continue;
        }
        'cookies: for (name, value) in own_cookies {
            let others: Vec<String> = sessions
                .get(&name)
                .map(|s| s.iter().filter(|v| **v != value).cloned().collect())
                .unwrap_or_default();
            for other in others.into_iter().take(OTHER_SESSIONS) {
                if stopped() {
                    return;
                }
                let Some(own) = send(item, &item.req) else {
                    continue 'cookies;
                };
                let own_ans = answer(&own);
                if !success(&own_ans.0) {
                    continue 'cookies;
                }
                let swapped = with_cookie(&item.req, &name, &other);
                let Some(theirs) = send(item, &swapped) else {
                    continue;
                };
                let mut their_ans = answer(&theirs);
                their_ans.1 = their_ans.1.replace(&other, &value);
                if their_ans != own_ans {
                    continue;
                }
                let Some(anon) = send(item, &anonymous(&item.req)) else {
                    continue;
                };
                if !cross_session_verdict(&own_ans, &their_ans, &answer(&anon)) {
                    continue;
                }
                let detail = format!(
                    "This administrative request was sent again with the <b>{}</b> cookie of another session seen in this scan (<b>{}</b>) instead of the captured one, and the answer was the same, while without credentials it was not. The operation checks that the caller is logged in but apparently not who the caller is or what role they have. Confirm that the other session belongs to a user without this privilege.",
                    util::html_encode(&name),
                    util::html_encode(&other)
                );
                let mut issue = mk("high", ACCESS_CONTROL_ISSUE, &item.entry, detail)
                    .with_evidence(vec![
                        ScanEvidence::new(swapped.as_bytes(), Some(&theirs)),
                        ScanEvidence::new(anonymous(&item.req).as_bytes(), Some(&anon)),
                    ]);
                issue.confidence = "Tentative".into();
                report(shared, collect_gen, vec![issue]);
                break 'cookies;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrative_paths_and_session_cookies() {
        assert!(privileged_path("/api/admin/users"));
        assert!(privileged_path("/fn/access/admin"));
        assert!(privileged_path("/manage/settings?x=1"));
        assert!(!privileged_path("/api/users/2"));
        assert!(!privileged_path("/ij/union/staff?name=alice"));
        assert!(!privileged_path("/search?q=admin"));
        assert!(
            session_cookie("sid") && session_cookie("PHPSESSID") && session_cookie("auth_token")
        );
        assert!(!session_cookie("theme"));
        let req = "GET / HTTP/1.1\r\nHost: a\r\nCookie: theme=dark; sid=s-alice\r\n\r\n";
        assert_eq!(
            request_cookies(req),
            vec![
                ("theme".to_string(), "dark".to_string()),
                ("sid".to_string(), "s-alice".to_string())
            ]
        );
        assert!(with_cookie(req, "sid", "s-bob").contains("Cookie: theme=dark; sid=s-bob\r\n"));
        assert!(!anonymous(req).contains("Cookie"));
    }

    #[test]
    fn verdicts() {
        let a = |s: &str, b: &str| (s.to_string(), b.to_string());
        let own = a("200", "{\"users\":3}");
        assert!(cross_session_verdict(&own, &own, &a("401", "no")));
        assert!(cross_session_verdict(
            &a("200", "{\"updated\":true}"),
            &a("200", "{\"updated\":true}"),
            &a("200", "{\"updated\":false}")
        ));
        assert!(!cross_session_verdict(
            &own,
            &a("403", "no"),
            &a("401", "no")
        ));
        assert!(
            !cross_session_verdict(&own, &own, &own),
            "a public page answers everyone alike"
        );
        assert!(!cross_session_verdict(
            &a("401", "x"),
            &a("401", "x"),
            &a("200", "y")
        ));
        assert!(open_admin_verdict(&a("200", "Admin panel: user list")));
        assert!(!open_admin_verdict(&a("401", "unauthorized")));
        assert!(!open_admin_verdict(&a(
            "200",
            "<form><input type=\"password\" name=p></form>"
        )));
    }
}
