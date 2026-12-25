//! NX-7 against a loopback application: a login sets a session cookie and
//! returns a CSRF token that state-changing requests must echo.

use std::sync::Arc;

use serde_json::json;

use super::login_site_tests::*;
use super::*;

fn run_all(shared: &Arc<Shared>, items: &[HistEntry]) -> Vec<Arc<Row>> {
    let options = RunOptions {
        include_state_changing: true,
        ..RunOptions::default()
    };
    run(shared, items, options, &|_| true, &|| false).unwrap();
    current(shared).rows.clone()
}

fn verdicts(row: &Row) -> Vec<Verdict> {
    row.cells.iter().map(|c| c.verdict).collect()
}

/// Every message the section keeps, as text.
fn messages(section: &ProjectAuthz) -> String {
    section
        .rows
        .iter()
        .flat_map(|r| {
            std::iter::once(&r.original).chain(r.cells.iter().filter_map(|c| c.exchange.as_ref()))
        })
        .flat_map(|e| [&e.request, &e.response])
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .collect()
}

const SECRETS: [&str; 5] = ["sid-alice", "sid-bob", "csrf-alice", "csrf-bob", PASS];

#[test]
fn two_identities_log_in_and_their_replays_carry_their_own_values() {
    use Verdict::{Different, Refused, Same};
    let site = Site::start();
    let shared = site.both();
    let rows = run_all(
        &shared,
        &[
            site.entry("GET", "/account", 1),
            site.entry("POST", "/transfer", 2),
            site.entry("POST", "/reset", 3),
        ],
    );
    assert_eq!(verdicts(&rows[0]), [Same, Different, Refused]);
    assert_eq!(verdicts(&rows[1]), [Same, Same, Refused]);
    assert_eq!(verdicts(&rows[2]), [Same, Refused, Refused]);
    assert_eq!((site.logins("alice"), site.logins("bob")), (1, 1));
    let seen = site.seen();
    for user in ["alice", "bob"] {
        assert!(
            seen.iter().any(|r| r.starts_with("POST /transfer")
                && r.contains(&format!("sid=sid-{user}-1"))
                && r.contains(&format!("csrf-{user}-1-value"))),
            "{seen:?}"
        );
    }
    assert!(!rows[2].cells[1].note.contains("CSRF"), "it has a rule");

    // Nothing an identity signed in with is kept, in memory or on disk.
    let held = messages(&current(&shared));
    let text = serde_json::to_string(&*current(&shared)).unwrap();
    let back: ProjectAuthz = serde_json::from_str(&text).unwrap();
    for secret in SECRETS {
        assert!(!held.contains(secret), "{secret}: {held}");
        assert!(!messages(&back).contains(secret), "{secret}");
        assert!(!text.contains(secret), "{secret}");
        assert!(!back.identities.iter().any(|i| i.login.contains(secret)));
    }
    assert!(back.identities[0].login.contains(REDACTED));
    assert_eq!(back.identities[0].rules.len(), 1);
    // Reopened, the login is asked for again.
    replace(&shared, back);
    let again = run(
        &shared,
        &[site.entry("GET", "/account", 4)],
        RunOptions::default(),
        &|_| true,
        &|| false,
    );
    assert!(matches!(again, Err(AuthzError::Identity(_))));
}

#[test]
fn an_expired_session_logs_in_again_once() {
    let site = Site::start();
    let shared = site.both();
    let rows = run_all(
        &shared,
        &[
            site.entry("GET", "/account", 1),
            site.entry("GET", "/fresh", 2),
        ],
    );
    assert_eq!(rows[1].cells[0].verdict, Verdict::Same, "{:?}", rows[1]);
    assert_eq!((site.logins("alice"), site.logins("bob")), (2, 2));

    // A request that stays refused costs one more login, not one each time.
    let site = Site::start();
    let shared = site.both();
    let rows = run_all(
        &shared,
        &[
            site.entry("GET", "/closed", 1),
            site.entry("GET", "/closed", 2),
        ],
    );
    assert_eq!(rows[1].cells[0].verdict, Verdict::Refused);
    assert_eq!((site.logins("alice"), site.logins("bob")), (2, 2));
}

#[test]
fn a_failed_login_is_tried_once_and_nothing_is_replayed_for_it() {
    let site = Site::start();
    let shared = site.shared(json!([{"name": "admin", "login": site.login("alice", "wrong")}]));
    let rows = run_all(
        &shared,
        &[
            site.entry("GET", "/account", 1),
            site.entry("GET", "/account", 2),
        ],
    );
    for row in &rows {
        assert_eq!(row.cells[0].verdict, Verdict::Failed);
        assert!(row.cells[0].note.contains("401"), "{}", row.cells[0].note);
        assert!(row.cells[0].exchange.is_none());
    }
    let logins = site
        .seen()
        .iter()
        .filter(|r| r.starts_with("POST /login"))
        .count();
    assert_eq!(logins, 1);
}

#[test]
fn a_login_outside_the_scope_is_not_sent() {
    let site = Site::start();
    let other = Site::start();
    let shared = site.shared(json!([other.identity("admin", "alice")]));
    let rows = run_all(&shared, &[site.entry("GET", "/account", 1)]);
    assert_eq!(rows[0].cells[0].verdict, Verdict::Failed);
    assert!(other.seen().is_empty());
}

#[test]
fn a_refusal_for_a_missing_token_is_noted_until_a_rule_supplies_it() {
    let site = Site::start();
    let mut without = site.identity("admin", "alice");
    without["rules"] = json!([]);
    let shared = site.shared(json!([without]));
    let rows = run_all(&shared, &[site.entry("POST", "/transfer", 1)]);
    assert_eq!(rows[0].cells[0].verdict, Verdict::Refused);
    assert!(
        rows[0].cells[0].note.contains("CSRF token X-CSRF-Token"),
        "{}",
        rows[0].cells[0].note
    );
    let shared = site.shared(json!([site.identity("admin", "alice")]));
    let rows = run_all(&shared, &[site.entry("POST", "/transfer", 1)]);
    assert_eq!(rows[0].cells[0].verdict, Verdict::Same);
    assert!(!rows[0].cells[0].note.contains("CSRF"));
}

#[test]
fn the_login_is_kept_only_when_asked_and_can_come_from_the_environment() {
    let site = Site::start();
    let mut kept = site.identity("admin", "alice");
    kept["keep_login"] = json!(true);
    let shared = site.shared(json!([kept]));
    let text = serde_json::to_string(&*current(&shared)).unwrap();
    assert!(text.contains(PASS), "{text}");

    let mut identity = current(&shared).identities[0].clone();
    identity.login = values::redacted_login(&identity.login);
    assert!(!identity.login.contains(PASS), "{}", identity.login);
    assert!(values::login_script(&identity, &|_| None).is_err());
    identity.login_env = "AUTHZ_LOGIN".into();
    let script = site.login("alice", PASS);
    let env = |name: &str| (name == "AUTHZ_LOGIN").then(|| script.clone());
    let found = values::login_script(&identity, &env).unwrap();
    assert_eq!(found.as_deref(), Some(script.as_str()));
    assert!(values::login_script(&identity, &|_| None).is_err());
}

#[test]
fn rules_read_each_source_and_place_each_value() {
    let response = b"HTTP/1.1 200 OK\r\nX-Issued: header-value\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"access\":\"json-value\"}}";
    let rules: Vec<ValueRule> = serde_json::from_value(json!([
        {"name": "h", "from": "header", "expr": "X-Issued", "into": "parameter", "field": "a"},
        {"name": "j", "from": "json", "expr": "/data/access", "into": "header",
         "field": "Authorization", "format": "Bearer {value}"},
        {"name": "r", "from": "regex", "expr": "access\":\"(json)", "into": "placeholder", "field": "MARK"},
        {"name": "c", "from": "cookie", "expr": "sid", "into": "cookie"},
    ]))
    .unwrap();
    assert!(rules.iter().all(|r| r.problem().is_none()));
    let mut session = Session::default();
    session.jar.set_cookie("h.test", "/", "sid=cookie-value", 0);
    session.learn(&rules, response);
    assert_eq!(session.missing(&rules), None);
    let request = b"POST /p/MARK?a=old HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let out = String::from_utf8(session.apply(&rules, request, "h.test", false)).unwrap();
    assert!(out.starts_with("POST /p/json?a=header-value "), "{out}");
    assert!(
        out.contains("\r\nAuthorization: Bearer json-value\r\n"),
        "{out}"
    );
    assert!(out.contains("sid=cookie-value"), "{out}");
    for bad in [
        json!({"name": "x", "from": "regex", "expr": "no group"}),
        json!({"name": "x", "from": "json", "expr": "data"}),
        json!({"name": "x", "into": "header", "field": "X", "format": "Bearer"}),
    ] {
        let rule: ValueRule = serde_json::from_value(bad.clone()).unwrap();
        assert!(rule.problem().is_some(), "{bad}");
    }
}
