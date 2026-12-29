//! Against the site of `site_tests`.

use std::sync::Arc;

use serde_json::json;

use super::site_tests::*;
use super::*;

fn test_items(shared: &Arc<Shared>, items: &[HistEntry], options: RunOptions) -> Summary {
    run(shared, items, options, &|_| true, &|| false).unwrap()
}

fn verdicts(row: &Row) -> Vec<Verdict> {
    row.cells.iter().map(|c| c.verdict).collect()
}

#[test]
fn the_matrix_marks_public_per_user_and_admin_only_pages() {
    use Verdict::{Different, Refused, Same};
    let site = Site::start();
    let shared = shared_for(&site);
    let items = [
        entry(site.port, "GET", "/public", 1),
        entry(site.port, "GET", "/me", 2),
        entry(site.port, "GET", "/admin", 3),
    ];
    let done = test_items(&shared, &items, RunOptions::default());
    assert_eq!((done.sent, done.not_sent), (9, 0));
    let rows = current(&shared).rows.clone();
    assert_eq!(verdicts(&rows[0]), [Same, Same, Same]);
    assert_eq!(verdicts(&rows[1]), [Same, Different, Refused]);
    assert_eq!(verdicts(&rows[2]), [Same, Refused, Refused]);
    assert_eq!(rows[0].lowest(), Some(NONE_LABEL));
    assert_eq!(rows[1].lowest(), Some("admin"));
    assert_eq!(rows[2].lowest(), Some("admin"));
    for row in &rows {
        let none = row.cells.last().unwrap();
        assert!(none.anonymous);
        let evidence = none.exchange.as_ref().unwrap();
        assert!(!String::from_utf8_lossy(&evidence.request).contains("Cookie"));
        assert!(row.exchange(evidence.id).is_some());
    }
    let without = site.seen().iter().filter(|r| !r.contains("Cookie")).count();
    assert_eq!(without, 3, "one request with no credential for each item");
}

#[test]
fn an_out_of_scope_item_is_not_sent() {
    let site = Site::start();
    let other = Site::start();
    let shared = shared_for(&site);
    let done = test_items(
        &shared,
        &[entry(other.port, "GET", "/public", 1)],
        RunOptions::default(),
    );
    assert_eq!((done.sent, done.not_sent), (0, 1));
    assert!(other.seen().is_empty());
    let row = current(&shared).rows[0].clone();
    assert_eq!(
        row.cells.len(),
        3,
        "the no-credential column is still there"
    );
    assert_eq!(row.note, "out of scope");
    // A narrower scope from the caller refuses too.
    let done = run(
        &shared,
        &[entry(site.port, "GET", "/public", 2)],
        RunOptions::default(),
        &|_| false,
        &|| false,
    )
    .unwrap();
    assert_eq!(done.sent, 0);
    assert!(site.seen().is_empty());
}

#[test]
fn a_post_is_skipped_unless_state_changing_methods_are_included() {
    let site = Site::start();
    let shared = shared_for(&site);
    let items = [entry(site.port, "POST", "/public", 1)];
    let done = test_items(&shared, &items, RunOptions::default());
    assert_eq!((done.sent, done.not_sent), (0, 1));
    assert!(site.seen().is_empty());
    let options = RunOptions {
        include_state_changing: true,
        ..RunOptions::default()
    };
    assert_eq!(test_items(&shared, &items, options).sent, 3);
}

#[test]
fn platform_authentication_adds_nothing_to_a_replay() {
    let site = Site::start();
    let shared = shared_for(&site);
    crate::net::platform_auth::set(
        &shared,
        crate::net::platform_auth::PlatformAuth {
            do_platform_authentication: true,
            prompt_on_authentication_failure: false,
            credentials: vec![crate::net::platform_auth::Credential {
                destination_host: "*".into(),
                username: "operator".into(),
                ..Default::default()
            }],
        },
    );
    test_items(
        &shared,
        &[entry(site.port, "GET", "/admin", 1)],
        RunOptions::default(),
    );
    let seen = site.seen();
    assert_eq!(seen.len(), 3, "a 401 is not answered for us");
    assert!(seen.iter().all(|r| !r.contains("Authorization")));
}

#[test]
fn a_scope_branch_takes_one_of_each_request_under_it() {
    let site = Site::start();
    let shared = shared_for(&site);
    for (id, path) in [(1, "/api/a"), (2, "/api/a"), (3, "/api/b"), (4, "/apix")] {
        proxied(&shared, &site, "GET", path, id);
    }
    let url = format!("http://127.0.0.1:{}/api/", site.port);
    let mut ids: Vec<u64> = branch_items(&shared, &url)
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, [2, 3]);
    assert!(branch_items(&shared, "/api/").is_err());
}

#[test]
fn a_saved_section_holds_no_credential() {
    let site = Site::start();
    let shared = shared_for(&site);
    set_identities(
        &shared,
        parse_identities(&json!([{
            "name": "key holder",
            "cookies": "sid=admin-session",
            "headers": ["X-Tenant-Key: zzz-value"],
        }]))
        .unwrap(),
    )
    .unwrap();
    test_items(
        &shared,
        &[entry(site.port, "GET", "/me", 1)],
        RunOptions::default(),
    );
    let text = serde_json::to_string(&*current(&shared)).unwrap();
    let back: ProjectAuthz = serde_json::from_str(&text).unwrap();
    assert_eq!(back.identities[0].headers[0].name, "X-Tenant-Key");
    assert!(back.identities[0].cookies.is_empty());
    assert!(back.identities[0].headers[0].value.is_empty());
    for row in &back.rows {
        let kept = std::iter::once(&row.original)
            .chain(row.cells.iter().filter_map(|c| c.exchange.as_ref()));
        for e in kept {
            let request = String::from_utf8_lossy(&e.request);
            assert!(!request.contains("admin-session"), "{request}");
            assert!(!request.contains("zzz-value"), "{request}");
        }
    }
    // Reopened, the values are asked for again rather than sent empty.
    replace(&shared, back);
    let again = run(
        &shared,
        &[entry(site.port, "GET", "/me", 2)],
        RunOptions::default(),
        &|_| true,
        &|| false,
    );
    assert!(matches!(again, Err(AuthzError::Identity(_))));
}

#[test]
fn an_identity_replaces_the_session_of_the_recorded_request() {
    let named = message::named_headers(&[Identity {
        name: "user".into(),
        headers: vec![HeaderField {
            name: "X-User".into(),
            value: "7".into(),
        }],
        ..Identity::default()
    }]);
    let raw = b"GET /a HTTP/1.1\r\nHost: h.test\r\nCookie: a=1\r\nX-Session-Id: s\r\nx-user: 1\r\nAccept: */*\r\n\r\nbody";
    let none = message::request_as(raw, None, &named);
    assert_eq!(
        none,
        b"GET /a HTTP/1.1\r\nHost: h.test\r\nAccept: */*\r\n\r\nbody"
    );
    let user = identity("user", "u");
    let as_user = String::from_utf8(message::request_as(raw, Some(&user), &named)).unwrap();
    assert!(as_user.contains("\r\nCookie: sid=u\r\n"), "{as_user}");
    assert!(!as_user.contains("a=1"));
}

#[test]
fn long_answers_that_end_differently_are_not_the_same() {
    let start = "the same line for everyone\n".repeat(3_000);
    assert!(start.len() > 64 * 1024);
    let answer = |who: &str| {
        let end: String = (0..8_000).map(|n| format!("{who}{n} ")).collect();
        format!("HTTP/1.1 200 OK\r\n\r\n{start}{end}").into_bytes()
    };
    let alice = answer("alice");
    let (verdict, alike, _) = message::verdict(&alice, &answer("brian"));
    assert_eq!(verdict, Verdict::Different, "{alike}%");

    // One word near the end, such as the time, does not make another answer.
    let mut later = alice.clone();
    later.extend_from_slice(b"at 10:31");
    let (verdict, alike, _) = message::verdict(&alice, &later);
    assert_eq!((verdict, alike), (Verdict::Same, 99));
}

#[test]
fn a_run_that_panics_does_not_leave_the_matrix_busy() {
    let shared = Shared::in_memory();
    slot(&shared).running.store(true, Ordering::SeqCst);
    let claim = Claim(shared.clone());
    let run = std::thread::spawn(move || {
        let _claim = claim;
        panic!("a fault in the run");
    });
    assert!(run.join().is_err());
    assert!(!progress(&shared).running);
}

#[test]
fn identity_names_are_unique_and_headers_cannot_hold_line_breaks() {
    for bad in [
        json!([{"name": ""}]),
        json!([{"name": "a"}, {"name": "A"}]),
        json!([{"name": "no credential"}]),
        json!([{"name": "a", "headers": [{"name": "X", "value": "1\r\nY: 2"}]}]),
        json!([{"name": "a", "remove": ["not a name"]}]),
    ] {
        assert!(parse_identities(&bad).is_err(), "{bad}");
    }
}

#[test]
fn an_identity_sets_and_removes_parameters_of_its_replays() {
    let site = Site::start();
    let shared = shared_for(&site);
    let who = parse_identities(&json!([
        {"name": "plain", "cookies": "sid=admin-session"},
        {
            "name": "other",
            "cookies": "sid=user-session",
            "remove_params": ["role"],
            "rules": [
                {"name": "account", "from": "fixed", "expr": "77", "into": "parameter"},
                {"name": "token", "from": "fixed", "expr": "own-token-1", "into": "parameter"},
            ],
        },
    ]))
    .unwrap();
    set_identities(&shared, who).unwrap();
    let path = "/public?account=5&role=admin&token=alice-token";
    test_items(
        &shared,
        &[entry(site.port, "GET", path, 1)],
        RunOptions::default(),
    );
    let seen = site.seen();
    let sent: Vec<&str> = seen.iter().map(|r| r.split(' ').nth(1).unwrap()).collect();
    assert_eq!(
        sent,
        [
            path,
            "/public?account=77&token=own-token-1",
            "/public?account=5&token=alice-token",
        ]
    );
    // The account number is kept, the token is not.
    let row = current(&shared).rows[0].clone();
    let kept = &row.cells[1].exchange.as_ref().unwrap().request;
    let kept = String::from_utf8_lossy(kept);
    assert!(kept.contains("account=77&token=[redacted]"), "{kept}");
    let text = serde_json::to_string(&*current(&shared)).unwrap();
    assert!(!text.contains("own-token-1"), "{text}");
    let back: ProjectAuthz = serde_json::from_str(&text).unwrap();
    assert_eq!(back.identities[1].rules[0].expr, "77");
    assert_eq!(back.identities[1].rules[1].expr, "");
    replace(&shared, back);
    assert!(
        check_ready(&shared).is_err(),
        "cookies and token are asked for"
    );
}

#[test]
fn a_fixed_value_goes_into_a_parameter_or_a_placeholder_only() {
    for (into, fits) in [
        ("parameter", true),
        ("placeholder", true),
        ("cookie", false),
        ("header", false),
    ] {
        let rule = json!({"name": "id", "from": "fixed", "expr": "7", "into": into});
        let found = parse_identities(&json!([{"name": "a", "rules": [rule]}]));
        assert_eq!(found.is_ok(), fits, "{into}");
    }
    assert!(parse_identities(&json!([{"name": "a", "remove_params": [" "]}])).is_err());
}

/// Else it would go out with no session, and its refusals read as enforced.
#[test]
fn a_reopened_identity_whose_cookie_is_gone_is_not_run() {
    let shared = Shared::in_memory();
    let who = |rule: Value| {
        parse_identities(&json!([{
            "name": "a",
            "cookies": "sid=1234",
            "remove_params": ["role"],
            "rules": [rule],
        }]))
        .unwrap()
    };
    let fixed = json!({"name": "account", "from": "fixed", "expr": "77", "into": "parameter"});
    set_identities(&shared, who(fixed)).unwrap();
    check_ready(&shared).unwrap();
    let text = serde_json::to_string(&*current(&shared)).unwrap();
    replace(&shared, serde_json::from_str(&text).unwrap());
    let held = current(&shared).identities.clone();
    assert_eq!(held[0].rules[0].expr, "77");
    assert!(matches!(check_ready(&shared), Err(AuthzError::Identity(_))));
}

/// What the versions before this kind of rule read must hold none of it: the
/// whole project would not open there.
#[test]
fn a_fixed_value_is_saved_where_an_older_version_does_not_look() {
    let shared = Shared::in_memory();
    let who = json!([{
        "name": "a",
        "cookies": "sid=1234",
        "rules": [
            {"name": "id", "from": "fixed", "expr": "7", "into": "parameter"},
            {"name": "csrf", "from": "field"},
            {"name": "db_password", "from": "fixed", "expr": "hunter2", "into": "placeholder"},
        ],
    }]);
    set_identities(&shared, parse_identities(&who).unwrap()).unwrap();
    let saved = serde_json::to_value(&*current(&shared)).unwrap();
    assert!(
        !saved["identities"].to_string().contains("fixed"),
        "{saved}"
    );
    assert_eq!(saved["identities"][0]["rules"].as_array().unwrap().len(), 1);
    assert!(!saved.to_string().contains("hunter2"), "{saved}");
    let back: ProjectAuthz = serde_json::from_value(saved).unwrap();
    let names: Vec<&str> = (back.identities[0].rules.iter())
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(names, ["csrf", "id", "db_password"]);
}

/// Autorize's match and replace: one identity's own, with its headers.
#[test]
fn an_identity_replaces_in_its_own_replays_and_stays_in_scope() {
    let site = Site::start();
    let shared = shared_for(&site);
    shared.scope.lock().retain(|_| false);
    let scope = format!("http://127.0.0.1:{}/public", site.port);
    assert!(shared.scope.lock().add_url(&scope, true));
    let who = |url: &str| {
        parse_identities(&json!([
            {"name": "plain", "cookies": "sid=admin-session"},
            {
                "name": "other",
                "cookies": "sid=user-session",
                "replace": [
                    {"part": "url", "find": "^/public.*", "with": url},
                    {"part": "header", "find": "sid=user", "with": "sid=changed"},
                ],
            },
        ]))
        .unwrap()
    };
    let tested = |url: &str| {
        set_identities(&shared, who(url)).unwrap();
        let items = [entry(site.port, "GET", "/public?team=1", 1)];
        test_items(&shared, &items, RunOptions::default());
        current(&shared).rows.last().unwrap().clone()
    };
    let row = tested("/public?team=2");
    let seen = site.seen();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("GET /public?team=1 "), "{seen:?}");
    assert!(seen[1].starts_with("GET /public?team=2 "), "{seen:?}");
    assert!(seen[1].contains("Cookie: sid=changed-session"), "{seen:?}");
    assert!(seen[2].starts_with("GET /public?team=1 "), "{seen:?}");
    assert_ne!(row.cells[1].verdict, Verdict::Skipped);
    // Out of scope, or no path: that cell alone is not sent.
    for (url, why) in [("/admin", "out of scope"), ("no path", "not a path")] {
        let before = site.seen().len();
        let row = tested(url);
        assert_eq!(site.seen().len(), before + 2, "{url}");
        assert_eq!(row.cells[1].verdict, Verdict::Skipped);
        assert!(row.cells[1].note.contains(why), "{}", row.cells[1].note);
    }
    let bad = json!([{"name": "a", "replace": [{"part": "url", "find": "("}]}]);
    assert!(parse_identities(&bad).is_err());
}

/// Else its request is the one without a credential, and a page any account
/// can open reads as enforced.
#[test]
fn a_token_the_request_has_no_parameter_for_proves_no_refusal() {
    let site = Site::start();
    let shared = shared_for(&site);
    let who = |more: Value| {
        let mut other = json!({"name": "other", "rules": [
            {"name": "token", "from": "fixed", "expr": "own-token-1", "into": "parameter"},
        ]});
        for (key, value) in more.as_object().unwrap() {
            other[key] = value.clone();
        }
        let all = json!([{"name": "plain", "cookies": "sid=admin-session"}, other]);
        set_identities(&shared, parse_identities(&all).unwrap()).unwrap();
    };
    let tested = |path: &str| {
        let items = [entry(site.port, "GET", path, 1)];
        test_items(&shared, &items, RunOptions::default());
        current(&shared).rows.last().unwrap().cells[1].clone()
    };
    who(json!({}));
    let cell = tested("/admin");
    assert_eq!(cell.verdict, Verdict::Different);
    assert!(cell.note.contains("no place for token"), "{}", cell.note);
    // With the parameter there, whatever its value was, the refusal counts.
    for path in ["/admin?token=theirs", "/admin?token=own-token-1"] {
        let cell = tested(path);
        assert_eq!(cell.verdict, Verdict::Refused, "{path}: {}", cell.note);
    }
    // So it does when the identity has a cookie to show.
    who(json!({"cookies": "sid=user-session"}));
    assert_eq!(tested("/admin").verdict, Verdict::Refused);
}

#[test]
fn a_credential_a_replacement_puts_in_is_not_kept() {
    let site = Site::start();
    let shared = shared_for(&site);
    let who = json!([
        {"name": "plain", "cookies": "sid=admin-session"},
        {"name": "other", "cookies": "sid=user-session", "replace": [
            {"part": "url", "find": "token=[^&]*", "with": "token=url-secret-1"},
            {"part": "header", "find": "^X-Key: .*", "with": "Authorization: Bearer header-secret-2"},
            {"part": "url", "find": "team=1", "with": "team=22222"},
        ]},
    ]);
    set_identities(&shared, parse_identities(&who).unwrap()).unwrap();
    let mut item = entry(site.port, "GET", "/public?team=1&token=theirs", 1);
    let raw = String::from_utf8_lossy(&item.req_raw).into_owned();
    item.req_raw = raw
        .replacen("\r\n", "\r\nX-Key: 1\r\n", 1)
        .into_bytes()
        .into();
    test_items(&shared, &[item], RunOptions::default());
    let seen = site.seen();
    assert!(seen[1].contains("token=url-secret-1"), "{seen:?}");
    assert!(seen[1].contains("Bearer header-secret-2"), "{seen:?}");
    let row = current(&shared).rows[0].clone();
    let kept = &row.cells[1].exchange.as_ref().unwrap().request;
    let kept = String::from_utf8_lossy(kept).into_owned();
    let saved = serde_json::to_string(&*current(&shared)).unwrap();
    for text in [&kept, &saved] {
        assert!(!text.contains("url-secret-1"), "{text}");
        assert!(!text.contains("header-secret-2"), "{text}");
        assert!(text.contains("team=22222"), "{text}");
    }
    check_ready(&shared).unwrap();
    // A reopened project asks for them instead of sending the mark.
    let mut back: ProjectAuthz = serde_json::from_str(&saved).unwrap();
    for i in &mut back.identities {
        i.cookies = "sid=user-session".into();
    }
    replace(&shared, back);
    assert!(check_ready(&shared).is_err());
}

#[test]
fn the_row_says_when_the_unsigned_request_lost_parameters() {
    let site = Site::start();
    let shared = shared_for(&site);
    let who = json!([{"name": "a", "cookies": "sid=admin-session", "remove_params": ["role"]}]);
    set_identities(&shared, parse_identities(&who).unwrap()).unwrap();
    let items = [
        entry(site.port, "GET", "/admin?role=1", 1),
        entry(site.port, "GET", "/admin", 2),
    ];
    test_items(&shared, &items, RunOptions::default());
    let rows = current(&shared).rows.clone();
    let note = |row: usize| rows[row].cells.last().unwrap().note.clone();
    assert!(note(0).contains("without the parameters"), "{}", note(0));
    assert!(!note(1).contains("without the parameters"), "{}", note(1));
}
