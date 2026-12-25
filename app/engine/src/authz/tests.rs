//! A loopback site with a public page, a per-user page and an admin page.

use std::io::{Read, Write};
use std::sync::Arc;

use serde_json::json;
use webprobe_support::sync::Mutex;

use super::*;

/// Every request the site got, whole.
pub(crate) struct Site {
    pub(crate) port: u16,
    log: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// `/public` answers anyone. `/me` answers a signed-in user with their
    /// own record. `/admin` answers the admin only.
    pub(crate) fn start() -> Site {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                seen.lock().push(request.clone());
                let _ = s.write_all(answer(&path, &request).as_bytes());
            }
        });
        Site { port, log }
    }

    pub(crate) fn seen(&self) -> Vec<String> {
        self.log.lock().clone()
    }
}

fn answer(path: &str, request: &str) -> String {
    let who = if request.contains("sid=admin-session") {
        Some(("alice", "administrator", 9100))
    } else if request.contains("sid=user-session") {
        Some(("bob", "member", 7))
    } else {
        None
    };
    let (status, body) = match (path, who) {
        ("/public", _) => ("200 OK", "opening hours: nine to five".to_string()),
        ("/me", Some((name, role, balance))) => (
            "200 OK",
            format!("account of {name}, role {role}, balance {balance}"),
        ),
        ("/admin", Some(("alice", ..))) => ("200 OK", "every account on the system".to_string()),
        ("/admin", Some(_)) => ("403 Forbidden", "no".to_string()),
        _ => ("401 Unauthorized", "sign in".to_string()),
    };
    // A challenge a platform credential would answer, were it asked.
    let challenge = if status.starts_with("401") {
        "WWW-Authenticate: Basic realm=\"site\"\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 {status}\r\n{challenge}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn identity(name: &str, session: &str) -> Identity {
    Identity {
        name: name.to_string(),
        cookies: format!("sid={session}"),
        ..Identity::default()
    }
}

/// The site in scope, with the admin above the user.
pub(crate) fn shared_for(site: &Site) -> Arc<Shared> {
    let shared = Shared::in_memory();
    let url = format!("http://127.0.0.1:{}/", site.port);
    assert!(shared.scope.lock().add_url(&url, true));
    set_identities(
        &shared,
        vec![
            identity("admin", "admin-session"),
            identity("user", "user-session"),
        ],
    )
    .unwrap();
    shared
}

fn entry(port: u16, method: &str, path: &str, id: u64) -> HistEntry {
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=admin-session\r\n\r\n"
    );
    // What the admin got when browsing.
    let response = answer(path, &raw);
    HistEntry {
        id,
        method: method.to_string(),
        host: "127.0.0.1".into(),
        port,
        path: path.to_string(),
        req_raw: raw.into_bytes().into(),
        resp_raw: Some(response.into_bytes().into()),
        ..Default::default()
    }
}

/// An admin's request as the proxy records it.
pub(crate) fn proxied(shared: &Shared, site: &Site, method: &str, path: &str, id: u64) {
    shared.history.push(entry(site.port, method, path, id));
}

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
