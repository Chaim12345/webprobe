//! NX-7 against a loopback application: a login sets a session cookie and
//! returns a CSRF token that state-changing requests must echo.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;

use serde_json::{Value, json};
use webprobe_support::sync::Mutex;

use super::*;

pub(crate) const PASS: &str = "fixture-pass";

#[derive(Default)]
struct App {
    /// Session id to (user, CSRF token).
    sessions: BTreeMap<String, (String, String)>,
    logins: BTreeMap<String, u32>,
    log: Vec<String>,
}

pub(crate) struct Site {
    pub(crate) port: u16,
    app: Arc<Mutex<App>>,
}

fn read_request(s: &mut std::net::TcpStream) -> String {
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let mut all = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = s.read(&mut buf).unwrap_or(0);
        all.extend_from_slice(&buf[..n]);
        let parts = util::parse_http(&all);
        let length: usize = util::get_header(&parts.headers, "Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if n == 0 || (util::find_head_end(&all).is_some() && all.len() >= parts.head_len + length) {
            break;
        }
    }
    String::from_utf8_lossy(&all).into_owned()
}

fn reply(status: &str, cookie: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{cookie}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn account(user: &str, token: &str) -> String {
    format!("<h1>account of {user}</h1><input name=\"csrf\" value=\"{token}\">")
}

impl App {
    fn answer(&mut self, request: &str) -> String {
        let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
        let parts = util::parse_http(request.as_bytes());
        let header = |name: &str| util::get_header(&parts.headers, name).unwrap_or_default();
        if path == "/login" {
            let body = &request[parts.head_len.min(request.len())..];
            let user = body
                .split('&')
                .find_map(|p| p.strip_prefix("user="))
                .unwrap_or("")
                .to_string();
            if !body.ends_with(&format!("password={PASS}")) {
                return reply("401 Unauthorized", "", "wrong");
            }
            let n = self.logins.entry(user.clone()).or_default();
            *n += 1;
            let sid = format!("sid-{user}-{n}");
            let token = format!("csrf-{user}-{n}-value");
            self.sessions.insert(sid.clone(), (user, token.clone()));
            return reply(
                "200 OK",
                &format!("Set-Cookie: sid={sid}; Path=/; HttpOnly\r\n"),
                &format!("{{\"csrf\":\"{token}\"}}"),
            );
        }
        let cookie = header("Cookie");
        let sid = cookie
            .split(';')
            .find_map(|c| c.trim().strip_prefix("sid="))
            .unwrap_or("")
            .to_string();
        // A session that does not last: the first one of each user.
        if path == "/fresh" && sid.ends_with("-1") {
            self.sessions.remove(&sid);
        }
        let Some((user, token)) = self.sessions.get(&sid).cloned() else {
            return reply("401 Unauthorized", "", "sign in");
        };
        match path.as_str() {
            "/closed" => reply("401 Unauthorized", "", "sign in"),
            "/account" | "/fresh" => reply("200 OK", "", &account(&user, &token)),
            "/transfer" | "/reset" if header("X-CSRF-Token") != token => {
                reply("403 Forbidden", "", "bad token")
            }
            "/transfer" => reply("200 OK", "", "transferred"),
            "/reset" if user == "alice" => reply("200 OK", "", "everything was reset"),
            _ => reply("403 Forbidden", "", "no"),
        }
    }
}

impl Site {
    pub(crate) fn start() -> Site {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Arc::new(Mutex::new(App::default()));
        // The session the recorded requests were made in.
        app.lock().sessions.insert(
            "sid-recorded".into(),
            ("alice".into(), "csrf-recorded".into()),
        );
        let served = app.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let request = read_request(&mut s);
                let response = {
                    let mut app = served.lock();
                    app.log.push(request.clone());
                    app.answer(&request)
                };
                let _ = s.write_all(response.as_bytes());
            }
        });
        Site { port, app }
    }

    pub(crate) fn seen(&self) -> Vec<String> {
        self.app.lock().log.clone()
    }

    fn logins(&self, user: &str) -> u32 {
        self.app.lock().logins.get(user).copied().unwrap_or(0)
    }

    pub(crate) fn login(&self, user: &str, pass: &str) -> String {
        format!(
            "POST /login HTTP/1.1\nHost: 127.0.0.1:{}\nContent-Type: application/x-www-form-urlencoded\n\nuser={user}&password={pass}",
            self.port
        )
    }

    pub(crate) fn identity(&self, name: &str, user: &str) -> Value {
        json!({
            "name": name,
            "login": self.login(user, PASS),
            "rules": [{"name": "csrf", "from": "field", "into": "header", "field": "X-CSRF-Token"}],
        })
    }

    pub(crate) fn shared(&self, identities: Value) -> Arc<Shared> {
        let shared = Shared::in_memory();
        let url = format!("http://127.0.0.1:{}/", self.port);
        assert!(shared.scope.lock().add_url(&url, true));
        set_identities(&shared, parse_identities(&identities).unwrap()).unwrap();
        shared
    }

    fn both(&self) -> Arc<Shared> {
        self.shared(json!([
            self.identity("admin", "alice"),
            self.identity("member", "bob"),
        ]))
    }

    /// A request alice made in the recorded session, and what she got.
    pub(crate) fn entry(&self, method: &str, path: &str, id: u64) -> HistEntry {
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sid=sid-recorded\r\nX-CSRF-Token: csrf-recorded\r\n\r\n",
            self.port
        );
        let body = match path {
            "/transfer" => "transferred".to_string(),
            "/reset" => "everything was reset".to_string(),
            _ => account("alice", "csrf-recorded"),
        };
        HistEntry {
            id,
            method: method.to_string(),
            host: "127.0.0.1".into(),
            port: self.port,
            path: path.to_string(),
            req_raw: raw.into_bytes().into(),
            resp_raw: Some(reply("200 OK", "", &body).into_bytes().into()),
            ..Default::default()
        }
    }
}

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
