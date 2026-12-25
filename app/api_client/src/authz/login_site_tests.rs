//! A loopback application whose login sets a session cookie and returns a CSRF
//! token that state-changing requests must echo, for the tests of this crate
//! and of the agent's tools (`test-support`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;

use serde_json::{Value, json};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::{parse_identities, set_identities};
use crate::net::{HistEntry, Shared};

pub const PASS: &str = "fixture-pass";

#[derive(Default)]
struct App {
    /// Session id to (user, CSRF token).
    sessions: BTreeMap<String, (String, String)>,
    logins: BTreeMap<String, u32>,
    log: Vec<String>,
}

pub struct Site {
    pub port: u16,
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
    pub fn start() -> Site {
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

    pub fn seen(&self) -> Vec<String> {
        self.app.lock().log.clone()
    }

    pub fn logins(&self, user: &str) -> u32 {
        self.app.lock().logins.get(user).copied().unwrap_or(0)
    }

    pub fn login(&self, user: &str, pass: &str) -> String {
        format!(
            "POST /login HTTP/1.1\nHost: 127.0.0.1:{}\nContent-Type: application/x-www-form-urlencoded\n\nuser={user}&password={pass}",
            self.port
        )
    }

    pub fn identity(&self, name: &str, user: &str) -> Value {
        json!({
            "name": name,
            "login": self.login(user, PASS),
            "rules": [{"name": "csrf", "from": "field", "into": "header", "field": "X-CSRF-Token"}],
        })
    }

    pub fn shared(&self, identities: Value) -> Arc<Shared> {
        let shared = Shared::in_memory();
        let url = format!("http://127.0.0.1:{}/", self.port);
        assert!(shared.scope.lock().add_url(&url, true));
        set_identities(&shared, parse_identities(&identities).unwrap()).unwrap();
        shared
    }

    pub fn both(&self) -> Arc<Shared> {
        self.shared(json!([
            self.identity("admin", "alice"),
            self.identity("member", "bob"),
        ]))
    }

    /// A request alice made in the recorded session, and what she got.
    pub fn entry(&self, method: &str, path: &str, id: u64) -> HistEntry {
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
