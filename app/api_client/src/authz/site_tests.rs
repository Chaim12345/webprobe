//! A loopback site with a public page, a per-user page and an admin page, for
//! the tests of this crate and of the agent's tools (`test-support`).

use std::io::{Read, Write};
use std::sync::Arc;

use webprobe_support::sync::Mutex;

use super::{Identity, set_identities};
use crate::net::{HistEntry, Shared};

/// Every request the site got, whole.
pub struct Site {
    pub port: u16,
    log: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// `/public` answers anyone. `/me` answers a signed-in user with their
    /// own record. `/admin` answers the admin only. `/soft` and `/long` do
    /// too, but refuse with status 200 and a page that says so; `/long` is
    /// so long that the refusal hardly changes it. `/moved` sends the admin
    /// to one page and the others to another.
    pub fn start() -> Site {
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

    pub fn seen(&self) -> Vec<String> {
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
        ("/soft", Some(("alice", ..))) => ("200 OK", "every account on the system".to_string()),
        ("/soft", _) => ("200 OK", "Access denied. Ask your manager.".to_string()),
        ("/long", _) => {
            let page = "a line of the menu everybody sees\n".repeat(200);
            let end = match who {
                Some(("alice", ..)) => "every account on the system",
                _ => "Access denied. Ask your manager.",
            };
            ("200 OK", page + end)
        }
        ("/admin", Some(("alice", ..))) => ("200 OK", "every account on the system".to_string()),
        ("/admin", Some(_)) => ("403 Forbidden", "no".to_string()),
        _ => ("401 Unauthorized", "sign in".to_string()),
    };
    let (status, moved) = match (path, who) {
        ("/moved", Some(("alice", ..))) => ("302 Found", "Location: /accounts\r\n"),
        ("/moved", _) => ("302 Found", "Location: /sign-in\r\n"),
        _ => (status, ""),
    };
    // A challenge a platform credential would answer, were it asked.
    let challenge = if status.starts_with("401") {
        "WWW-Authenticate: Basic realm=\"site\"\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 {status}\r\n{challenge}{moved}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub fn identity(name: &str, session: &str) -> Identity {
    Identity {
        name: name.to_string(),
        cookies: format!("sid={session}"),
        ..Identity::default()
    }
}

/// The site in scope, with the admin above the user.
pub fn shared_for(site: &Site) -> Arc<Shared> {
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

pub fn entry(port: u16, method: &str, path: &str, id: u64) -> HistEntry {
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
pub fn proxied(shared: &Shared, site: &Site, method: &str, path: &str, id: u64) {
    shared.history.push(entry(site.port, method, path, id));
}
