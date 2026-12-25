//! `webprobe-headless authz --refused-if` (#1752, Autorize): an application
//! that refuses with status 200 and a page that says so.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use webprobe_core::net::{HistEntry, Shared};
use webprobe_core::project;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const GRANTED: &str = "every account on the system";

fn reply(body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
}

/// Shows the accounts to the admin and says no to everybody else, always
/// with status 200.
fn site() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let admin = String::from_utf8_lossy(&buf[..n]).contains("sid=admin");
            let body = if admin { GRANTED } else { "Access denied." };
            let _ = s.write_all(reply(body).as_bytes());
        }
    });
    port
}

/// Runs `authz` on item 1: its exit code, output and errors.
fn authz(dir: &Path, more: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(["authz", "--items", "1", "--project"])
        .arg(dir.join("p.wpdb"))
        .args(more)
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .env("HOME", dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_refusal_rule_decides_the_verdict_and_is_kept_in_the_project() {
    let dir = Dir(std::env::temp_dir().join(format!("wp-authz-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let port = site();
    let shared = Shared::in_memory();
    let request =
        format!("GET /accounts HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=admin\r\n\r\n");
    shared.history.push(HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/accounts".into(),
        req_raw: request.into_bytes().into(),
        resp_raw: Some(reply(GRANTED).into_bytes().into()),
        ..Default::default()
    });
    let mut data = project::capture_engine(&shared);
    data.scope = vec![project::ProjectScope {
        enabled: true,
        include: true,
        pattern: format!("http://127.0.0.1:{port}/"),
        is_regex: false,
    }];
    project::save(&dir.0.join("p.wpdb"), &data).unwrap();

    let (code, out, err) = authz(&dir.0, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("No credential=unclear(200)"), "{out}");
    let (code, _, err) = authz(&dir.0, &["--refused-if", "status >"]);
    assert_eq!(code, 1);
    assert!(err.contains("the refusal rule: at character"), "{err}");
    let rule = "response.body contains \"access denied\"";
    let (code, out, err) = authz(&dir.0, &["--refused-if", rule]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("No credential=enforced(200)"), "{out}");
    // Kept in the project, until it is taken away.
    let (_, out, _) = authz(&dir.0, &[]);
    assert!(out.contains("No credential=enforced(200)"), "{out}");
    let (_, out, _) = authz(&dir.0, &["--refused-if", ""]);
    assert!(out.contains("No credential=unclear(200)"), "{out}");
}
