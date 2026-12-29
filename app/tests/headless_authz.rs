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

    // The whole matrix as a file, with a run and without one.
    let (csv, html) = (dir.0.join("m.csv"), dir.0.join("m.html"));
    let csv_name = csv.to_str().unwrap();
    let (code, _, err) = authz(&dir.0, &["--export", csv_name]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read_to_string(&csv).unwrap().lines().count(), 6);
    let alone = |more: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
            .args(["authz", "--project"])
            .arg(dir.0.join("p.wpdb"))
            .arg("--export")
            .arg(&html)
            .args(more)
            .env("WEBPROBE_DATA_DIR", dir.0.join("data"))
            .env("HOME", &dir.0)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    // A rule that would not be kept is refused, not dropped.
    assert_eq!(
        alone(&["--refused-if", "status == 200"]).status.code(),
        Some(2)
    );
    let out = alone(&[]);
    assert!(out.status.success() && out.stdout.is_empty());
    let page = std::fs::read_to_string(&html).unwrap();
    assert_eq!(page.matches("/accounts").count(), 5, "{page}");
    let (code, _, err) = authz(&dir.0, &["--export", "m.txt"]);
    assert_eq!(code, 2, "{err}");
}

/// A proxy that is ended also when a check fails.
struct Proxy(std::process::Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn proxy(dir: &Path, port: &str, more: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"));
    command
        .args(["proxy", "--port", port, "--project"])
        .arg(dir.join("live.wpdb"))
        .args(more)
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .env("HOME", dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

#[test]
fn a_headless_proxy_tests_what_it_sees_and_saves_the_rows() {
    use std::io::BufRead;
    let dir = Dir(std::env::temp_dir().join(format!("wp-authz-live-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let site = site();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port().to_string();
    drop(free);
    let file = |name: &str, text: String| {
        let path = dir.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let identities = file(
        "who.json",
        r#"[{"name": "member", "cookies": "sid=member-secret"}]"#.into(),
    );
    let scope = file("scope.txt", format!("http://127.0.0.1:{site}/\n"));

    // Refused at the start: the option alone, no scope, a wrong rule.
    let refused = |more: &[&str]| {
        let out = proxy(&dir.0, &port, more)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let said = refused(&["--live-filter", "status == 200"]);
    assert!(said.contains("--live-filter needs --authz-live"), "{said}");
    let said = refused(&["--authz-live"]);
    assert!(said.contains("the target scope is empty"), "{said}");
    let said = refused(&[
        "--authz-live",
        "--scope-urls",
        &scope,
        "--live-filter",
        "path =",
    ]);
    assert!(said.contains("the live replay filter"), "{said}");

    let options = [
        "--authz-live",
        "--identities",
        &identities,
        "--scope-urls",
        &scope,
        "--refused-if",
        "response.body contains \"access denied\"",
        "--live-filter",
        "NOT path contains \"skip\"",
    ];
    let mut child = proxy(&dir.0, &port, &options)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stderr.take().unwrap());
    let input = child.stdin.take();
    let mut running = Proxy(child);
    let mut said = String::new();
    while !said.contains("proxy listening") {
        assert!(lines.read_line(&mut said).unwrap() > 0, "it ended: {said}");
    }
    for path in ["/accounts", "/skip"] {
        let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        let host = format!("127.0.0.1:{site}");
        let request = format!(
            "GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=admin\r\nConnection: close\r\n\r\n"
        );
        s.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        assert!(answer.contains(GRANTED), "{answer}");
    }
    // The end of its input ends the run, after what waits is replayed.
    drop(input);
    lines.read_to_string(&mut said).unwrap();
    assert!(running.0.wait().unwrap().success(), "{said}");
    let rows: Vec<&str> = said.lines().filter(|l| l.starts_with("authz: ")).collect();
    assert_eq!(rows.len(), 1, "{said}");
    assert!(
        rows[0].contains("/accounts [200]  member=enforced(200)  No credential=enforced(200)"),
        "{said}"
    );
    assert!(!said.contains("member-secret"), "{said}");
    let saved = project::load(&dir.0.join("live.wpdb")).unwrap();
    assert_eq!(saved.authz.rows.len(), 1);
    assert_eq!(saved.authz.follow_if, "NOT path contains \"skip\"");
}
