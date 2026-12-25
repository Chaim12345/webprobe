//! `webprobe-headless simulate` (#2149, Simulate manual testing): test
//! inputs in the parameters of a saved project's recorded requests. It
//! sends only with `--send`, only in scope, and only safe methods unless
//! told otherwise. The server is one this test starts on 127.0.0.1.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// A server that answers every request and keeps the request lines.
fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let kept = kept.clone();
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                kept.lock()
                    .unwrap()
                    .push(text.lines().next().unwrap_or_default().to_string());
                let body = "<html><body><p>shop</p></body></html>";
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (port, asked)
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-simulate-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn headless(dir: &Dir, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", dir.path("data"))
        .env_remove("WEBPROBE_EXT_JAR")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn it_says_what_it_would_send_and_sends_only_when_told_to() {
    let (port, asked) = server();
    let dir = Dir::new("plan");
    let project = dir.path("shop.wpproj");
    let origin = format!("http://127.0.0.1:{port}");
    let url = format!("{origin}/shop?item=1");
    // A project with a recorded request: a scan of the page.
    let (code, _, err) = headless(&dir, &["scan", &url, "--project", &project]);
    assert_eq!(code, 0, "{err}");
    let seen = |asked: &Arc<Mutex<Vec<String>>>| asked.lock().unwrap().len();
    let before = seen(&asked);
    assert!(before >= 1);

    // No scope: nothing is in it, so there is nothing to send.
    let (code, out, err) = headless(&dir, &["simulate", "--project", &project, "--send"]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("nothing to send"), "{err}");
    assert_eq!(seen(&asked), before, "nothing was sent");

    // With the site in scope, and without --send: the plan, and no request.
    let scope = dir.path("scope.txt");
    std::fs::write(&scope, format!("{origin}/\n")).unwrap();
    let plan = ["simulate", "--project", &project, "--scope-urls", &scope];
    let (code, out, err) = headless(&dir, &plan);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!("{origin}\t1 recorded request to pick from")),
        "{out}"
    );
    assert!(err.contains("nothing was sent"), "{err}");
    assert!(err.contains("<i>wptest</i>"), "{err}");
    assert_eq!(seen(&asked), before, "the plan sends nothing");

    // Another site in scope does not put this one in.
    let elsewhere = dir.path("elsewhere.txt");
    std::fs::write(&elsewhere, "http://127.0.0.1:1/\n").unwrap();
    let (code, _, err) = headless(
        &dir,
        &[
            "simulate",
            "--project",
            &project,
            "--scope-urls",
            &elsewhere,
            "--send",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("1 not in scope"), "{err}");
    assert_eq!(seen(&asked), before);

    // --send: two requests, each the recorded one with another value.
    let mut send = plan.to_vec();
    send.extend([
        "--send",
        "--max-requests",
        "2",
        "--min-gap",
        "1",
        "--max-gap",
        "1",
    ]);
    let (code, _, err) = headless(&dir, &send);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("2 requests sent."), "{err}");
    let lines = asked.lock().unwrap()[before..].to_vec();
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert!(line.starts_with("GET /shop?item="), "{line}");
        assert!(
            line.ends_with(" HTTP/1.1") && !line.contains("item=1 "),
            "{line}"
        );
    }
}

#[test]
fn the_options_are_checked() {
    let dir = Dir::new("options");
    let (code, _, err) = headless(&dir, &["simulate"]);
    assert_ne!(code, 0);
    assert!(err.contains("simulate needs --project FILE"), "{err}");
    let (code, _, err) = headless(&dir, &["simulate", "--project", &dir.path("none.wpproj")]);
    assert_eq!(code, 1);
    assert!(err.contains("does not exist"), "{err}");
    // No more than the cap, and never without a wait.
    for bad in [["--max-requests", "501"], ["--min-gap", "0"]] {
        let (code, _, err) = headless(&dir, &["simulate", "--project", "x", bad[0], bad[1]]);
        assert_ne!(code, 0);
        assert!(err.contains(&format!("{} takes a number", bad[0])), "{err}");
    }
}
