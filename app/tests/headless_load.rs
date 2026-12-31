//! `webprobe-headless load`: the bounded load probe. The server is one this
//! test starts on 127.0.0.1.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A server that answers `good` requests with 200 and the others with 429.
fn server(good: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let count = count.clone();
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let status = match count.fetch_add(1, Ordering::SeqCst) {
                    n if n < good => "200 OK",
                    _ => "429 Too Many Requests",
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            });
        }
    });
    (port, asked)
}

/// A new folder of this test process.
fn folder(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wp-headless-load-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn load(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .arg("load")
        .args(args)
        .env("WEBPROBE_DATA_DIR", folder("data"))
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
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
fn a_rate_limit_ends_the_run_and_is_reported() {
    let (port, asked) = server(20);
    let url = format!("http://127.0.0.1:{port}/");
    let scope = folder("scope").join("scope.txt");
    std::fs::write(&scope, &url).unwrap();
    let scope = scope.to_str().unwrap();
    let args = [
        "--scope-urls",
        scope,
        "--rate",
        "30",
        "--start-rate",
        "10",
        "--step-rate",
        "10",
        "--step",
        "1",
        "--json",
    ];
    let (code, out, err) = load(&[&[url.as_str()], &args[..]].concat());
    assert_eq!(code, 0, "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["steady_rate"], 10, "{report}");
    assert!(
        report["strain"].as_str().unwrap().contains("status 429"),
        "{report}"
    );
    assert_eq!(report["normal_after_secs"], serde_json::Value::Null);
    assert!(err.contains("NOT back to normal"), "{err}");
    let asked = asked.load(Ordering::SeqCst);
    assert!(asked < 35, "{asked}");
    assert_eq!(report["sent"], asked);
}

#[test]
fn nothing_is_sent_without_a_scope_or_past_a_limit() {
    let (port, asked) = server(100);
    let url = format!("http://127.0.0.1:{port}/");
    let (code, _, err) = load(&[&url]);
    assert_eq!(code, 1);
    assert!(err.contains("is not in the target scope"), "{err}");
    let (code, _, err) = load(&[&url, "--stop-failed", "100"]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("the percent of failed requests must be from 1 to 50"),
        "{err}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}
