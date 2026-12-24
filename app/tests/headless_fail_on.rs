//! Roadmap F-20: `webprobe-headless scan --fail-on SEVERITY` exits 4 when
//! the run found an issue at or above the severity and 0 when it did not,
//! and `--junit FILE` writes the run's issues as JUnit XML.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-failon-{name}-{}-{n}",
            std::process::id()
        ));
        if std::fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    unreachable!()
}

fn headless(args: &[&str], data_dir: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", data_dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless")
}

/// An HS256 JWT whose "jwk" header discloses a private key: the passive
/// check "JWT private key disclosed" (High, Certain) fires when the
/// response echoes the token. The same vector as core's jwt_tests.
const TOKEN: &str = "eyJhbGciOiJIUzI1NiIsImp3ayI6eyJrdHkiOiJSU0EiLCJuIjoiYWJjIiwiZSI6IkFRQUIiLCJkIjoicHJpdmF0ZXBhcnQifX0.eyJ1IjoxfQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// An origin that always answers 200 with the token in the body.
fn echo_origin() -> u16 {
    origin(TOKEN)
}

fn origin(body: &'static str) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    port
}

#[test]
fn a_bogus_fail_on_value_is_a_usage_error() {
    let data = fresh("usage");
    let out = headless(
        &["scan", "--fail-on", "bogus", "http://127.0.0.1:9/"],
        &data,
    );
    assert_eq!(out.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn a_clean_run_at_the_threshold_exits_zero() {
    let data = fresh("clean");
    let (url, silent) = (format!("http://127.0.0.1:{}/", origin("hello")), closed());
    // A second target that nothing listens on is named, and is no failure.
    let out = headless(&["scan", "--fail-on", "high", &url, &silent], &data);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(
        err.contains(&format!("nothing was tested at {silent}: ")),
        "{err}"
    );
    assert!(!err.contains(&format!("tested at {url}")), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}

/// A URL on a port that nothing listens on.
fn closed() -> String {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}/", taken.local_addr().unwrap())
}

/// #1868: it looked like a clean scan.
#[test]
fn a_scan_that_reaches_nothing_exits_7() {
    let data = fresh("silent");
    let url = closed();
    let request = data.join("req.txt");
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    std::fs::write(&request, format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap();
    let request = request.display().to_string();
    for args in [
        vec!["scan", "--fail-on", "low", &url],
        vec!["scan", "--request", &request],
    ] {
        let out = headless(&args, &data);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(7), "{args:?}: {err}");
        assert!(err.contains("nothing was tested at "), "{args:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn an_issue_at_the_threshold_exits_4_and_fails_its_junit_case() {
    let data = fresh("breach");
    let port = echo_origin();
    let req = data.join("req.txt");
    std::fs::write(
        &req,
        format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"),
    )
    .unwrap();
    let junit = data.join("out.xml");
    // The issue is High; a Medium threshold still breaches ("at or above").
    let out = headless(
        &[
            "scan",
            "--request",
            &req.display().to_string(),
            "--fail-on",
            "medium",
            "--junit",
            &junit.display().to_string(),
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("JWT private key disclosed"),
        "{stdout}\n{err}"
    );
    assert_eq!(out.status.code(), Some(4), "{err}");
    assert!(err.contains("--fail-on medium:"), "{err}");
    // The JUnit artifact is written even on a breach, and the issue fails
    // its test case.
    let xml = std::fs::read_to_string(&junit).unwrap();
    assert!(xml.contains("JWT private key disclosed"), "{xml}");
    assert!(xml.contains("<failure "), "{xml}");
    let _ = std::fs::remove_dir_all(&data);
}
