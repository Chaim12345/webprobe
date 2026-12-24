//! Roadmap F-24: `webprobe-headless scan --baseline PROJECT` diffs the
//! run's issues against an earlier project's by merge key - `--fail-on`
//! then gates on NEW issues only, and `--diff-report` writes the
//! comparison with its remediation statuses.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-baseline-{name}-{}-{n}",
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
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{TOKEN}",
                    TOKEN.len()
                )
                .as_bytes(),
            );
        }
    });
    port
}

fn write_request(dir: &std::path::Path, name: &str, port: u16, with_jwt: bool) -> String {
    let auth = if with_jwt {
        format!("Authorization: Bearer {TOKEN}\r\n")
    } else {
        String::new()
    };
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n"),
    )
    .unwrap();
    path.display().to_string()
}

#[test]
fn a_known_issue_does_not_breach_the_baseline_gate() {
    let data = fresh("known");
    let port = echo_origin();
    let jwt_req = write_request(&data, "jwt.txt", port, true);
    let project = data.join("baseline.wp");
    // First scan records the issue into the baseline project.
    let first = headless(
        &[
            "scan",
            "--request",
            &jwt_req,
            "--project",
            &project.display().to_string(),
        ],
        &data,
    );
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // The same scan against that baseline: the issue is Open, not New, so
    // even a High threshold stays clean.
    let second = headless(
        &[
            "scan",
            "--request",
            &jwt_req,
            "--baseline",
            &project.display().to_string(),
            "--fail-on",
            "high",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(err.contains("0 new"), "{err}");
    assert_eq!(second.status.code(), Some(0), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn a_new_issue_breaches_the_baseline_gate() {
    let data = fresh("new");
    let port = echo_origin();
    let plain_req = write_request(&data, "plain.txt", port, false);
    let jwt_req = write_request(&data, "jwt.txt", port, true);
    let project = data.join("baseline.wp");
    // A clean baseline (the private-key check needs the token in the
    // request, so the plain request finds nothing).
    let first = headless(
        &[
            "scan",
            "--request",
            &plain_req,
            "--project",
            &project.display().to_string(),
        ],
        &data,
    );
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // Now the JWT shows up for the first time: New, so the gate trips.
    let second = headless(
        &[
            "scan",
            "--request",
            &jwt_req,
            "--baseline",
            &project.display().to_string(),
            "--fail-on",
            "high",
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&second.stderr);
    assert_eq!(second.status.code(), Some(4), "{err}");
    assert!(err.contains("--fail-on high:"), "{err}");
    assert!(err.contains("1 new issue at or above it"), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn the_diff_report_marks_the_fixed_issue_resolved() {
    let data = fresh("resolved");
    let port = echo_origin();
    let jwt_req = write_request(&data, "jwt.txt", port, true);
    let plain_req = write_request(&data, "plain.txt", port, false);
    let project = data.join("baseline.wp");
    let first = headless(
        &[
            "scan",
            "--request",
            &jwt_req,
            "--project",
            &project.display().to_string(),
        ],
        &data,
    );
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let diff_html = data.join("diff.html");
    let second = headless(
        &[
            "scan",
            "--request",
            &plain_req,
            "--baseline",
            &project.display().to_string(),
            "--diff-report",
            &diff_html.display().to_string(),
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&second.stderr);
    assert_eq!(second.status.code(), Some(0), "{err}");
    assert!(err.contains("resolved"), "{err}");
    let html = std::fs::read_to_string(&diff_html).unwrap();
    assert!(html.contains("Resolved ("), "{html}");
    assert!(html.contains("JWT private key disclosed"), "{html}");
    let _ = std::fs::remove_dir_all(&data);
}

/// #1867: what cannot work is said before the first request, not after a scan
/// that is then thrown away.
#[test]
fn a_baseline_that_cannot_be_read_ends_the_run_before_the_scan() {
    let data = fresh("unreadable");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let request = write_request(
        &data,
        "jwt.txt",
        listener.local_addr().unwrap().port(),
        true,
    );
    let wrong = data.join("no-folder").join("x").display().to_string();
    let cases: [(&[&str], i32); 3] = [
        (&["--baseline", &wrong], 1),
        (&["--report", &wrong], 1),
        (&["--diff-report", "diff.html"], 2),
    ];
    for (options, status) in cases {
        let mut args = vec!["scan", "--request", &request];
        args.extend(options);
        let out = headless(&args, &data);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(status), "{options:?}: {err}");
        assert!(
            listener.accept().is_err(),
            "{options:?}: a request was sent"
        );
    }
    let _ = std::fs::remove_dir_all(&data);
}

/// #1867: `scan ... | head` ended in a panic, with nothing saved.
#[test]
fn a_scan_whose_output_nobody_reads_is_saved() {
    let data = fresh("unread");
    let request = write_request(&data, "jwt.txt", echo_origin(), true);
    let (project, page) = (data.join("scan.wpdb"), data.join("report.html"));
    let mut scan = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(["scan", "--request", &request, "--project"])
        .arg(&project)
        .arg("--report")
        .arg(&page)
        .env("WEBPROBE_DATA_DIR", &data)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run webprobe-headless");
    drop(scan.stdout.take());
    let out = scan.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(project.exists() && page.exists(), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}
