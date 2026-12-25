//! `webprobe-headless shortnames URL` (#1752, IIS short names): find out
//! whether a server gives away the 8.3 short names of a folder, and list
//! them. The server is one this test starts on 127.0.0.1.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const SHORT: [&str; 3] = ["WEBCON~1.BAK", "ADMINI~1", "SECRET~1.TXT"];

fn wild(p: &[u8], n: &[u8]) -> bool {
    match p.split_first() {
        None => n.is_empty(),
        Some((b'*', rest)) => (0..=n.len()).any(|i| wild(rest, &n[i..])),
        Some((b'?', rest)) => !n.is_empty() && wild(rest, &n[1..]),
        Some((c, rest)) => n.first() == Some(c) && wild(rest, &n[1..]),
    }
}

fn unescape(target: &str) -> String {
    let bytes = target.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok());
        match (bytes[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// As IIS answers: under `/files/`, 404 for a wildcard pattern that
/// matches a short name and 400 for one that matches none.
fn server() -> (u16, Arc<AtomicUsize>) {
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
                count.fetch_add(1, Ordering::SeqCst);
                let text = String::from_utf8_lossy(&request).into_owned();
                let path =
                    unescape(text.split_whitespace().nth(1).unwrap_or("")).to_ascii_uppercase();
                let pattern = path
                    .strip_prefix("/FILES/")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or("");
                let asks =
                    pattern.contains('~') && (pattern.contains('*') || pattern.contains('?'));
                let status =
                    if asks && !SHORT.iter().any(|n| wild(pattern.as_bytes(), n.as_bytes())) {
                        "400 Bad Request"
                    } else {
                        "404 Not Found"
                    };
                let _ = s.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                );
            });
        }
    });
    (port, asked)
}

fn headless(args: &[&str]) -> (i32, String, String) {
    let data = std::env::temp_dir().join(format!("wp-headless-shortnames-{}", std::process::id()));
    std::fs::create_dir_all(&data).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", &data)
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
fn the_short_names_of_a_folder_are_printed() {
    let (port, asked) = server();
    let url = format!("http://127.0.0.1:{port}/files/");
    let (code, out, err) = headless(&["shortnames", &url]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "/files/ADMINI~1\n/files/SECRET~1.TXT\n/files/WEBCON~1.BAK\n"
    );
    assert!(
        err.contains("shortnames: IIS short names are given away (GET /a.aspx answers 404 for a match and 400 for none). 3 names listed with"),
        "{err}"
    );
    let sent = asked.load(Ordering::SeqCst);
    assert!(err.contains(&format!("with {sent} requests.")), "{err}");

    // JSON, and a cap.
    let before = asked.load(Ordering::SeqCst);
    let (code, out, err) = headless(&[
        "shortnames",
        &url,
        "--json",
        "--max-requests",
        "40",
        "--threads",
        "2",
    ]);
    assert_eq!(code, 0, "{err}");
    let answer: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(answer["vulnerable"], true);
    assert_eq!(answer["requests_sent"], 40);
    assert_eq!(answer["stopped"], "Request cap of 40 reached");
    assert_eq!(asked.load(Ordering::SeqCst) - before, 40);

    // The server's root shows nothing.
    let root = format!("http://127.0.0.1:{port}/");
    let (code, out, err) = headless(&["shortnames", &root]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "");
    assert!(err.contains("No sign of IIS short names"), "{err}");
}

#[test]
fn a_scope_list_decides_what_may_be_asked() {
    let (port, asked) = server();
    let url = format!("http://127.0.0.1:{port}/files/");
    let dir = std::env::temp_dir().join(format!("wp-shortnames-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let other = dir.join("other.txt");
    std::fs::write(&other, "http://127.0.0.1:1/\n").unwrap();
    let (code, _, err) = headless(&[
        "shortnames",
        &url,
        "--scope-urls",
        &other.display().to_string(),
    ]);
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains(&format!("shortnames: {url} is out of scope")),
        "{err}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing was sent");

    let excluded = dir.join("excluded.txt");
    std::fs::write(&excluded, format!("{url}\n")).unwrap();
    let (code, _, err) = headless(&[
        "shortnames",
        &url,
        "--scope-exclude-urls",
        &excluded.display().to_string(),
    ]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing was sent");

    let own = dir.join("own.txt");
    std::fs::write(&own, format!("http://127.0.0.1:{port}/\n")).unwrap();
    let (code, out, err) = headless(&[
        "shortnames",
        &url,
        "--scope-urls",
        &own.display().to_string(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_command_lines_end_with_the_usage() {
    for (args, want) in [
        (&["shortnames"][..], "shortnames takes one URL"),
        (
            &["shortnames", "http://127.0.0.1:9/", "--threads", "many"],
            "--threads takes a number up to 32",
        ),
        (
            &["shortnames", "http://127.0.0.1:9/", "--bogus"],
            "unknown option '--bogus'",
        ),
    ] {
        let (code, _, err) = headless(args);
        assert_eq!(code, 2, "{args:?}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
    let (code, _, err) = headless(&["shortnames", "nonsense"]);
    assert_eq!(code, 1);
    assert!(err.contains("shortnames: not a URL: nonsense"), "{err}");
}
