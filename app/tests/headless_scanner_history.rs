//! #1666: `webprobe-headless scan` lists the requests its Scanner and crawl
//! send in the saved project's HTTP history, each with its source, unless
//! `--scanner-history off` (or the opened project's setting) says not to.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-scanhist-{name}-{}-{n}",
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

/// An origin that answers every request with a small page that links
/// nowhere.
fn origin() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let body = "<html><title>t</title>ok</html>";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    port
}

/// The saved project as JSON (the file is a header line, then the document).
fn project(path: &std::path::Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).expect("the project was saved");
    let (_, json) = text.split_once('\n').expect("a header line");
    serde_json::from_str(json).expect("the project document")
}

/// The source of each history row; a row without the key is the proxy's.
fn sources(project: &serde_json::Value) -> Vec<String> {
    project["history"]
        .as_array()
        .expect("history")
        .iter()
        .map(|row| row["source"].as_str().unwrap_or("proxy").to_string())
        .collect()
}

fn history_setting(project: &serde_json::Value) -> Option<bool> {
    project["proxy"]["incoming_request_edits"]["tool_requests_in_history"].as_bool()
}

#[test]
fn a_bogus_scanner_history_value_is_a_usage_error() {
    let data = fresh("usage");
    for mode in ["scan", "proxy"] {
        let out = headless(
            &[mode, "--scanner-history", "maybe", "http://127.0.0.1:9/"],
            &data,
        );
        assert_eq!(out.status.code(), Some(2), "{mode}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("--scanner-history takes on or off"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn a_scan_lists_its_requests_in_history_unless_told_not_to() {
    let data = fresh("scan");
    let port = origin();
    let url = format!("http://127.0.0.1:{port}/page");
    let on = data.join("on.wp");
    let off = data.join("off.wp");

    // The default: on. The crawl's request and the audit's are listed.
    let out = headless(
        &[
            "scan",
            "--crawl",
            &url,
            "--project",
            &on.display().to_string(),
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    let saved = project(&on);
    let listed = sources(&saved);
    assert!(listed.iter().any(|s| s == "crawler"), "{listed:?}\n{err}");
    assert!(listed.iter().any(|s| s == "scanner"), "{listed:?}\n{err}");
    assert!(
        listed.iter().all(|s| s == "crawler" || s == "scanner"),
        "nothing was proxied: {listed:?}"
    );
    // The crawl's items are the site map's, as before; history rows have
    // their own ids.
    assert!(
        !saved["crawl_items"].as_array().unwrap().is_empty(),
        "{err}"
    );
    let ids: std::collections::HashSet<u64> = saved["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids.len(), listed.len(), "history ids are unique");
    // On is the default, so the project does not need to say it.
    assert_ne!(history_setting(&saved), Some(false));

    // Off for the run: no history row, and the project keeps the choice.
    let out = headless(
        &[
            "scan",
            "--crawl",
            &url,
            "--scanner-history",
            "off",
            "--project",
            &off.display().to_string(),
        ],
        &data,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    let saved = project(&off);
    assert!(sources(&saved).is_empty(), "{:?}", sources(&saved));
    assert!(!saved["crawl_items"].as_array().unwrap().is_empty());
    assert_eq!(history_setting(&saved), Some(false));

    // Opening that project again, its setting applies: still nothing
    // listed. And the option wins over the project's setting.
    let out = headless(
        &[
            "scan",
            "--crawl",
            &url,
            "--project",
            &off.display().to_string(),
        ],
        &data,
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(sources(&project(&off)).is_empty());
    let out = headless(
        &[
            "scan",
            "--crawl",
            &url,
            "--scanner-history",
            "on",
            "--project",
            &off.display().to_string(),
        ],
        &data,
    );
    assert_eq!(out.status.code(), Some(0));
    let saved = project(&off);
    assert!(!sources(&saved).is_empty());
    assert_ne!(history_setting(&saved), Some(false));
    let _ = std::fs::remove_dir_all(&data);
}
