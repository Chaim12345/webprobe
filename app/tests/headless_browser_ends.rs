//! #1829: a scan that is ended in its browser crawl leaves no browser and no
//! profile folder behind.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A site whose pages link on without end.
fn site() -> u16 {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = site.local_addr().unwrap().port();
    std::thread::Builder::new()
        .spawn(move || {
            for mut conn in site.incoming().flatten() {
                let mut head = BufReader::new(conn.try_clone().unwrap()).lines();
                let first = head.next().and_then(Result::ok).unwrap_or_default();
                for _ in head.map_while(Result::ok).take_while(|l| !l.is_empty()) {}
                let n = first.bytes().filter(|b| *b == b'n').count();
                let body = format!("<a href=/{}>next</a>", "n".repeat(n + 1));
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        })
        .unwrap();
    port
}

/// A folder of its own for one test; None without a Chromium.
fn folder(name: &str) -> Option<PathBuf> {
    webprobe_core::paths::chromium().ok()?;
    let dir = std::env::temp_dir().join(format!("wp-browser-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tmp")).unwrap();
    Some(dir)
}

/// Start a crawling scan with `dir`/tmp as its temp folder, and wait until
/// its browser crawl is under way.
fn scan(dir: &Path, port: u16) -> Child {
    let before = folders(dir);
    let child = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .env("HOME", dir)
        .env("TMPDIR", dir.join("tmp"))
        .args(["scan", "--crawl", "--crawl-engine", "chromium"])
        .arg("--project")
        .arg(dir.join("p.json"))
        .arg(format!("http://127.0.0.1:{port}/"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    while browsers(dir).is_empty() || folders(dir) == before {
        assert!(t0.elapsed() < Duration::from_secs(60), "no browser crawl");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_secs(1));
    child
}

/// The profile folders in the scan's temp folder.
fn folders(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir.join("tmp"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("webprobe-crawl-"))
        .collect()
}

/// Processes, zombies left out, that name the scan's temp folder.
fn browsers(dir: &Path) -> Vec<String> {
    let marker = dir
        .join("tmp")
        .join("webprobe-crawl-")
        .display()
        .to_string();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .map(|c| String::from_utf8_lossy(&c).replace('\0', " "))
        .filter(|c| c.contains(&marker))
        .collect()
}

fn signal(child: &Child, name: &str) {
    let sent = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status();
    assert!(sent.unwrap().success());
}

#[test]
fn a_scan_stopped_in_its_browser_crawl_closes_the_browser_and_saves() {
    let Some(dir) = folder("stopped") else {
        return;
    };
    let mut child = scan(&dir, site());
    let t0 = Instant::now();
    signal(&child, "-TERM");
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(128 + 15), "{said}");
    // `docker stop` kills after 10 s; a loaded test machine gets more.
    assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
    assert_eq!(browsers(&dir), Vec::<String>::new());
    assert_eq!(folders(&dir), Vec::<String>::new());
    assert!(dir.join("p.json").exists(), "{said}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_killed_scan_leaves_no_browser_and_the_next_one_removes_its_folder() {
    let Some(dir) = folder("killed") else {
        return;
    };
    let port = site();
    let mut child = scan(&dir, port);
    child.kill().unwrap();
    child.wait().unwrap();
    let t0 = Instant::now();
    while !browsers(&dir).is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "{:?}",
            browsers(&dir)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let left = folders(&dir);
    assert_eq!(left.len(), 1);

    let mut child = scan(&dir, port);
    let now = folders(&dir);
    assert!(now.len() == 1 && now != left, "{left:?}, then {now:?}");
    signal(&child, "-TERM");
    child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
