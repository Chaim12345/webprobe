//! #1771: a proxy run that is killed keeps what it recorded.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Start the proxy on `project`; its port, once it listens, and what it
/// printed until then.
fn proxy(dir: &Path, project: &Path) -> (Child, u16, String) {
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .env("HOME", dir)
        .args(["proxy", "--daemon", "--port", &port.to_string()])
        .arg("--project")
        .arg(project)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap());
    let mut said = String::new();
    while !said.contains("proxy listening") {
        let read = lines.read_line(&mut said).unwrap();
        assert!(read > 0, "the proxy ended: {said}");
    }
    // Keep reading, so the run never waits for its output to be taken.
    std::thread::Builder::new()
        .spawn(move || std::io::copy(&mut lines, &mut std::io::sink()))
        .unwrap();
    (child, port, said)
}

/// Send requests through the proxy until `until`; when each was answered.
fn browse(proxy: u16, target: u16, from: usize, until: Instant) -> Vec<Instant> {
    let mut answered = Vec::new();
    while Instant::now() < until {
        let n = from + answered.len();
        let mut conn = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        write!(
            conn,
            "GET http://127.0.0.1:{target}/{n} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        conn.read_to_string(&mut response).unwrap();
        assert!(response.contains(&format!("page /{n}")), "{response}");
        answered.push(Instant::now());
    }
    answered
}

fn site() -> u16 {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = site.local_addr().unwrap().port();
    std::thread::Builder::new()
        .spawn(move || {
            for mut conn in site.incoming().flatten() {
                let mut line = String::new();
                let mut head = BufReader::new(conn.try_clone().unwrap());
                let _ = head.read_line(&mut line);
                let mut rest = String::new();
                while head.read_line(&mut rest).is_ok_and(|n| n > 2) {}
                let body = format!("page {} ", line.split(' ').nth(1).unwrap_or_default());
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        })
        .unwrap();
    port
}

#[test]
fn a_killed_proxy_run_keeps_its_traffic() {
    for name in ["p.wpdb", "p.json"] {
        let dir = std::env::temp_dir().join(format!("wp-killed-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let project = dir.join(name);
        let target = site();
        let mut answered = Vec::new();
        // Killed twice: before the project was ever saved, and after.
        for round in 0..2 {
            let (mut child, port, said) = proxy(&dir, &project);
            assert_eq!(said.contains("were recovered"), round == 1, "{said}");
            let until = Instant::now() + Duration::from_millis(1500);
            let before = answered.len();
            answered.extend(browse(port, target, before, until));
            // SIGKILL, right after the last answer.
            let killed = Instant::now();
            child.kill().unwrap();
            child.wait().unwrap();
            // The bound is 100 ms; a loaded test machine gets more.
            let bound = Duration::from_millis(500);
            let safe = answered.iter().filter(|at| killed - **at > bound).count();
            assert!(safe > before, "too few requests to tell");

            let data = webprobe_core::project::load(&project).unwrap();
            let kept: Vec<&str> = data.history.iter().map(|h| h.path.as_str()).collect();
            let lost: Vec<usize> = (0..answered.len())
                .filter(|n| !kept.contains(&format!("/{n}").as_str()))
                .collect();
            assert!(lost.iter().all(|n| *n >= safe), "lost {lost:?} of {safe}");
            eprintln!(
                "{name}, round {round}: {} answered, {} lost; the oldest lost was answered {:?} before the kill",
                answered.len(),
                lost.len(),
                lost.first().map(|n| killed - answered[*n])
            );
            // Numbers go on after what is there.
            answered.truncate(lost.first().copied().unwrap_or(answered.len()));
        }
        // A run that ends by itself leaves the project file alone.
        let (child, _, _) = proxy(&dir, &project);
        let ended = Command::new("kill").arg(child.id().to_string()).status();
        assert!(ended.unwrap().success());
        let mut child = child;
        assert!(child.wait().unwrap().success());
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("recovery"))
            .collect();
        assert!(left.is_empty() && project.exists(), "{left:?}");
        let data = webprobe_core::project::load(&project).unwrap();
        assert!(data.history.len() >= answered.len() && data.recovered == 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
