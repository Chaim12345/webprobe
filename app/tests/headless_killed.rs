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

/// Send requests through the proxy until `until`; when each was answered,
/// and how long that took.
fn browse(proxy: u16, target: u16, from: usize, until: Instant) -> Vec<(Instant, Duration)> {
    let mut answered = Vec::new();
    while Instant::now() < until {
        let n = from + answered.len();
        let sent = Instant::now();
        let mut conn = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        write!(
            conn,
            "GET http://127.0.0.1:{target}/{n} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        conn.read_to_string(&mut response).unwrap();
        assert!(response.contains(&format!("page /{n}")), "{response}");
        let now = Instant::now();
        answered.push((now, now - sent));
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

/// An exchange that took this long says the proxy, or the whole machine,
/// stood still for a while: an ordinary one takes a millisecond or two.
const STOOD_STILL: Duration = Duration::from_millis(30);

/// Kill the proxy on `project` right after the last of some traffic, and
/// look at what the project holds then. `answered` has the exchanges that
/// are in it so far and gets the new ones that were kept. Says how long
/// before the kill the oldest lost exchange was answered, and whether an
/// exchange near it shows that the proxy stood still.
fn kill_under_load(
    dir: &Path,
    project: &Path,
    target: u16,
    answered: &mut Vec<(Instant, Duration)>,
) -> (Duration, bool) {
    let (mut child, port, said) = proxy(dir, project);
    // A log that an earlier kill left is read when the next run starts.
    let earlier = project.exists() || !answered.is_empty();
    assert_eq!(said.contains("were recovered"), earlier, "{said}");
    let until = Instant::now() + Duration::from_millis(1200);
    let before = answered.len();
    answered.extend(browse(port, target, before, until));
    // SIGKILL, right after the last answer.
    let killed = Instant::now();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(answered.len() > before + 20, "too few requests to tell");

    let data = webprobe_core::project::load(project).unwrap();
    // Kept means with its answer, not only that it was asked for.
    let kept: std::collections::HashSet<&str> = data
        .history
        .iter()
        .filter(|h| {
            let page = format!("page {} ", h.path);
            let response = h.response.as_deref().unwrap_or_default();
            response.windows(page.len()).any(|w| w == page.as_bytes())
        })
        .map(|h| h.path.as_str())
        .collect();
    let lost: Vec<usize> = (0..answered.len())
        .filter(|n| !kept.contains(format!("/{n}").as_str()))
        .collect();
    let oldest = lost
        .first()
        .map_or(Duration::ZERO, |n| killed - answered[*n].0);
    // From a little before the oldest lost one was answered.
    let near = killed - (oldest + STOOD_STILL).min(killed - answered[before].0);
    let mut recent = answered[before..].iter().filter(|(at, _)| *at >= near);
    let stood_still = recent.any(|(_, took)| *took > STOOD_STILL);
    eprintln!(
        "{}: {} answered, {} lost; the oldest lost was answered {oldest:?} before the kill{}",
        project.display(),
        answered.len(),
        lost.len(),
        if stood_still {
            "; the proxy stood still"
        } else {
            ""
        }
    );
    // What was not lost is all there, in order: numbers go on after it.
    assert!(
        lost.iter()
            .rev()
            .zip((0..answered.len()).rev())
            .all(|(n, at)| *n == at)
    );
    answered.truncate(lost.first().copied().unwrap_or(answered.len()));
    (oldest, stood_still)
}

#[test]
fn a_killed_proxy_run_loses_at_most_the_last_100_ms() {
    // The bound of the issue, which is the one the log itself goes by.
    let bound = webprobe_core::project::recovery_log::BOUND;
    assert_eq!(bound, Duration::from_millis(100));
    for name in ["p.wpdb", "p.json"] {
        let dir = std::env::temp_dir().join(format!("wp-killed-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let project = dir.join(name);
        let target = site();
        let mut answered = Vec::new();
        // Killed before the project was ever saved, and again with a log
        // beside it, until two kills have held the bound. A kill that lost
        // more while the proxy stood still says nothing about the log: a
        // machine that gives the proxy no time for longer than the bound
        // cannot keep to it. It is tried again, a few times.
        let mut held = 0;
        for kill in 1.. {
            let (oldest, stood_still) = kill_under_load(&dir, &project, target, &mut answered);
            if oldest <= bound {
                held += 1;
            } else {
                assert!(
                    stood_still,
                    "{name}: an exchange answered {oldest:?} before the kill is lost"
                );
            }
            if held == 2 {
                break;
            }
            assert!(kill < 8, "{name}: the machine is too busy to tell");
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
