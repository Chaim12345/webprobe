//! A headless run does not start on a project that another WebProbe has open
//! when it would save to it: its results would be lost at the end (DL-6).

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"));
    command
        .args(args)
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .env("HOME", dir)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null());
    command
}

fn run(dir: &Path, args: &[&str]) -> (Output, String) {
    let out = command(dir, args).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    (out, said)
}

/// Ends the first WebProbe also when a check below fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A proxy that has `project` open.
fn holder(dir: &Path, project: &str) -> Running {
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port().to_string();
    drop(free);
    let args = ["proxy", "--daemon", "--port", &port, "--project", project];
    let mut child = command(dir, &args).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap());
    let running = Running(child);
    let mut said = String::new();
    while !said.contains("proxy listening") {
        let read = lines.read_line(&mut said).unwrap();
        assert!(read > 0, "the proxy ended: {said}");
    }
    std::thread::Builder::new()
        .spawn(move || std::io::copy(&mut lines, &mut std::io::sink()))
        .unwrap();
    running
}

#[test]
fn a_run_that_would_save_to_a_held_project_stops_before_it_sends() {
    let dir = Dir(std::env::temp_dir().join(format!("wp-held-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let project = dir.0.join("p.wpdb");
    webprobe_core::project::save(&project, &webprobe_core::project::ProjectData::default())
        .unwrap();
    let path = project.to_str().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let url = format!("http://{}/", target.local_addr().unwrap());

    let first = holder(&dir.0, path);
    let before = std::fs::read(&project).unwrap();
    let runs: [&[&str]; 4] = [
        &["scan", &url, "--project", path],
        &["proxy", "--port", "0", "--seconds", "1", "--project", path],
        &["authz", "--project", path, "--scope", &url],
        &["collection", "run", "--project", path, "--collection", "c"],
    ];
    for args in runs {
        let (out, said) = run(&dir.0, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
        assert!(
            said.contains("is open in another WebProbe"),
            "{args:?}: {said}"
        );
    }
    let sent = target.accept().map(|_| ());
    assert_eq!(
        sent.unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "something was sent"
    );
    assert_eq!(std::fs::read(&project).unwrap(), before);

    // One that only reads the project goes on, past the point where the others
    // stop: this project has no scope, so nothing is sent.
    let words = dir.0.join("words.txt");
    std::fs::write(&words, "a\nb\n").unwrap();
    let (words, fuzzed) = (words.to_str().unwrap(), format!("{url}FUZZ"));
    let args = ["fast", "-u", &fuzzed, "-w", words, "--project", path];
    let (_, said) = run(&dir.0, &args);
    assert!(!said.contains("would save to it"), "{said}");
    assert!(said.contains("this run does not save to it"), "{said}");

    // And with the first one gone it is free again, after a kill too.
    drop(first);
    let (_, said) = run(&dir.0, &["authz", "--project", path, "--scope", &url]);
    assert!(said.contains("opened"), "{said}");
    assert!(!said.contains("another WebProbe"), "{said}");
}
