//! Project connection timeouts (Settings > Network > Connections >
//! Timeouts) from `webprobe-headless --config-file`: a server that accepts
//! and never answers costs the run the configured normal timeout, not
//! Burp's default two minutes.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-timeouts-{name}-{}-{n}",
            std::process::id()
        ));
        if std::fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    unreachable!()
}

/// Accepts every connection and keeps it open without a byte of answer.
fn silent_origin() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming().flatten() {
            held.push(s);
        }
    });
    port
}

#[test]
fn a_config_files_normal_timeout_bounds_the_wait_for_a_silent_server() {
    let data = fresh("normal");
    let config = data.join("options.json");
    std::fs::write(
        &config,
        r#"{"project_options":{"connections":{"timeouts":{"normal_timeout":500}}}}"#,
    )
    .unwrap();
    let port = silent_origin();
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args([
            "--config-file",
            config.to_str().unwrap(),
            "scan",
            &format!("http://127.0.0.1:{port}/"),
        ])
        .env("WEBPROBE_DATA_DIR", &data)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    let took = started.elapsed();
    let err = String::from_utf8_lossy(&out.stderr);
    // Burp's default normal timeout is 120 s: the run would take at least
    // that long without the setting.
    assert!(took < Duration::from_secs(60), "took {took:?}\n{err}");
    assert!(!err.contains("connections.timeouts"), "{err}");
    let _ = std::fs::remove_dir_all(&data);
}
