//! Project connection timeouts (Settings > Network > Connections >
//! Timeouts) from `webprobe-headless --config-file`: a request to a
//! server that accepts and never answers waits the configured normal
//! timeout, not Burp's default two minutes.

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

/// A port nothing listens on now.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `proxy` with a config file whose normal timeout is half a second: a
/// request through it to a server that never answers comes back (as the
/// proxy's error) in about that time, not after Burp's default 120 s.
#[test]
fn a_config_files_normal_timeout_bounds_the_wait_for_a_silent_server() {
    use std::io::{Read, Write};
    let data = fresh("normal");
    let config = data.join("options.json");
    std::fs::write(
        &config,
        r#"{"project_options":{"connections":{"timeouts":{"normal_timeout":500}}}}"#,
    )
    .unwrap();
    let origin = silent_origin();
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args([
            "--config-file",
            config.to_str().unwrap(),
            "proxy",
            "--port",
            &port.to_string(),
            "--seconds",
            "90",
        ])
        .env("WEBPROBE_DATA_DIR", &data)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run webprobe-headless");
    let ready = Instant::now();
    let mut client = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(c) => break c,
            Err(_) if ready.elapsed() < Duration::from_secs(60) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => {
                let _ = child.kill();
                panic!("proxy did not start: {e}");
            }
        }
    };
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let started = Instant::now();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer);
    let took = started.elapsed();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&data);
    // Burp's default normal timeout is 120 s; the client gives up at 60.
    assert!(
        took < Duration::from_secs(20),
        "took {took:?}: {}",
        String::from_utf8_lossy(&answer)
    );
}
