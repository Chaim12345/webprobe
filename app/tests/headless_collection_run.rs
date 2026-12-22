//! `webprobe-headless collection run`: its exit status says whether the
//! collection's tests passed, and the JUnit file has them.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

/// Answers every request with `status`.
fn serve(status: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    origin
}

fn run(status: &'static str) -> (Option<i32>, String) {
    let origin = serve(status);
    let dir = std::env::temp_dir().join(format!(
        "webprobe-collection-run-{}-{}",
        std::process::id(),
        &status[..3]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("collection.json");
    let junit = dir.join("junit.xml");
    let doc = serde_json::json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [{
            "name": "health",
            "request": {"method": "GET", "url": "{{base}}/health"},
            "event": [{"listen": "test", "script": {"exec": [
                "pm.test(\"status is 200\", function () { pm.response.to.have.status(200); });"]}}],
        }],
    });
    std::fs::write(&file, doc.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(["collection", "run"])
        .arg(&file)
        .args(["--api-var", &format!("base={origin}"), "--junit"])
        .arg(&junit)
        .env("WEBPROBE_DATA_DIR", dir.join("data"))
        .output()
        .unwrap();
    let xml = std::fs::read_to_string(&junit).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code(), xml)
}

#[test]
fn a_passing_collection_exits_zero() {
    let (code, xml) = run("200 OK");
    assert_eq!(code, Some(0), "{xml}");
    assert!(xml.contains("failures=\"0\""), "{xml}");
}

#[test]
fn a_failing_test_exits_nonzero() {
    let (code, xml) = run("503 Service Unavailable");
    assert_eq!(code, Some(5), "{xml}");
    assert!(xml.contains("<failure message="), "{xml}");
}
