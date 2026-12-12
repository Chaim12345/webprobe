use std::io::{Read, Write};
use std::net::TcpListener;

use serde_json::json;

#[test]
fn tools_and_call_reach_the_rest_api() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let read = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..read]);
            let body = if request.starts_with("GET") {
                json!({"tools": [{"name": "project_info"}]}).to_string()
            } else {
                json!({"ok": true, "tool": "project_info", "content": "{}"}).to_string()
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    let client = webprobe_sdk::Client::new(format!("http://127.0.0.1:{port}"), "KEY");
    let tools = client.tools().unwrap();
    assert_eq!(tools["tools"][0]["name"], "project_info");
    let called = client.call("project_info", json!({})).unwrap();
    assert_eq!(called["ok"], true);
    assert_eq!(called["tool"], "project_info");
}
