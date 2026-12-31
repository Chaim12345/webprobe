//! Scans started through the REST API keep to what each was asked for (#2461).

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use webprobe_core::{burp_config::ApiConfig, rest_api};

use crate::wsdl_tests::lab_serve;

const KEY: &str = "test-key";

fn call(port: u16, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let head = format!(
        "{method} /{KEY}/v0.1/{path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    s.write_all((head + body).as_bytes()).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    let code = answer.split(' ').nth(1).unwrap().parse().unwrap();
    let body = answer.split_once("\r\n\r\n").unwrap().1;
    (code, serde_json::from_str(body).unwrap())
}

/// Two scans of one site at the same time, each in its own folder. Every page
/// links to both folders and to one that is excluded, and shows its parameter
/// as it is.
#[test]
fn two_scans_side_by_side_keep_to_their_own_scope() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen_in = seen.clone();
    let lab = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let lab = lab_serve(lab, move |_, target, _| {
        seen_in.lock().unwrap().push(target.to_string());
        let query = target.split_once("q=").map_or("", |(_, value)| value);
        let shown = crate::util::url_decode(query);
        let text = format!(
            "<html><body><a href=/one/page?q=1>1</a><a href=/two/page?q=1>2</a><a href=/three/page?q=1>3</a><a href=/one/private/page?q=1>4</a><p>{shown}</p></body></html>"
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let api = ApiConfig {
        port: 0,
        keys: vec![KEY.to_string()],
        ..Default::default()
    };
    let port = rest_api::start(&shared, &api, Vec::new()).unwrap().port();
    let only_xss = json!({
        "crawler": {"crawl_optimization": {"crawl_strategy": "fastest"}},
        "scanner": {"issues_reported": {
            "select_individual_issues": true,
            "scan_only_selected_issues": true,
            "selected_issues": [{"type_index": "0x00200300", "enabled": true}]
        }}
    });
    let start = |folder: &str| {
        let origin = format!("http://127.0.0.1:{lab}");
        let body = json!({
            "urls": [format!("{origin}/{folder}/")],
            "scope": {
                "include": [{"rule": format!("{origin}/{folder}/")}],
                "exclude": [{"rule": format!("{origin}/one/private/")}]
            },
            "scan_configurations": [
                {"type": "CustomConfiguration", "config": only_xss.to_string()}
            ]
        });
        let (code, body) = call(port, "POST", "scan", &body.to_string());
        assert_eq!(code, 201, "{body}");
        body["task_id"].as_str().unwrap().to_string()
    };
    let scans = [("one", start("one")), ("two", start("two"))];
    for (folder, id) in &scans {
        let t0 = std::time::Instant::now();
        let done = loop {
            let (code, body) = call(port, "GET", &format!("scan/{id}"), "");
            assert_eq!(code, 200);
            if body["scan_status"] == "succeeded" {
                break body;
            }
            assert_ne!(body["scan_status"], "failed", "{body}");
            assert!(t0.elapsed().as_secs() < 240, "{body}");
            std::thread::sleep(std::time::Duration::from_millis(200));
        };
        let events = done["issue_events"].as_array().unwrap();
        assert!(!events.is_empty(), "{folder}: {done}");
        for event in events {
            let path = event["issue"]["path"].as_str().unwrap();
            assert!(
                path.starts_with(&format!("/{folder}/")),
                "{folder}: {event}"
            );
            assert_eq!(event["issue"]["type_index"], 0x0020_0300);
            assert_eq!(event["issue"]["severity"], "high");
            let shown = &event["issue"]["evidence"][0]["request_response"]["request"][0];
            assert_eq!(shown["type"], "DataSegment", "{event}");
        }
        assert_eq!(done["scan_metrics"]["crawl_and_audit_progress"], 100);
        assert!(done["scan_metrics"]["requests_made"].as_u64().unwrap() > 0);
        let last = events.last().unwrap()["id"].as_str().unwrap();
        let (_, rest) = call(port, "GET", &format!("scan/{id}?after={last}"), "");
        assert_eq!(rest["issue_events"], json!([]));
    }
    let seen = seen.lock().unwrap();
    for left_out in ["/three/", "/one/private/"] {
        let sent = seen.iter().find(|t| t.starts_with(left_out));
        assert_eq!(sent, None, "{left_out}");
    }
    rest_api::stop(&shared);
}
