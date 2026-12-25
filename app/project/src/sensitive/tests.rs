// Tests of `sensitive::tests` that open a project file.

use super::*;
use crate::net::{HistEntry, Shared};

const AWS: &str = "AKIAIOSFODNN7EXAMPL1";

fn response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: PHP/8.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn entry(id: u64, host: &str, path: &str, req_body: &str, resp_body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "POST".into(),
        host: host.into(),
        port: 443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\n\r\n{req_body}"
        )
        .into_bytes()
        .into(),
        resp_raw: Some(response(resp_body).into()),
        ..Default::default()
    }
}

#[test]
fn the_list_and_the_switches_are_saved_with_the_project() {
    use crate::project::{ProjectData, apply_engine_content, capture_engine_over};
    let first = Shared::in_memory();
    let mut card = Rule::new("Card", r"\d{4}-\d{4}-\d{4}-\d{4}");
    card.sections = Sections::EVERYTHING;
    card.severity = "high".into();
    card.mask_in_reports = false;
    set_rules(
        &first,
        vec![card, Rule::new("AWS key", r"AKIA[0-9A-Z]{16}")],
    )
    .unwrap();
    store(&first).update(|s| {
        s.live = true;
        s.in_scope_only = true;
    });
    let data = capture_engine_over(&first, ProjectData::default());
    assert_eq!(data.sensitive, *current(&first));
    let text = serde_json::to_string(&data).unwrap();
    assert!(text.contains("\"sensitive\""));
    let read: ProjectData = serde_json::from_str(&text).unwrap();
    // Opened in another session, with finds of its own from before.
    let second = Shared::in_memory();
    second.history.push(entry(1, "a.test", "/x", "", AWS));
    run_history(&second, &RunControl::default());
    assert_eq!(matches(&second).1, 1);
    apply_engine_content(&second, &read);
    assert_eq!(*current(&second), *current(&first));
    assert_eq!(
        matches(&second).1,
        0,
        "the finds of the project before are gone"
    );
    // A project that never touched the tool writes nothing, and an older
    // file without the section reads as the defaults.
    let plain = serde_json::to_string(&capture_engine_over(
        &Shared::in_memory(),
        ProjectData::default(),
    ))
    .unwrap();
    assert!(!plain.contains("\"sensitive\""));
    let old: ProjectData = serde_json::from_str(&plain).unwrap();
    assert!(old.sensitive.is_empty());
}
