use super::super::passive_checks::{run_passive, run_passive_in};
use super::*;
use webprobe_scan_state::passive_state::PassiveState;

fn exchange(path: &str, content_type: &str, body: &str) -> HistEntry {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    HistEntry {
        method: "GET".into(),
        host: "app.h.test".into(),
        port: 443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: app.h.test\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(resp.into_bytes().into()),
        ..Default::default()
    }
}

fn js(body: &str) -> HistEntry {
    exchange("/static/app.js", "application/javascript", body)
}

fn only(e: &HistEntry, c: CheckDef) -> Vec<ScanIssue> {
    run_passive(e, &|id| id == c.id)
}

fn with_state(e: &HistEntry, c: CheckDef, state: &PassiveState) -> Vec<ScanIssue> {
    run_passive_in(e, &|id| id == c.id, Some(state))
}

/// Token shapes put together here, so no file holds one.
fn access_key() -> String {
    format!("AKIA{}", "Q7".repeat(8))
}

fn key_body() -> String {
    "TUlJRXZRSUJBREFOQmdrcWhraUc5dzBC".repeat(3)
}

fn evidence_text(i: &ScanIssue) -> String {
    let e = &i.evidence[0];
    let mut out = String::from_utf8_lossy(&e.request).into_owned();
    out.push_str(&String::from_utf8_lossy(
        e.response.as_deref().unwrap_or_default(),
    ));
    out
}

#[test]
fn secrets_are_reported_masked_in_the_text_and_the_evidence() {
    let key = access_key();
    let body = format!(
        "const k = \"{key}\"; const pem = \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\";",
        key_body()
    );
    let found = only(&js(&body), CH_JS_SECRETS);
    assert_eq!(found.len(), 1);
    let issue = &found[0];
    assert!(
        issue.detail.contains("AWS access key id"),
        "{}",
        issue.detail
    );
    assert!(issue.detail.contains("Private key"), "{}", issue.detail);
    assert!(
        issue.detail.contains("AKIA************Q7Q7"),
        "{}",
        issue.detail
    );
    let evidence = evidence_text(issue);
    for text in [&issue.detail, &evidence] {
        assert!(!text.contains(&key), "{text}");
        assert!(!text.contains(&key_body()), "{text}");
    }
    assert!(evidence.contains("AKIA************Q7Q7"), "{evidence}");
}

#[test]
fn a_short_secret_is_masked_alike_in_the_text_and_the_evidence() {
    let value = ["s3cr", "3tPa", "ss0r"].concat();
    let found = only(&js(&format!("var password = '{value}';")), CH_JS_SECRETS);
    assert_eq!(found.len(), 1);
    for text in [&found[0].detail, &evidence_text(&found[0])] {
        assert!(text.contains("s3********0r"), "{text}");
    }
}

#[test]
fn placeholders_and_a_bare_key_header_are_not_secrets() {
    let body = r#"var apiKey = "your_api_key_here"; if (pem.startsWith("-----BEGIN PRIVATE KEY-----")) {}"#;
    assert!(only(&js(body), CH_JS_SECRETS).is_empty());
    // A response that is not a script is not mined.
    let json = format!("{{\"k\":\"{}\"}}", access_key());
    let data = exchange("/data", "application/json", &json);
    assert!(only(&data, CH_JS_SECRETS).is_empty());
}

#[test]
fn an_inline_script_of_a_page_is_mined() {
    let body = format!("<html><script>var k='{}'</script></html>", access_key());
    let page = exchange("/", "text/html", &body);
    assert_eq!(only(&page, CH_JS_SECRETS).len(), 1);
    let prose = format!("<html><p>{}</p></html>", access_key());
    assert!(only(&exchange("/", "text/html", &prose), CH_JS_SECRETS).is_empty());
}

const MAP: &str = r#"{"version":3,"sources":["webpack://app/src/admin.ts","webpack://app/node_modules/@h-test/auth/index.js"],"sourcesContent":["// admin",null],"mappings":""}"#;

#[test]
fn a_source_map_seen_first_has_its_files_listed_on_the_script() {
    let state = PassiveState::default();
    let map = exchange("/static/app.js.map", "application/json", MAP);
    assert!(with_state(&map, CH_JS_SOURCE_MAP, &state).is_empty());
    let found = with_state(
        &js("run();\n//# sourceMappingURL=app.js.map"),
        CH_JS_SOURCE_MAP,
        &state,
    );
    assert_eq!(found.len(), 1);
    assert!(
        found[0]
            .detail
            .contains("src/admin.ts (8 bytes of source included)")
    );
}

#[test]
fn a_source_map_seen_later_is_reported_on_the_waiting_script() {
    let state = PassiveState::default();
    let first = with_state(
        &js("run();\n//# sourceMappingURL=app.js.map"),
        CH_JS_SOURCE_MAP,
        &state,
    );
    assert_eq!(first.len(), 1);
    assert!(first[0].detail.contains("did not request it"));
    let map = exchange("/static/app.js.map", "application/json", MAP);
    let then = with_state(&map, CH_JS_SOURCE_MAP, &state);
    assert_eq!(then.len(), 1);
    assert_eq!(then[0].path, "/static/app.js");
    assert!(then[0].detail.contains("src/admin.ts"));
    assert_ne!(then[0].ident, first[0].ident, "not merged away");
}

#[test]
fn a_script_without_a_source_map_comment_has_none() {
    assert!(only(&js("run(); // see the docs"), CH_JS_SOURCE_MAP).is_empty());
}

#[test]
fn packages_are_listed_from_imports_requires_and_source_maps() {
    let body = r#"import {a} from "@h-test/ui/button"; const b = require('left-pad'); import("lazy-mod"); require("fs"); import c from "./local";"#;
    let found = only(&js(body), CH_JS_NPM_PACKAGES);
    let detail = &found[0].detail;
    for name in [
        "<li>@h-test/ui</li>",
        "<li>left-pad</li>",
        "<li>lazy-mod</li>",
    ] {
        assert!(detail.contains(name), "{name}: {detail}");
    }
    assert!(
        !detail.contains("<li>fs</li>") && !detail.contains("local"),
        "{detail}"
    );
    let map = exchange("/a.js.map", "application/json", MAP);
    assert!(
        only(&map, CH_JS_NPM_PACKAGES)[0]
            .detail
            .contains("@h-test/auth")
    );
    let none = js(r#"var from = "here"; require("./x"); require(7)"#);
    assert!(only(&none, CH_JS_NPM_PACKAGES).is_empty());
}

#[test]
fn storage_and_api_addresses_are_listed_without_their_queries() {
    let body = r#"a="https://bucket-h.s3.eu-west-1.amazonaws.com/u?sig=abc"; b="https://api.h.test/users"; c="gs://h-backups/x""#;
    let found = only(&js(body), CH_JS_CLOUD_URLS);
    let detail = &found[0].detail;
    for part in [
        "Amazon S3 storage: https://bucket-h.s3.eu-west-1.amazonaws.com/u",
        "API address: https://api.h.test/users",
        "Google Cloud Storage: gs://h-backups/x",
    ] {
        assert!(detail.contains(part), "{part}: {detail}");
    }
    assert!(!detail.contains("sig="), "{detail}");
    let plain = js(r#"a="https://www.h.test/about""#);
    assert!(only(&plain, CH_JS_CLOUD_URLS).is_empty());
}

#[test]
fn other_hosts_of_the_domain_are_listed() {
    let found = only(
        &js(r#"x="https://admin.h.test/"; y="app.h.test"; z="cdn.other.test""#),
        CH_JS_SUBDOMAINS,
    );
    let detail = &found[0].detail;
    assert!(detail.contains("<li>admin.h.test</li>"), "{detail}");
    assert!(
        !detail.contains("app.h.test") && !detail.contains("other.test"),
        "{detail}"
    );
    assert!(only(&js(r#"x="app.h.test""#), CH_JS_SUBDOMAINS).is_empty());
}

#[test]
fn endpoints_are_reported_and_held_for_the_site_map() {
    let state = PassiveState::default();
    let body = r#"fetch("/api/v2/orders"); load("https://app.h.test/admin"); go("https://cdn.other.test/x/y")"#;
    let found = with_state(&js(body), CH_JS_ENDPOINTS, &state);
    assert_eq!(found.len(), 1);
    let links: Vec<(String, String)> = state.take_script_links().into_iter().collect();
    let origin = "https://app.h.test".to_string();
    assert_eq!(
        links,
        [
            (origin.clone(), "/admin".to_string()),
            (origin, "/api/v2/orders".to_string())
        ]
    );
    assert!(with_state(&js("var n = 1;"), CH_JS_ENDPOINTS, &state).is_empty());
    assert!(state.take_script_links().is_empty());
}

#[test]
fn a_scan_mines_scripts_only_with_the_webprobe_extra_checks() {
    crate::register();
    let shared = crate::net::Shared::in_memory();
    let e = js(r#"fetch("/api/v2/orders")"#);
    let names = |v: Vec<ScanIssue>| {
        v.into_iter()
            .filter(|i| i.name == CH_JS_ENDPOINTS.name)
            .count()
    };
    assert_eq!(names(crate::scan::passive_check_for(&shared, &e)), 0);
    assert!(shared.crawl.links.lock().is_empty());
    shared
        .scan_cfg
        .extra_checks
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(names(crate::scan::passive_check_for(&shared, &e)), 1);
    assert!(shared.crawl.links.lock().contains(&(
        "https://app.h.test".to_string(),
        "/api/v2/orders".to_string()
    )));
}
