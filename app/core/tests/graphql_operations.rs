//! A crawl asks a GraphQL API for its schema and brings each operation as an
//! item of its own, to be audited like a page.

use std::io::{Read, Write};
use std::sync::Arc;

use webprobe_core::{net, scan};
use webprobe_support::sync::Mutex;

const SCHEMA: &str = r#"{"data":{"__schema":{
"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null,
"types":[
 {"kind":"OBJECT","name":"Query","fields":[
  {"name":"pastes","args":[{"name":"filter","type":{"kind":"SCALAR","name":"String"}}],"type":{"kind":"SCALAR","name":"String"}},
  {"name":"deleteAllPastes","args":[],"type":{"kind":"SCALAR","name":"Boolean"}}]},
 {"kind":"OBJECT","name":"Mutation","fields":[
  {"name":"createPaste","args":[{"name":"title","type":{"kind":"SCALAR","name":"String"}}],"type":{"kind":"SCALAR","name":"String"}},
  {"name":"editPaste","args":[{"name":"id","type":{"kind":"SCALAR","name":"Int"}}],"type":{"kind":"SCALAR","name":"String"}}]},
 {"kind":"SCALAR","name":"String"},{"kind":"SCALAR","name":"Int"},{"kind":"SCALAR","name":"Boolean"}]}}}"#;

/// A site whose only page links nowhere, with a GraphQL API at /graphql that
/// shows its schema or refuses to. Its port, and the bodies the API was sent.
fn site(introspection: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let log = bodies.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let n = s.read(&mut buf).unwrap_or(0);
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    if n == 0 {
                        break (text, String::new());
                    }
                    continue;
                };
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if n == 0 || body.len() >= length {
                    break (head.to_string(), body.to_string());
                }
            };
            let (status, kind, answer) = if head.starts_with("POST /graphql ") {
                log.lock().push(body.clone());
                let answer = match body.contains("__schema") {
                    true if introspection => SCHEMA,
                    true => r#"{"errors":[{"message":"introspection is off"}]}"#,
                    false => r#"{"data":{}}"#,
                };
                ("200 OK", "application/json", answer)
            } else if head.starts_with("GET / ") {
                ("200 OK", "text/html", "<html><body>hello</body></html>")
            } else {
                ("404 Not Found", "text/html", "<html>no such page</html>")
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (port, bodies)
}

/// The bodies of the items a crawl of the site brings from its API.
fn crawled(port: u16, write_methods: bool) -> Vec<String> {
    webprobe_core::register_runtime();
    let shared = Arc::new(net::Shared::in_memory());
    {
        let config = webprobe_core::scan_config::shared_config(&shared);
        let mut config = config.lock();
        config.crawl.engine = "none".into();
        config.write_methods = write_methods;
    }
    scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    assert!(
        shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(60)))
    );
    let items = shared.crawl.items.snapshot();
    items
        .iter()
        .filter(|e| e.path == "/graphql")
        .map(|e| String::from_utf8_lossy(&e.req_raw).into_owned())
        .map(|raw| raw.split_once("\r\n\r\n").unwrap().1.to_string())
        .collect()
}

fn names(bodies: &[String]) -> Vec<String> {
    bodies
        .iter()
        .map(|b| {
            let sent: serde_json::Value = serde_json::from_str(b).unwrap();
            sent["operationName"].as_str().unwrap_or("").to_string()
        })
        .collect()
}

#[test]
fn each_operation_of_a_graphql_api_is_an_item() {
    let (port, _) = site(true);
    let items = crawled(port, false);
    assert_eq!(names(&items), ["pastes", "createPaste"]);
    assert!(
        items[0].contains(r#""variables":{"filter":"string"}"#),
        "{}",
        items[0]
    );
}

#[test]
fn operations_that_change_data_wait_for_the_users_word() {
    let (port, bodies) = site(true);
    crawled(port, false);
    let sent = bodies.lock().join("\n");
    assert!(
        !sent.contains("deleteAllPastes") && !sent.contains("editPaste"),
        "{sent}"
    );
    let (port, _) = site(true);
    let items = crawled(port, true);
    assert_eq!(
        names(&items),
        ["pastes", "createPaste", "deleteAllPastes", "editPaste"]
    );
}

#[test]
fn an_api_that_hides_its_schema_is_one_item() {
    let (port, _) = site(false);
    let items = crawled(port, false);
    assert_eq!(items, [r#"{"query":"query{__typename}"}"#]);
}
