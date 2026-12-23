use serde_json::json;

use super::*;
use crate::api_client::EnvVariable;
use crate::authz::Verdict;

use webprobe_support::util;

/// A loopback API: `/login` hands out a token; anything else wants one.
fn api() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&got).into_owned();
            let (status, body) = if request.contains(" /login") {
                ("200 OK", r#"{"token":"signed-in-token"}"#)
            } else if request.contains("Authorization: Bearer ") {
                (
                    "200 OK",
                    r#"{"account":"the protected answer of this account"}"#,
                )
            } else {
                ("401 Unauthorized", r#"{"error":"sign in"}"#)
            };
            kept.lock().unwrap().push(request);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (origin, seen)
}

/// A project with one collection: a login, a read and a write, under a
/// bearer token.
fn project(origin: &str) -> (Arc<Shared>, String) {
    let doc = json!({
        "info": {"name": "Shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
        "item": [
            {"name": "Login",
             "request": {"method": "GET", "url": format!("{origin}/login"), "auth": {"type": "noauth"}},
             "event": [{"listen": "test", "script": {"exec": [
                 "pm.environment.set(\"token\", pm.response.json().token);"]}}]},
            {"name": "Account", "item": [
                {"name": "Me", "request": {"method": "GET", "url": format!("{origin}/me")}},
                {"name": "Change", "request": {"method": "POST", "url": format!("{origin}/me")}},
            ]},
        ],
    });
    let shared = Shared::in_memory();
    let collection = api_client::import_postman(&doc.to_string()).unwrap();
    let id = api_client::update(&shared, |section| {
        for (name, token) in [("admin", "token-of-admin"), ("user", "token-of-user")] {
            section.environments.push(Environment {
                id: name.into(),
                name: name.into(),
                variables: vec![EnvVariable {
                    enabled: true,
                    name: "token".into(),
                    value: token.into(),
                    secret: true,
                }],
                save_secrets: false,
            });
        }
        Ok::<_, ()>(api_client::add_collection(section, collection))
    })
    .unwrap();
    (shared, id)
}

fn source(shared: &Shared, id: &str, folder: Option<&str>) -> Source {
    Source::of(&api_client::current(shared), id, folder, None).unwrap()
}

fn anywhere(_: &str) -> bool {
    true
}

fn never() -> bool {
    false
}

fn environment_identity(name: &str) -> IdentitySpec {
    IdentitySpec {
        name: String::new(),
        from: IdentityFrom::Environment {
            environment: name.into(),
        },
    }
}

fn authorization(e: &HistEntry) -> Option<String> {
    util::get_header(&util::parse_http(&e.req_raw).headers, "authorization")
}

#[test]
fn scan_items_carry_the_collection_auth_after_signing_in() {
    let (origin, seen) = api();
    let (shared, id) = project(&origin);
    // A folder without the login: it is signed in first all the same.
    let set = prepare_scan(
        &shared,
        &source(&shared, &id, Some("Account")),
        &anywhere,
        &never,
    )
    .unwrap();
    assert_eq!(set.entries.len(), 2, "{:?}", set.log);
    for entry in &set.entries {
        assert_eq!(
            authorization(entry).as_deref(),
            Some("Bearer signed-in-token")
        );
    }
    assert!(seen.lock().unwrap()[0].starts_with("GET /login "));
    assert!(
        set.log.iter().any(|l| l.contains("running Login again")),
        "{:?}",
        set.log
    );
    let section = api_client::current(&shared);
    let counts = coverage_counts(&section, &section.collections[0]);
    assert_eq!((counts["requests"], counts["scanned"]), (3, 2));
}

#[test]
fn the_matrix_takes_an_identity_from_each_environment_and_adds_none() {
    let (origin, seen) = api();
    let (shared, id) = project(&origin);
    assert!(shared.scope.lock().add_url(&format!("{origin}/"), true));
    let specs = [environment_identity("admin"), environment_identity("user")];
    let input = prepare_matrix(
        &shared,
        &source(&shared, &id, Some("Account")),
        &specs,
        false,
        &anywhere,
        &never,
    )
    .unwrap();
    assert_eq!(input.items.len(), 2);
    assert_eq!(input.replayed.len(), 1, "the POST is not replayed");
    assert_eq!(
        authorization(&input.items[0]).as_deref(),
        Some("Bearer token-of-admin")
    );
    assert!(
        !seen.lock().unwrap().iter().any(|r| r.starts_with("POST ")),
        "nothing that changes state was sent"
    );
    let options = authz::RunOptions::default();
    authz::run(&shared, &input.items, options, &anywhere, &never).unwrap();
    let section = authz::current(&shared);
    let row = section.rows.iter().find(|r| r.method == "GET").unwrap();
    let cells: Vec<(&str, bool, Verdict)> = row
        .cells
        .iter()
        .map(|c| (c.identity.as_str(), c.anonymous, c.verdict))
        .collect();
    assert_eq!(
        cells,
        [
            ("admin", false, Verdict::Same),
            ("user", false, Verdict::Same),
            (authz::NONE_LABEL, true, Verdict::Refused),
        ]
    );
    let post = section.rows.iter().find(|r| r.method == "POST").unwrap();
    assert!(post.cells.iter().all(|c| c.verdict == Verdict::Skipped));
}

#[test]
fn the_matrix_with_no_identity_has_the_no_credential_column_alone() {
    let (origin, _) = api();
    let (shared, id) = project(&origin);
    assert!(shared.scope.lock().add_url(&format!("{origin}/"), true));
    let input = prepare_matrix(
        &shared,
        &source(&shared, &id, Some("Account")),
        &[],
        false,
        &anywhere,
        &never,
    )
    .unwrap();
    authz::run(
        &shared,
        &input.items,
        authz::RunOptions::default(),
        &anywhere,
        &never,
    )
    .unwrap();
    let section = authz::current(&shared);
    assert!(
        section
            .rows
            .iter()
            .all(|r| r.cells.len() == 1 && r.cells[0].anonymous)
    );
}

#[test]
fn a_key_header_no_identity_names_is_refused() {
    let (origin, _) = api();
    let (shared, id) = project(&origin);
    let mut source = source(&shared, &id, Some("Account"));
    source.collection.auth = Auth::ApiKey {
        name: "X-Access".into(),
        value: "fixture-key".into(),
        in_query: false,
    };
    let refused = prepare_matrix(&shared, &source, &[], false, &anywhere, &never);
    assert!(matches!(refused, Err(SecurityError::UnnamedKeyHeader(_))));
}

#[test]
fn a_variable_is_marked_for_intruder() {
    let (origin, _) = api();
    let (shared, id) = project(&origin);
    let mut source = source(&shared, &id, None);
    source.environment =
        api_client::pick_environment(&api_client::current(&shared), Some("user")).unwrap();
    let section = api_client::current(&shared);
    let request = all_requests(&section.collections[0])
        .iter()
        .find(|s| s.request.name == "Me")
        .unwrap()
        .request
        .id
        .clone();
    let target = fuzz_template(&shared, &source, &request, "token", &anywhere).unwrap();
    assert!(
        target
            .template
            .contains("Authorization: Bearer \u{a7}token-of-user\u{a7}\r\n"),
        "{}",
        target.template
    );
    assert!(matches!(
        fuzz_template(&shared, &source, &request, "absent", &anywhere),
        Err(SecurityError::VariableUnused(_))
    ));
}
