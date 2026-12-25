use super::*;
use crate::api_workbench::Vars;
use serde_json::json;

const FIXTURE_SECRET: &str = "fixture-secret-value";

fn round_trips(raw: &[u8]) -> SavedRequest {
    let r = SavedRequest::from_raw(raw, true, "api.test", 443);
    assert_eq!(r.to_raw(&Vars::default()).unwrap(), raw);
    // The bytes survive being saved, too.
    let saved = serde_json::to_string(&r).unwrap();
    let back: SavedRequest = serde_json::from_str(&saved).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.to_raw(&Vars::default()).unwrap(), raw);
    r
}

#[test]
fn a_get_with_a_query_round_trips_byte_for_byte() {
    let r = round_trips(
        b"GET /users?page=2&q=a%20b&debug HTTP/1.1\r\nHost: api.test\r\nAccept:  */*\r\n\r\n",
    );
    assert_eq!(r.method, "GET");
    assert_eq!(r.url, "https://api.test/users");
    assert_eq!(r.params.len(), 3);
    assert_eq!(r.params[1].value, "a%20b");
    assert!(r.params[2].no_value);
}

#[test]
fn a_urlencoded_post_becomes_a_form_and_round_trips() {
    let r = round_trips(
        b"POST /login HTTP/1.1\r\nHost: api.test\r\n\
          Content-Type: application/x-www-form-urlencoded\r\n\
          Content-Length: 17\r\n\r\nuser=a+b&x=%26%3d",
    );
    let Body::Form { pairs } = &r.body else {
        panic!("{:?}", r.body);
    };
    assert_eq!(pairs[0], Param::new("user", "a b"));
    assert_eq!(pairs[1], Param::new("x", "&="));
}

#[test]
fn a_json_post_stays_raw_text_and_round_trips() {
    let r = round_trips(
        b"POST /items HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\n\
          Content-Length: 9\r\n\r\n{\"a\": 1 }",
    );
    assert!(matches!(&r.body, Body::Raw { text, .. } if text == "{\"a\": 1 }"));
}

#[test]
fn a_multipart_post_round_trips() {
    let body = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n";
    let raw = format!(
        "POST /up HTTP/1.1\r\nHost: api.test\r\nContent-Type: multipart/form-data; boundary=b\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    round_trips(raw.as_bytes());
}

#[test]
fn an_edited_request_is_rebuilt_from_its_fields() {
    let mut r = round_trips(b"GET /a?x=1 HTTP/1.1\r\nHost: api.test\r\nX-T: 1\r\n\r\n");
    r.params[0].value = "2 3".into();
    assert_eq!(
        r.to_raw(&Vars::default()).unwrap(),
        b"GET /a?x=2%203 HTTP/1.1\r\nHost: api.test\r\nX-T: 1\r\n\r\n"
    );
    r.url = "http://h.test:8080/b".into();
    assert_eq!(
        r.to_raw(&Vars::default()).unwrap(),
        b"GET /b?x=2%203 HTTP/1.1\r\nHost: h.test:8080\r\nX-T: 1\r\n\r\n"
    );
}

#[test]
fn a_request_that_does_not_parse_stays_raw() {
    for raw in [
        &b"not a request"[..],
        b"GET /a HTTP/1.1\nHost: api.test\n\n",
        b"POST /a HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        b"POST /a HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
    ] {
        let r = round_trips(raw);
        assert!(r.method.is_empty());
        assert_eq!(r.url, "https://api.test");
    }
}

#[test]
fn variables_path_variables_and_inherited_auth_are_applied() {
    let r = SavedRequest {
        method: "POST".into(),
        url: "{{base}}/users/:id".into(),
        path_variables: vec![Param::new("id", "7")],
        body: Body::GraphQl {
            query: "{ me }".into(),
            variables: "{\"n\": {{n}}}".into(),
            operation_name: String::new(),
        },
        ..SavedRequest::default()
    };
    let mut vars = Vars::default();
    vars.set("base", "http://127.0.0.1:8000");
    vars.set("n", "3");
    let inherited = Auth::Bearer {
        token: "t{{n}}".into(),
    };
    let raw = r
        .to_raw_with(&vars, &inherited, &|_| Ok(Vec::new()))
        .unwrap();
    let text = String::from_utf8(raw).unwrap();
    assert!(text.starts_with("POST /users/7 HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n"));
    assert!(text.contains("Authorization: Bearer t3\r\n"));
    assert!(text.ends_with("{\"query\":\"{ me }\",\"variables\":{\"n\":3}}"));
    assert_eq!(
        r.destination(&vars).unwrap(),
        (false, "127.0.0.1".to_string(), 8000)
    );
}

#[test]
fn a_file_is_only_read_when_the_caller_allows_it() {
    let r = SavedRequest {
        method: "POST".into(),
        url: "http://h.test/up".into(),
        body: Body::Multipart {
            parts: vec![Part {
                name: "f".into(),
                value: PartValue::File("dir/a.txt".into()),
                content_type: String::new(),
                enabled: true,
                description: String::new(),
            }],
        },
        ..SavedRequest::default()
    };
    assert_eq!(
        r.to_raw(&Vars::default()),
        Err(ApiClientError::FileNotAllowed("dir/a.txt".into()))
    );
    let raw = r
        .to_raw_with(&Vars::default(), &Auth::None, &|_| Ok(b"abc".to_vec()))
        .unwrap();
    let text = String::from_utf8(raw).unwrap();
    assert!(text.contains("filename=\"a.txt\"\r\nContent-Type: application/octet-stream"));
    assert!(text.contains("\r\n\r\nabc\r\n--"));
}

fn fixture() -> serde_json::Value {
    let url = json!({
        "raw": "{{base}}/login",
        "host": ["{{base}}"],
        "path": ["login"]
    });
    let request = |name: &str, body: serde_json::Value| {
        json!({
            "name": name,
            "request": {"method": "POST", "header": [], "body": body, "url": url},
            "response": []
        })
    };
    let folder = json!({
        "name": "Auth",
        "description": "Signing in",
        "auth": {"type": "noauth"},
        "item": [{
            "name": "Inner",
            "item": [
                request("raw", json!({
                    "mode": "raw",
                    "raw": "{\"a\":1}",
                    "options": {"raw": {"language": "json"}}
                })),
                request("urlencoded", json!({
                    "mode": "urlencoded",
                    "urlencoded": [
                        {"key": "u", "value": "a b", "type": "text"},
                        {"key": "off", "value": "1", "disabled": true, "type": "text"}
                    ]
                })),
                request("formdata", json!({
                    "mode": "formdata",
                    "formdata": [
                        {"key": "n", "value": "v", "type": "text"},
                        {"key": "f", "type": "file", "src": "a.png", "contentType": "image/png"}
                    ]
                })),
                request("graphql", json!({
                    "mode": "graphql",
                    "graphql": {"query": "{ me }", "variables": "{}"}
                })),
                request("file", json!({"mode": "file", "file": {"src": "a.bin"}}))
            ]
        }]
    });
    let get_user = json!({
        "id": "r-1",
        "name": "Get user",
        "event": [{
            "listen": "test",
            "script": {"type": "text/javascript", "exec": ["pm.test('ok', () => {});"]}
        }],
        "request": {
            "method": "GET",
            "header": [{"key": "X-A", "value": "1", "description": "d", "disabled": true}],
            "url": {
                "raw": "https://api.test:8443/users/:id?full=1&flag",
                "protocol": "https",
                "host": ["api", "test"],
                "port": "8443",
                "path": ["users", ":id"],
                "query": [
                    {"key": "full", "value": "1"},
                    {"key": "old", "value": "2", "disabled": true},
                    {"key": "flag", "value": null}
                ],
                "variable": [{"key": "id", "value": "7"}]
            },
            "auth": {
                "type": "apikey",
                "apikey": [
                    {"key": "key", "value": "X-Api-Key", "type": "string"},
                    {"key": "value", "value": "{{k}}", "type": "string"},
                    {"key": "in", "value": "header", "type": "string"}
                ]
            },
            "description": "One user"
        },
        "response": [{"name": "Found", "code": 200, "body": "{}"}]
    });
    json!({
        "info": {
            "_postman_id": "c-1",
            "name": "Shop API",
            "description": "A shop",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        },
        "auth": {
            "type": "bearer",
            "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]
        },
        "event": [{
            "listen": "prerequest",
            "script": {"type": "text/javascript", "exec": ["// all", "var a = 1;"]}
        }],
        "variable": [{"key": "base", "value": "https://api.test"}],
        "item": [folder, get_user]
    })
}

#[test]
fn a_postman_collection_keeps_its_structure_both_ways() {
    let doc = fixture();
    let c = import_postman(&doc.to_string()).unwrap();
    let Item::Folder(outer) = &c.items[0] else {
        panic!("a folder first");
    };
    assert_eq!(outer.auth, Auth::None);
    let Item::Folder(inner) = &outer.items[0] else {
        panic!("a nested folder");
    };
    let modes: Vec<Body> = inner
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Request(r) => Some(r.body.clone()),
            Item::Folder(_) => None,
        })
        .collect();
    assert!(matches!(
        modes.as_slice(),
        [
            Body::Raw { .. },
            Body::Form { .. },
            Body::Multipart { .. },
            Body::GraphQl { .. },
            Body::BinaryFile { .. }
        ]
    ));
    assert_eq!(export_postman(&c), doc);
}

#[test]
fn the_model_survives_serialization() {
    let section = ProjectApiClient {
        collections: vec![import_postman(&fixture().to_string()).unwrap()],
        environments: vec![Environment {
            id: "e".into(),
            name: "Staging".into(),
            variables: vec![EnvVariable {
                enabled: true,
                name: "base".into(),
                value: "https://api.test".into(),
                secret: false,
            }],
            save_secrets: false,
        }],
        active_environment_id: Some("e".into()),
        coverage: std::iter::once((
            "c/r".to_string(),
            Coverage {
                sent: true,
                ..Coverage::default()
            },
        ))
        .collect(),
        drafts: vec![Draft {
            collection: "c".into(),
            request: SavedRequest {
                id: "r".into(),
                url: "https://api.test/unsaved".into(),
                ..SavedRequest::default()
            },
        }],
    };
    let text = serde_json::to_string(&section).unwrap();
    let back: ProjectApiClient = serde_json::from_str(&text).unwrap();
    assert_eq!(back, section);
    let old: ProjectApiClient = serde_json::from_str("{}").unwrap();
    assert!(old.is_empty());
}

#[test]
fn a_secret_value_is_written_only_when_asked_for() {
    let mut section = ProjectApiClient {
        environments: vec![Environment {
            variables: vec![EnvVariable {
                enabled: true,
                name: "token".into(),
                value: FIXTURE_SECRET.into(),
                secret: true,
            }],
            ..Environment::default()
        }],
        ..ProjectApiClient::default()
    };
    let text = serde_json::to_string(&section).unwrap();
    assert!(!text.contains(FIXTURE_SECRET));
    assert!(text.contains("\"token\""));
    section.environments[0].save_secrets = true;
    let text = serde_json::to_string(&section).unwrap();
    assert!(text.contains(FIXTURE_SECRET));
}

#[test]
fn a_variable_switched_off_answers_nothing_and_an_old_one_is_on() {
    let old: EnvVariable = serde_json::from_str(r#"{"name": "base"}"#).unwrap();
    assert!(old.enabled);
    let env = Environment {
        variables: vec![EnvVariable {
            enabled: false,
            name: "base".into(),
            value: "https://api.test".into(),
            secret: false,
        }],
        ..Environment::default()
    };
    let vars = variables(&Collection::default(), Some(&env));
    assert_eq!(vars.get("base"), None);
}

#[test]
fn a_postman_export_keeps_the_content_type_of_a_raw_body() {
    for (content_type, headers) in [
        ("text/csv", 1),
        ("application/problem+json", 1),
        ("application/json; charset=utf-8", 1),
        ("application/json", 0),
        ("text/plain", 0),
        ("", 0),
    ] {
        let request = SavedRequest {
            method: "POST".into(),
            url: "https://api.test/a".into(),
            body: Body::Raw {
                text: "a,b".into(),
                content_type: content_type.into(),
            },
            ..SavedRequest::default()
        };
        let before = request.to_raw(&Default::default()).unwrap();
        let c = Collection {
            items: vec![Item::Request(Box::new(request))],
            ..Collection::default()
        };
        let again = import_postman(&export_postman(&c).to_string()).unwrap();
        let back = all_requests(&again)[0].request;
        assert_eq!(back.headers.len(), headers, "{content_type}");
        let after = back.to_raw(&Default::default()).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&after),
            String::from_utf8_lossy(&before)
        );
    }
}
