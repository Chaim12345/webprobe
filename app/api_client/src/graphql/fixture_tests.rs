//! The schema fixture: a small blog with a self-referential user, a union
//! whose members disagree about a field, and a self-referential input. For
//! the tests of this crate and of the agent's tools (`test-support`).

use std::io::{Read as _, Write as _};

use serde_json::{Value, json};

pub fn named(name: &str) -> Value {
    json!({"kind": "SCALAR", "name": name, "ofType": null})
}

pub fn non_null(of: Value) -> Value {
    json!({"kind": "NON_NULL", "name": null, "ofType": of})
}

pub fn list_of(of: Value) -> Value {
    json!({"kind": "LIST", "name": null, "ofType": of})
}

pub fn arg(name: &str, ty: Value) -> Value {
    json!({"name": name, "type": ty, "defaultValue": null})
}

pub fn field(name: &str, ty: Value, args: Vec<Value>) -> Value {
    json!({"name": name, "type": ty, "args": args})
}

pub fn object(name: &str, fields: Vec<Value>) -> Value {
    json!({"kind": "OBJECT", "name": name, "fields": fields})
}

/// The introspection answer of the fixture, also used by the agent tool tests.
pub fn fixture() -> Value {
    let user = || json!({"kind": "OBJECT", "name": "User", "ofType": null});
    let post = || json!({"kind": "OBJECT", "name": "Post", "ofType": null});
    json!({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "types": [
            object("Query", vec![
                field("me", user(), vec![]),
                field("user", user(), vec![
                    arg("id", non_null(named("ID"))),
                    arg("role", named("Role")),
                ]),
                field("search", named("Result"), vec![
                    arg("filter", named("Filter")),
                    arg("tags", list_of(non_null(named("String")))),
                ]),
                field("version", named("String"), vec![]),
            ]),
            object("Mutation", vec![
                field("createPost", post(), vec![arg("input", non_null(named("PostInput")))]),
            ]),
            object("User", vec![
                field("id", non_null(named("ID")), vec![]),
                field("name", named("String"), vec![]),
                field("friends", list_of(user()), vec![]),
                field("posts", list_of(post()), vec![arg("first", named("Int"))]),
                field("secret", named("String"), vec![arg("code", non_null(named("String")))]),
            ]),
            object("Post", vec![
                field("id", non_null(named("ID")), vec![]),
                field("author", user(), vec![]),
                field("name", named("Int"), vec![]),
            ]),
            {"kind": "UNION", "name": "Result", "possibleTypes": [{"name": "User"}, {"name": "Post"}]},
            {"kind": "ENUM", "name": "Role", "enumValues": [{"name": "ADMIN"}, {"name": "USER"}]},
            {"kind": "INPUT_OBJECT", "name": "Filter", "inputFields": [
                arg("text", named("String")),
                arg("and", named("Filter")),
                arg("min", named("Int")),
            ]},
            {"kind": "INPUT_OBJECT", "name": "PostInput", "inputFields": [
                arg("title", non_null(named("String"))),
                arg("tags", list_of(named("String"))),
                arg("score", named("Float")),
                arg("draft", named("Boolean")),
            ]},
        ],
    }}})
}

/// A one-request server on loopback answering with the fixture.
pub fn introspection_server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    webprobe_support::util::spawn_contained("graphql-fixture", move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        // The whole introspection query, so that closing resets nothing.
        while !String::from_utf8_lossy(&request).contains("fragment TypeRef on __Type")
            || !request.ends_with(b"}")
        {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&chunk[..n]),
            }
        }
        let body = fixture().to_string();
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(answer.as_bytes());
    });
    port
}
