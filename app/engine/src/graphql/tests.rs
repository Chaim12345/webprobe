//! The schema fixture: a small blog with a self-referential user, a union
//! whose members disagree about a field, and a self-referential input.

use std::io::{Read as _, Write as _};

use serde_json::{Value, json};

use super::format::{compact_json, format_query, token_texts};
use super::message::{Carrier, Edit, detect, rewrite};
use super::*;

fn named(name: &str) -> Value {
    json!({"kind": "SCALAR", "name": name, "ofType": null})
}

fn non_null(of: Value) -> Value {
    json!({"kind": "NON_NULL", "name": null, "ofType": of})
}

fn list_of(of: Value) -> Value {
    json!({"kind": "LIST", "name": null, "ofType": of})
}

fn arg(name: &str, ty: Value) -> Value {
    json!({"name": name, "type": ty, "defaultValue": null})
}

fn field(name: &str, ty: Value, args: Vec<Value>) -> Value {
    json!({"name": name, "type": ty, "args": args})
}

fn object(name: &str, fields: Vec<Value>) -> Value {
    json!({"kind": "OBJECT", "name": name, "fields": fields})
}

/// The introspection answer of the fixture, also used by the agent tool tests.
pub(crate) fn fixture() -> Value {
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

fn schema() -> Schema {
    Schema::from_json(fixture().to_string().as_bytes()).unwrap()
}

#[test]
fn the_fixture_lists_its_queries_then_its_mutations() {
    let ops = schema().operations();
    let shown: Vec<_> = ops
        .iter()
        .map(|o| {
            (
                o.kind.keyword(),
                o.name.as_str(),
                o.args_text(),
                o.returns.as_str(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("query", "me", String::new(), "User"),
            ("query", "user", "id: ID!, role: Role".to_string(), "User"),
            (
                "query",
                "search",
                "filter: Filter, tags: [String!]".to_string(),
                "Result"
            ),
            ("query", "version", String::new(), "String"),
            (
                "mutation",
                "createPost",
                "input: PostInput!".to_string(),
                "Post"
            ),
        ]
    );
    assert!(ops[1].args[0].required && !ops[1].args[1].required);
}

#[test]
fn selection_sets_stop_at_the_depth_and_at_cycles() {
    let s = schema();
    let me = s.build(OperationKind::Query, "me", 3).unwrap();
    assert_eq!(
        me.query,
        "query me {\n  me {\n    id\n    name\n    posts {\n      id\n      name\n    }\n  }\n}"
    );
    assert_eq!(me.variables, json!({}));
    let shallow = s.build(OperationKind::Query, "me", 1).unwrap();
    assert_eq!(
        shallow.query,
        "query me {\n  me {\n    id\n    name\n  }\n}"
    );
    let version = s.build(OperationKind::Query, "version", 3).unwrap();
    assert_eq!(version.query, "query version {\n  version\n}");
    assert_eq!(
        s.build(OperationKind::Mutation, "me", 3),
        Err(GraphqlError::NoOperation("me".into()))
    );
}

#[test]
fn variables_are_placeholders_of_the_right_types() {
    let s = schema();
    let user = s.build(OperationKind::Query, "user", 1).unwrap();
    assert!(
        user.query
            .starts_with("query user($id: ID!, $role: Role) {\n  user(id: $id, role: $role) {"),
        "{}",
        user.query
    );
    assert_eq!(user.variables, json!({"id": "1", "role": "ADMIN"}));
    let search = s.build(OperationKind::Query, "search", 1).unwrap();
    assert_eq!(
        search.variables,
        json!({"filter": {"text": "string", "min": 1}, "tags": ["string"]})
    );
    let create = s.build(OperationKind::Mutation, "createPost", 2).unwrap();
    assert_eq!(
        create.variables,
        json!({"input": {"title": "string", "tags": ["string"], "score": 1.5, "draft": false}})
    );
}

/// #1846: a schema as Hasura makes it, one filter type per table with a
/// field for every related table. All operations of 40 tables were 291 MB.
#[test]
fn filters_that_refer_to_each_other_stay_small() {
    let filter = |n: usize| format!("t{n}_bool_exp");
    let mut types = vec![
        object(
            "Query",
            (0..40)
                .map(|n| {
                    let args = vec![
                        arg("where", named(&filter(n))),
                        arg("limit", named("Int")),
                        arg("ids", non_null(named("Ids"))),
                    ];
                    field(&format!("t{n}"), named("String"), args)
                })
                .collect(),
        ),
        json!({"kind": "INPUT_OBJECT", "name": "text_comparison", "inputFields": [
            arg("_eq", named("String")), arg("_in", list_of(non_null(named("String")))),
        ]}),
        json!({"kind": "INPUT_OBJECT", "name": "Ids", "inputFields": [
            arg("first", non_null(named("Pair"))), arg("second", named("Pair")),
        ]}),
        json!({"kind": "INPUT_OBJECT", "name": "Pair", "inputFields": [
            arg("a", non_null(named("ID"))), arg("b", named("ID")),
        ]}),
    ];
    for n in 0..40 {
        let mut fields = vec![arg("_not", named(&filter(n)))];
        fields.extend((1..=6).map(|r| arg(&format!("r{r}"), named(&filter((n + r) % 40)))));
        fields.extend((0..8).map(|c| arg(&format!("c{c}"), named("text_comparison"))));
        types.push(json!({"kind": "INPUT_OBJECT", "name": filter(n), "inputFields": fields}));
    }
    let doc = json!({"__schema": {"queryType": {"name": "Query"}, "types": types}});
    let s = Schema::from_json(doc.to_string().as_bytes()).unwrap();
    for n in 0..40 {
        let built = s.build(OperationKind::Query, &format!("t{n}"), 3).unwrap();
        // What an object needs is there, however deep.
        assert_eq!(
            built.variables,
            json!({"where": {}, "limit": 1, "ids": {"first": {"a": "1"}}})
        );
    }
}

/// Required fields are never left out, but a wide object ends at the budget.
#[test]
fn a_wide_input_object_ends_at_the_budget() {
    let mut fields: Vec<Value> = (0..2000)
        .map(|n| arg(&format!("f{n}"), named("Int")))
        .collect();
    fields.push(arg("last", non_null(named("Int"))));
    let doc = json!({"__schema": {"queryType": {"name": "Query"}, "types": [
        object("Query", vec![field("q", named("Int"), vec![arg("in", named("Wide"))])]),
        {"kind": "INPUT_OBJECT", "name": "Wide", "inputFields": fields},
    ]}});
    let s = Schema::from_json(doc.to_string().as_bytes()).unwrap();
    let built = s.build(OperationKind::Query, "q", 3).unwrap();
    let sent = built.variables["in"].as_object().unwrap();
    assert!(sent.len() <= VALUE_BUDGET + 1, "{}", sent.len());
    assert_eq!(sent["last"], 1);
}

#[test]
fn a_union_selects_each_member_and_aliases_a_field_they_disagree_on() {
    let q = schema()
        .build(OperationKind::Query, "search", 1)
        .unwrap()
        .query;
    assert!(
        q.contains("... on User {\n      id\n      name\n    }"),
        "{q}"
    );
    assert!(
        q.contains("... on Post {\n      id\n      Post_name: name\n    }"),
        "{q}"
    );
    assert!(q.ends_with("    __typename\n  }\n}"), "{q}");
}

#[test]
fn built_documents_are_already_formatted() {
    let s = schema();
    for op in s.operations() {
        let built = s.build(op.kind, &op.name, 3).unwrap();
        assert_eq!(format_query(&built.query), built.query);
    }
}

#[test]
fn a_document_that_is_no_schema_says_so() {
    assert!(matches!(
        Schema::from_json(b"type Query { a: Int }"),
        Err(GraphqlError::NotJson(_))
    ));
    // The same text is a schema file.
    assert_eq!(
        Schema::from_document(b"type Query { a: Int }")
            .unwrap()
            .operations()
            .len(),
        1
    );
    assert_eq!(
        Schema::from_json(br#"{"errors":[{"message":"off"}]}"#).err(),
        Some(GraphqlError::NoSchema)
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
        fixture()
    );
    assert_eq!(
        Schema::from_document(response.as_bytes())
            .unwrap()
            .operations()
            .len(),
        5
    );
}

#[test]
fn a_captured_request_gives_the_endpoint_and_its_session() {
    let raw = b"GET /graphql?v=2&query=%7Bme%7Bid%7D%7D HTTP/1.1\r\nHost: api.test\r\nX-Session: abc\r\nContent-Length: 0\r\n\r\n";
    let endpoint = Endpoint::from_request(raw, true, "api.test", 443);
    assert_eq!(endpoint.url(), "https://api.test/graphql?v=2");
    let built = schema().build(OperationKind::Query, "version", 3).unwrap();
    let request = String::from_utf8(endpoint.request(&built)).unwrap();
    assert!(
        request.starts_with("POST /graphql?v=2 HTTP/1.1\r\nHost: api.test\r\nX-Session: abc\r\n"),
        "{request}"
    );
    let found = detect(request.as_bytes()).unwrap();
    assert_eq!(found.query, built.query);
    assert_eq!(found.operation_name, "version");
    let body = request.split("\r\n\r\n").nth(1).unwrap();
    assert!(request.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert_eq!(
        Endpoint::from_url("ftp://h.test/"),
        Err(GraphqlError::BadUrl("ftp://h.test/".into()))
    );
}

#[test]
fn a_collection_holds_a_graphql_request_per_operation_in_two_folders() {
    let s = schema();
    let built: Vec<Built> = s
        .operations()
        .iter()
        .map(|o| s.build(o.kind, &o.name, 2).unwrap())
        .collect();
    let endpoint = Endpoint::from_url("http://api.test:8080/graphql").unwrap();
    let c = collection(&endpoint, &built);
    assert_eq!(c.name, "GraphQL api.test");
    let folders: Vec<(&str, usize)> = c
        .items
        .iter()
        .map(|i| match i {
            Item::Folder(f) => (f.name.as_str(), f.items.len()),
            Item::Request(_) => panic!("a request outside its folder"),
        })
        .collect();
    assert_eq!(folders, [("Queries", 4), ("Mutations", 1)]);
    let Item::Folder(f) = &c.items[1] else {
        unreachable!()
    };
    let Item::Request(r) = &f.items[0] else {
        panic!("a folder inside a folder")
    };
    assert_eq!(r.name, "createPost");
    assert!(matches!(&r.body, Body::GraphQl { query, .. } if query == &built[4].query));
    let sent = r.to_raw(&Default::default()).unwrap();
    assert_eq!(detect(&sent).unwrap().query, built[4].query);
}

fn post(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /graphql HTTP/1.1\r\nHost: h.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn graphql_is_found_in_a_json_body_the_url_and_a_form() {
    let json = post(
        "application/json",
        r#"{"operationName":"A","query":"query A { a }","variables":{"n": 1}}"#,
    );
    let found = detect(&json).unwrap();
    assert_eq!(found.carrier, Carrier::Json);
    assert_eq!(found.query, "query A { a }");
    assert_eq!(found.variables, r#"{"n": 1}"#);
    assert_eq!(found.operation_name, "A");

    let get = b"GET /graphql?query=%7B+a+%7D&variables=%7B%22n%22%3A2%7D HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let found = detect(get).unwrap();
    assert_eq!(found.carrier, Carrier::Url);
    assert_eq!(found.query, "{ a }");
    assert_eq!(found.variables, r#"{"n":2}"#);

    let form = post(
        "application/x-www-form-urlencoded",
        "query=mutation%20%7B%20a%20%7D&operationName=B",
    );
    let found = detect(&form).unwrap();
    assert_eq!(found.carrier, Carrier::Form);
    assert_eq!(found.query, "mutation { a }");
    assert_eq!(found.operation_name, "B");
}

#[test]
fn a_search_box_is_not_graphql() {
    for request in [
        b"GET /s?query=shoes HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec(),
        post("application/json", r#"{"query":"query of the day"}"#),
        post("application/json", r#"{"query":"{\"a\":1}"}"#),
        post("application/x-www-form-urlencoded", "q=1"),
        b"HTTP/1.1 200 OK\r\n\r\n{\"query\":\"{ a }\"}".to_vec(),
    ] {
        assert_eq!(
            detect(&request),
            None,
            "{}",
            String::from_utf8_lossy(&request)
        );
    }
}

#[test]
fn no_edit_keeps_every_byte_and_an_edit_touches_only_its_own_field() {
    let body = "{ \"x\" : [1, \"}\"],\n \"query\" : \"{ a }\" , \"variables\": {\"n\": 1} }";
    let json = post("application/json", body);
    assert_eq!(
        rewrite(&json, Carrier::Json, Edit::default()).unwrap(),
        json
    );
    let edit = Edit {
        variables: Some("{\n  \"n\": 2\n}"),
        ..Edit::default()
    };
    let out = rewrite(&json, Carrier::Json, edit).unwrap();
    assert_eq!(
        out,
        post("application/json", &body.replace("{\"n\": 1}", "{\"n\":2}"))
    );
    let added = rewrite(
        &json,
        Carrier::Json,
        Edit {
            operation_name: Some("A"),
            ..Edit::default()
        },
    )
    .unwrap();
    assert_eq!(detect(&added).unwrap().operation_name, "A");
    assert!(matches!(
        rewrite(
            &json,
            Carrier::Json,
            Edit {
                variables: Some("{"),
                ..Edit::default()
            }
        ),
        Err(GraphqlError::VariablesNotJson(_))
    ));
}

#[test]
fn variables_sent_as_a_string_stay_a_string() {
    let json = post(
        "application/json",
        r#"{"query":"{ a }","variables":"{\"n\":1}"}"#,
    );
    assert_eq!(detect(&json).unwrap().variables, r#"{"n":1}"#);
    let edit = Edit {
        variables: Some(r#"{"n":2}"#),
        ..Edit::default()
    };
    let out = rewrite(&json, Carrier::Json, edit).unwrap();
    assert_eq!(
        out,
        post(
            "application/json",
            r#"{"query":"{ a }","variables":"{\"n\":2}"}"#
        )
    );
}

#[test]
fn url_and_form_edits_keep_the_other_parameters() {
    let get =
        b"GET /graphql?k=a+b&query=%7Ba%7D&operationName=A&z HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let edit = Edit {
        query: Some("{ b }"),
        operation_name: Some(""),
        ..Edit::default()
    };
    assert_eq!(
        rewrite(get, Carrier::Url, edit).unwrap(),
        b"GET /graphql?k=a+b&query=%7B%20b%20%7D&z HTTP/1.1\r\nHost: h.test\r\n\r\n"
    );
    let form = post("application/x-www-form-urlencoded", "a=%41&query=%7Ba%7D");
    let out = rewrite(
        &form,
        Carrier::Form,
        Edit {
            query: Some("{b}"),
            ..Edit::default()
        },
    )
    .unwrap();
    assert_eq!(
        out,
        post("application/x-www-form-urlencoded", "a=%41&query=%7Bb%7D")
    );
}

#[test]
fn formatting_keeps_every_token_and_is_stable() {
    let doc = r#"query Q($id:ID!,$f:Filter={text:"a,b",min:-1.5e+3} $l:[Int!]=[1,2]){u:user(id:$id){...on User{name,posts(first:2)@include(if:true){id}}...F __typename}} # end
fragment F on User{id description(x:"""a "b" c""")}"#;
    let shown = format_query(doc);
    assert_eq!(
        shown,
        "query Q($id: ID!, $f: Filter = {text: \"a,b\", min: -1.5e+3}, $l: [Int!] = [1, 2]) {\n  u: user(id: $id) {\n    ... on User {\n      name\n      posts(first: 2) @include(if: true) {\n        id\n      }\n    }\n    ...F\n    __typename\n  }\n}\n# end\nfragment F on User {\n  id\n  description(x: \"\"\"a \"b\" c\"\"\")\n}"
    );
    assert_eq!(token_texts(&shown), token_texts(doc));
    assert_eq!(format_query(&shown), shown);
    assert_eq!(format_query("{ a(x: \"open) }"), "{ a(x: \"open) }");
    assert_eq!(
        compact_json("{\n  \"b\": \"x y\",\n  \"a\": [1, 2]\n}"),
        r#"{"b":"x y","a":[1,2]}"#
    );
}

/// A one-request server on loopback answering with the fixture.
pub(crate) fn introspection_server() -> u16 {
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

#[test]
fn a_schema_is_fetched_over_loopback_and_scope_is_enforced() {
    let shared = crate::net::Shared::in_memory();
    let endpoint = Endpoint::from_url(&format!(
        "http://127.0.0.1:{}/graphql",
        introspection_server()
    ))
    .unwrap();
    let elsewhere = ScopeRules::with_advanced(
        vec![],
        crate::net::AdvancedScopeRule::from_url("http://other.test/", true)
            .into_iter()
            .collect(),
        true,
    );
    assert!(matches!(
        fetch_introspection(&shared, &elsewhere, &endpoint),
        Err(GraphqlError::OutOfScope(_))
    ));
    let (request, response) = fetch_introspection(&shared, &Default::default(), &endpoint).unwrap();
    assert!(request.starts_with(b"POST /graphql HTTP/1.1\r\n"));
    assert_eq!(
        Schema::from_response(&response).unwrap().operations().len(),
        5
    );
}

// ---------- Batches ----------

fn batch_request(body: &str) -> Vec<u8> {
    format!(
        "POST /graphql HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn body_of(request: &[u8]) -> String {
    let at = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    String::from_utf8(request[at..].to_vec()).unwrap()
}

const BATCH: &str = r#"[ {"query":"query A { a }","operationName":"A"},
  {"variables":{"id":"1"},"query":"mutation B($id: ID!) { b(id: $id) }"} ,{"query":"{ c }","variables":null}]"#;

#[test]
fn every_operation_of_a_batch_is_read() {
    use super::message::detect_batch;
    let request = batch_request(BATCH);
    let all = detect_batch(&request).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].query, "query A { a }");
    assert_eq!(all[0].operation_name, "A");
    assert_eq!(all[1].variables, r#"{"id":"1"}"#);
    assert_eq!(all[2].variables, "");
    assert_eq!(all[1].batch, Some((1, 3)));
    assert!(all.iter().all(|m| m.carrier == Carrier::Json));
    // The plain reader gives the first.
    assert_eq!(detect(&request).unwrap(), all[0]);

    // Not a batch: one object, an array of other things, an empty array, an
    // element without a document, a response.
    for body in [
        r#"{"query":"{ a }"}"#,
        r#"[1, 2]"#,
        "[]",
        r#"[{"query":"{ a }"}, {"query":"shoes"}]"#,
        r#"[{"query":"{ a }"}, {"id": 1}]"#,
    ] {
        assert!(detect_batch(&batch_request(body)).is_none(), "{body}");
    }
    let response = format!("HTTP/1.1 200 OK\r\n\r\n{BATCH}");
    assert!(detect_batch(response.as_bytes()).is_none());

    // A batching attack: read to the limit, counted in full.
    let many = format!("[{}]", vec![r#"{"query":"{ a }"}"#; 1000].join(","));
    let read = detect_batch(&batch_request(&many)).unwrap();
    assert_eq!(read.len(), super::message::MAX_BATCH_READ);
    assert_eq!(read[0].batch, Some((0, 1000)));
}

#[test]
fn an_edit_goes_into_its_operation_and_leaves_the_others_bytes() {
    let request = batch_request(BATCH);
    let edited = rewrite(
        &request,
        Carrier::Json,
        Edit {
            at: 1,
            variables: Some(r#"{ "id": "2" }"#),
            operation_name: Some("B"),
            ..Edit::default()
        },
    )
    .unwrap();
    let body = body_of(&edited);
    assert_eq!(
        body,
        BATCH.replace(
            r#"{"variables":{"id":"1"},"query":"mutation B($id: ID!) { b(id: $id) }"}"#,
            r#"{"variables":{"id":"2"},"query":"mutation B($id: ID!) { b(id: $id) }","operationName":"B"}"#
        )
    );
    assert!(
        String::from_utf8_lossy(&edited).contains(&format!("Content-Length: {}\r\n", body.len()))
    );
    // Nothing to change, nothing changed; no such operation, no write.
    let same = rewrite(
        &request,
        Carrier::Json,
        Edit {
            at: 2,
            ..Edit::default()
        },
    )
    .unwrap();
    assert_eq!(same, request);
    let beyond = Edit {
        at: 3,
        query: Some("{ z }"),
        ..Edit::default()
    };
    assert_eq!(
        rewrite(&request, Carrier::Json, beyond),
        Err(GraphqlError::NoCarrier)
    );
}

#[test]
fn operations_are_added_to_and_taken_out_of_a_batch() {
    use super::message::{batch_copy, batch_remove, detect_batch};
    // One operation becomes a batch of two.
    let single = batch_request("{\"query\":\"{ a }\"}\n");
    let two = batch_copy(&single, 0).unwrap();
    assert_eq!(
        body_of(&two),
        "[{\"query\":\"{ a }\"},{\"query\":\"{ a }\"}]\n"
    );
    assert!(String::from_utf8_lossy(&two).contains("Content-Length: 38\r\n"));
    assert_eq!(body_of(&two).len(), 38);
    assert_eq!(detect_batch(&two).unwrap().len(), 2);

    let request = batch_request(BATCH);
    let four = batch_copy(&request, 1).unwrap();
    let read = detect_batch(&four).unwrap();
    assert_eq!(read.len(), 4);
    assert_eq!(read[1].query, read[2].query);
    assert_eq!(read[3].query, "{ c }");

    // Taking out the first, a middle one and the last leaves valid JSON
    // with the others as they were written.
    let queries = |request: &[u8]| -> Vec<String> {
        detect_batch(request)
            .unwrap()
            .into_iter()
            .map(|m| m.query)
            .collect()
    };
    assert_eq!(queries(&batch_remove(&request, 0).unwrap()).len(), 2);
    assert_eq!(
        queries(&batch_remove(&request, 1).unwrap()),
        ["query A { a }", "{ c }"]
    );
    let without_last = batch_remove(&request, 2).unwrap();
    assert_eq!(queries(&without_last).len(), 2);
    assert!(body_of(&without_last).ends_with("$id) }\"}]"));
    let one = batch_remove(&batch_remove(&request, 0).unwrap(), 0).unwrap();
    assert_eq!(queries(&one), ["{ c }"]);
    assert_eq!(batch_remove(&one, 0), Err(GraphqlError::LastOperation));
    assert_eq!(batch_remove(&single, 0), Err(GraphqlError::NoCarrier));
    assert_eq!(batch_copy(&request, 9), Err(GraphqlError::NoCarrier));
}

/// The steps of the two WebSocket protocols a subscription travels over.
/// The messages are those of the protocols' own descriptions (the
/// graphql-ws library's PROTOCOL.md for `graphql-transport-ws`, and
/// subscriptions-transport-ws's for `graphql-ws`), written out here.
#[test]
fn a_subscriptions_websocket_is_started_on_the_ack_and_pings_are_answered() {
    for protocol in WsProtocol::ALL {
        assert_eq!(
            protocol.step(br#"{"type":"connection_ack"}"#),
            WsStep::Start
        );
        assert_eq!(
            protocol.step(br#"{"type":"connection_ack","payload":{"v":1}}"#),
            WsStep::Start
        );
        for other in [
            &br#"{"id":"1","type":"next","payload":{"data":{"ticks":1}}}"#[..],
            br#"{"id":"1","type":"data","payload":{"data":{"ticks":1}}}"#,
            br#"{"id":"1","type":"error","payload":[{"message":"no"}]}"#,
            br#"{"id":"1","type":"complete"}"#,
            br#"{"type":"connection_error","payload":{"message":"no"}}"#,
            br#"{"type":"ka"}"#,
            br#"{"type":"pong"}"#,
            br#"{"type":"connection_init","payload":{}}"#,
            b"not json",
            b"[1,2]",
            br#"{"type":7}"#,
        ] {
            assert_eq!(protocol.step(other), WsStep::Nothing, "{protocol:?}");
        }
    }
    assert_eq!(
        WsProtocol::TransportWs.step(br#"{"type":"ping"}"#),
        WsStep::Answer(r#"{"type":"pong"}"#.into())
    );
    // The older protocol has no ping.
    assert_eq!(
        WsProtocol::LegacyWs.step(br#"{"type":"ping"}"#),
        WsStep::Nothing
    );
}

/// RFC 6455, section 4.1: what a client's opening handshake must hold. The
/// endpoint's own headers go along; those of an HTTP exchange do not.
#[test]
fn the_websocket_handshake_of_an_endpoint_carries_its_session() {
    let endpoint = Endpoint {
        https: true,
        host: "api.test".into(),
        port: 443,
        target: "/graphql?tenant=1".into(),
        headers: vec![
            ("Host".into(), "api.test".into()),
            ("Authorization".into(), "Bearer t".into()),
            ("Cookie".into(), "sid=abc".into()),
            ("Origin".into(), "https://app.test".into()),
            ("Accept".into(), "application/json".into()),
            ("Accept-Encoding".into(), "gzip".into()),
            ("Connection".into(), "keep-alive".into()),
            ("Sec-WebSocket-Protocol".into(), "old".into()),
        ],
    };
    let one = endpoint.websocket_handshake(WsProtocol::LegacyWs);
    let lines: Vec<&str> = one.split("\r\n").collect();
    assert_eq!(lines[0], "GET /graphql?tenant=1 HTTP/1.1");
    for must in [
        "Host: api.test",
        "Authorization: Bearer t",
        "Cookie: sid=abc",
        "Origin: https://app.test",
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Protocol: graphql-ws",
    ] {
        assert_eq!(
            lines.iter().filter(|l| **l == must).count(),
            1,
            "{must}: {one}"
        );
    }
    assert!(!one.contains("Accept") && !one.contains("keep-alive") && !one.contains(": old"));
    assert!(one.ends_with("\r\n\r\n"));
    // The key is 16 random bytes in base64, new for each connection.
    let key = |text: &str| {
        text.split("\r\n")
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .map(str::to_string)
            .unwrap()
    };
    assert_eq!(
        webprobe_support::util::b64_decode(&key(&one))
            .unwrap()
            .len(),
        16
    );
    assert_ne!(
        key(&one),
        key(&endpoint.websocket_handshake(WsProtocol::LegacyWs))
    );
}

/// The payload of `connection_init`: the protocols say an object. An empty
/// field is no payload, and anything that is not an object is refused.
#[test]
fn a_connection_init_payload_is_a_json_object_or_nothing() {
    assert_eq!(init_payload("").unwrap(), json!({}));
    assert_eq!(init_payload("  \n").unwrap(), json!({}));
    let token = init_payload(r#"{"Authorization": "Bearer t0k", "n": 1}"#).unwrap();
    assert_eq!(token["Authorization"], "Bearer t0k");
    for bad in ["Bearer t0k", "\"text\"", "[1]", "7", "null", "{"] {
        assert!(
            matches!(init_payload(bad), Err(GraphqlError::InitPayload)),
            "{bad}"
        );
    }
    let built = Built {
        kind: OperationKind::Subscription,
        name: "ticks".into(),
        query: "subscription ticks { ticks }".into(),
        variables: json!({}),
    };
    for protocol in WsProtocol::ALL {
        let [init, start] = built.websocket_messages_with(protocol, &token);
        let init: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(init, json!({"type": "connection_init", "payload": token}));
        // Only the first message carries it.
        assert!(!start.contains("t0k"));
        assert_eq!(built.websocket_messages(protocol)[1], start);
    }
}
