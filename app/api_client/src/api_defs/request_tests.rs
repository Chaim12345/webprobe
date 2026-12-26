//! #1840: a request is what its definition says.

use serde_json::{Value, json};

use super::{ApiDefError, ApiRequest, requests, requests_at};

fn text(r: &ApiRequest) -> String {
    String::from_utf8_lossy(&r.raw).into_owned()
}

fn target(r: &ApiRequest) -> String {
    text(r).split(' ').nth(1).unwrap().to_string()
}

fn body(r: &ApiRequest) -> String {
    text(r).split_once("\r\n\r\n").unwrap().1.to_string()
}

fn openapi(paths: Value) -> Value {
    json!({"openapi": "3.1.0", "servers": [{"url": "http://api.test/v1/"}], "paths": paths})
}

fn all(doc: &Value) -> Vec<ApiRequest> {
    requests(&doc.to_string(), None).unwrap()
}

fn postman(items: Value) -> Value {
    json!({"info": {"name": "c"}, "item": items})
}

#[test]
fn a_path_keeps_its_trailing_slash() {
    let curl = "curl http://a.test/users/\ncurl 'http://a.test?next=http://b.test/'";
    let got = requests(curl, None).unwrap();
    assert_eq!(target(&got[0]), "/users/");
    assert_eq!(target(&got[1]), "/?next=http://b.test/");
    let based = requests("curl http://a.test/users/", Some("http://c.test/")).unwrap();
    assert_eq!(target(&based[0]), "/users/");
    let item = json!([{"name": "u", "request": {"method": "GET", "url": "http://a.test/users/"}}]);
    assert_eq!(target(&all(&postman(item))[0]), "/users/");
    // The server URL and the path are joined with one slash.
    assert_eq!(
        target(&all(&openapi(json!({"/pets/": {"get": {}}})))[0]),
        "/v1/pets/"
    );
}

#[test]
fn server_variables_take_their_defaults_and_the_nearest_server_counts() {
    let mut doc = openapi(json!({
        "/a": {"get": {}},
        "/b": {"servers": [{"url": "https://path.test"}],
            "get": {}, "post": {"servers": [{"url": "https://op.test/x"}]}},
    }));
    doc["servers"] = json!([{"url": "http://127.0.0.1:{port}/{base}", "variables": {
        "port": {"default": "18511"}, "base": {"enum": ["v2", "v3"]}}}]);
    let host = |r: &ApiRequest| text(r).lines().nth(1).unwrap().to_string();
    let got = all(&doc);
    assert_eq!(host(&got[0]), "Host: 127.0.0.1:18511");
    assert_eq!(target(&got[0]), "/v2/a");
    assert_eq!(host(&got[1]), "Host: path.test");
    assert_eq!(
        (host(&got[2]).as_str(), target(&got[2]).as_str()),
        ("Host: op.test", "/x/b")
    );
    // A base URL replaces them all.
    let based = requests(&doc.to_string(), Some("http://c.test")).unwrap();
    assert!(based.iter().all(|r| host(r) == "Host: c.test"));

    doc["servers"][0]["variables"] = json!({"port": {"default": 80}});
    assert_eq!(
        requests(&doc.to_string(), None),
        Err(ApiDefError::ServerVariable(
            "http://127.0.0.1:{port}/{base}".into()
        ))
    );
}

#[test]
fn ansi_c_quotes_are_read_as_the_shell_reads_them() {
    let curl = r#"curl http://a.test/ --data-raw $'{"pw":"Secret\u0021","e":"\ud83d\ude00 \xc3\xa9\101\'","p":"a\\b\q"}'"#;
    assert_eq!(
        body(&requests(curl, None).unwrap()[0]),
        "{\"pw\":\"Secret!\",\"e\":\"\u{1f600} \u{e9}A'\",\"p\":\"a\\b\\q\"}"
    );
    for odd in [r"$'\ud83d'", r"$'\ud83dx'", r"$'\u'", r"$'\x'"] {
        requests(&format!("curl http://a.test/ -d {odd}"), None).unwrap();
    }
    for open in [r"$'a", r"$'a\", r"$'\u00"] {
        let got = requests(&format!("curl http://a.test/ -d {open}"), None);
        assert!(matches!(got, Err(ApiDefError::Curl(_))), "{open}");
    }
}

#[test]
fn a_body_has_the_content_type_the_definition_names() {
    let pet = json!({"type": "object", "xml": {"name": "pet"}, "properties": {
        "id": {"type": "integer", "xml": {"attribute": true}},
        "name": {"type": "string", "example": "a<b"},
        "photo": {"type": "string", "format": "binary"},
        "tags": {"type": "array", "xml": {"wrapped": true},
            "items": {"type": "string", "xml": {"name": "tag"}}}}});
    let post = |ct: &str| {
        let content = json!({ct: {"schema": pet}});
        let doc = openapi(json!({"/p": {"post": {"requestBody": {"content": content}}}}));
        all(&doc).remove(0)
    };
    let has_type = |r: &ApiRequest, ct: &str| text(r).contains(&format!("Content-Type: {ct}\r\n"));

    let api = post("application/vnd.api+json");
    assert!(has_type(&api, "application/vnd.api+json"), "{}", text(&api));
    assert!(serde_json::from_str::<Value>(&body(&api)).is_ok());

    let xml = post("application/xml");
    assert!(has_type(&xml, "application/xml"), "{}", text(&xml));
    assert_eq!(
        body(&xml),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><pet id=\"1\"><name>a&lt;b</name>\
         <photo>string</photo><tags><tag>string</tag></tags></pet>"
    );

    let form = post("multipart/form-data");
    let head = text(&form);
    let boundary = head
        .split("boundary=")
        .nth(1)
        .unwrap()
        .split("\r\n")
        .next()
        .unwrap();
    let parts: Vec<String> = body(&form)
        .split(&format!("--{boundary}"))
        .map(str::to_string)
        .collect();
    assert_eq!(parts.len(), 6, "{parts:?}");
    assert!(
        parts[2].ends_with("; name=\"name\"\r\n\r\na<b\r\n"),
        "{parts:?}"
    );
    assert!(
        parts[3].contains("name=\"photo\"; filename=\""),
        "{parts:?}"
    );
    assert_eq!(parts[5], "--\r\n");

    let odd = post("application/x-protobuf");
    assert!(has_type(&odd, "application/x-protobuf"));
    assert!(body(&odd).is_empty());
    assert!(
        odd.notes[0].contains("application/x-protobuf"),
        "{:?}",
        odd.notes
    );
}

#[test]
fn swagger_forms_and_bodies_follow_consumes() {
    let doc = json!({"swagger": "2.0", "host": "a.test", "consumes": ["application/xml"], "paths": {
        "/a": {"post": {"parameters": [{"name": "b", "in": "body",
            "schema": {"type": "object", "properties": {"q": {"type": "string"}}}}]}},
        "/b": {"post": {"consumes": ["multipart/form-data"],
            "parameters": [{"name": "f", "in": "formData", "type": "file"}]}},
    }});
    let got = all(&doc);
    assert!(
        body(&got[0]).ends_with("<root><q>string</q></root>"),
        "{}",
        text(&got[0])
    );
    assert!(
        body(&got[1]).contains("name=\"f\"; filename="),
        "{}",
        text(&got[1])
    );
}

#[test]
fn postman_path_variables_and_graphql_variables_are_sent() {
    let got = all(&postman(json!([
        {"name": "orders", "request": {"method": "GET", "url": {
            "raw": "http://a.test/users/:id/:other/orders?x=:id",
            "variable": [{"key": "id", "value": "4 2"}, {"key": "other", "value": ""}]}}},
        {"name": "gql", "request": {"method": "POST", "url": "http://a.test/graphql",
            "body": {"mode": "graphql", "graphql": {
                "query": "query Q($n: Int) { a(n: $n) }", "variables": "{\"n\": {{count}}}"}}}},
    ])));
    assert_eq!(target(&got[0]), "/users/4%202/:other/orders?x=:id");
    assert_eq!(
        body(&got[1]),
        r#"{"query":"query Q($n: Int) { a(n: $n) }","variables":{"n": {{count}}}}"#
    );
}

/// One bad URL costs its own request, not the import.
#[test]
fn a_postman_request_that_cannot_be_read_is_left_out_with_a_note() {
    let item =
        |name: &str, url: &str| json!({"name": name, "request": {"method": "GET", "url": url}});
    let bad = item("bad", "{{nowhere}}/x");
    for items in [
        json!([bad, item("good", "http://a.test/")]),
        json!([item("good", "http://a.test/"), bad]),
    ] {
        let got = all(&postman(items));
        assert_eq!(got.len(), 1);
        assert!(
            got[0].notes[0].contains("\"bad\" is left out"),
            "{:?}",
            got[0].notes
        );
    }
    let none = requests(&postman(json!([bad])).to_string(), None);
    assert!(matches!(none, Err(ApiDefError::BadBase(_))), "{none:?}");
}

#[test]
fn parameters_and_schemas_combine_as_openapi_says() {
    let doc = openapi(json!({"/p": {
    "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
    "post": {
        "parameters": [
            {"name": "q", "in": "query", "example": "mine"},
            {"name": "n", "in": "query", "schema": {"type": ["null", "integer"]}},
            {"name": "e", "in": "query", "examples": {"one": {"value": "first"}}},
        ],
        "requestBody": {"content": {"application/json": {"schema": {
            "allOf": [
                {"type": "object", "properties": {"a": {"type": "integer"}}},
                {"type": "object", "properties": {"b": {"type": "boolean"}}},
            ],
            "properties": {"c": {"anyOf": [{"type": "null"}, {"type": "number"}]}},
        }}}}}}}));
    let got = all(&doc);
    assert_eq!(target(&got[0]), "/v1/p?q=mine&n=1&e=first");
    assert_eq!(body(&got[0]), r#"{"a":1,"b":true,"c":1.5}"#);
}

/// Schemas that refer to themselves, and twelve that all refer to each
/// other: both took minutes and gigabytes.
#[test]
fn recursive_schemas_end_quickly() {
    let refs = |names: &mut dyn Iterator<Item = String>| -> Value {
        let fields = names.map(|n| {
            (
                n.clone(),
                json!({"$ref": format!("#/components/schemas/{n}")}),
            )
        });
        json!({"type": "object", "properties": fields.collect::<serde_json::Map<_, _>>()})
    };
    let mut doc = openapi(json!({"/p": {"post": {"requestBody": {"content": {
        "application/json": {"schema": {"$ref": "#/components/schemas/s0"}}}}}}}));
    for i in 0..12 {
        doc["components"]["schemas"][format!("s{i}")] = refs(&mut (0..12).map(|n| format!("s{n}")));
    }
    let started = std::time::Instant::now();
    let size = all(&doc)[0].raw.len();
    assert!(size < 100_000, "{size} bytes");
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());

    let own = json!({"type": "object", "properties": {
        "name": {"type": "string"},
        "child": {"$ref": "#/components/schemas/s0"},
        "children": {"type": "array", "items": {"$ref": "#/components/schemas/s0"}}}});
    doc["components"]["schemas"] = json!({"s0": own});
    assert_eq!(body(&all(&doc)[0]), r#"{"children":[],"name":"string"}"#);
}

/// A definition a crawl found: its servers are read as the specifications say.
#[test]
fn a_found_definition_is_placed_at_its_own_url() {
    let first = |doc: Value, url: &str| {
        let r = requests_at(&doc.to_string(), url).unwrap().remove(0);
        let raw = text(&r);
        let host = raw.lines().find_map(|l| l.strip_prefix("Host: ")).unwrap();
        let scheme = if r.https { "https" } else { "http" };
        format!("{scheme}://{host}{}", target(&r))
    };
    let paths = json!({"/pets": {"get": {}}});
    let v3 = |servers: Value| json!({"openapi": "3.0.3", "servers": servers, "paths": paths});
    let at = "http://api.test:8080/docs/openapi.json";
    for (servers, want) in [
        (json!([]), "http://api.test:8080/pets"),
        // What Connexion writes for an API at the root of the site.
        (json!([{"url": ""}]), "http://api.test:8080/pets"),
        (json!([{"url": "/v1"}]), "http://api.test:8080/v1/pets"),
        (json!([{"url": "../v2/"}]), "http://api.test:8080/v2/pets"),
        (
            json!([{"url": "https://prod.test/v1"}, {"url": "http://api.test:8080/v1"}]),
            "http://api.test:8080/v1/pets",
        ),
        (
            json!([{"url": "https://prod.test/v1"}]),
            "https://prod.test/v1/pets",
        ),
        (
            json!([{"url": "/{stage}", "variables": {"stage": {"default": "dev"}}}]),
            "http://api.test:8080/dev/pets",
        ),
    ] {
        assert_eq!(first(v3(servers.clone()), at), want, "{servers}");
    }
    let v2 = |more: Value| {
        let mut doc = json!({"swagger": "2.0", "basePath": "/v1", "paths": paths});
        for (k, v) in more.as_object().unwrap() {
            doc[k] = v.clone();
        }
        doc
    };
    for (more, want) in [
        (json!({}), "http://api.test:8080/v1/pets"),
        (
            json!({"schemes": ["https"]}),
            "http://api.test:8080/v1/pets",
        ),
        (
            json!({"host": "api.test:8080", "schemes": ["https", "http"]}),
            "http://api.test:8080/v1/pets",
        ),
        (
            json!({"host": "prod.test", "schemes": ["https"]}),
            "https://prod.test/v1/pets",
        ),
    ] {
        assert_eq!(first(v2(more.clone()), at), want, "{more}");
    }
    let own = json!({"openapi": "3.0.3", "paths": {"/a": {"get": {"servers": [{"url": "/x"}]}}}});
    assert_eq!(first(own, at), "http://api.test:8080/x/a");
    let script = json!({"swaggerDoc": v2(json!({})), "customOptions": {}});
    assert_eq!(first(script, at), "http://api.test:8080/v1/pets");
    assert!(matches!(
        requests_at(r#"{"name": "x"}"#, at),
        Err(ApiDefError::Unknown(_))
    ));
}
