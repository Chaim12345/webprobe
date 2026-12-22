use super::*;
use crate::api_workbench::Vars;

const FIXTURE_SECRET: &str = "fixture-secret-value";

const OPENAPI3: &str = r##"
openapi: 3.0.3
info:
  title: Pet API
  description: A fixture.
servers:
  - url: https://{stage}.test/v1/
    variables:
      stage:
        default: api
security:
  - main: []
tags:
  - name: pets
    description: The pets.
paths:
  /forms:
    post:
      operationId: sendForm
      security: []
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                a: {type: string, example: one two}
  /pets:
    post:
      tags: [pets]
      summary: Create a pet
      description: Adds one.
      requestBody:
        content:
          application/json:
            example:
              name: Rex
  /pets/{petId}:
    parameters:
      - {name: petId, in: path, required: true, schema: {type: integer}, example: 42}
    get:
      tags: [pets]
      security:
        - key: []
      parameters:
        - {name: verbose, in: query, required: true, schema: {type: boolean, default: true}}
        - {name: page, in: query, schema: {type: integer}}
        - {name: X-Trace, in: header, required: true, example: abc, schema: {type: string}}
    put:
      tags: [pets]
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Pet"
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file: {type: string, format: binary}
                note: {type: string, example: hello}
  /blob:
    put:
      requestBody:
        content:
          application/octet-stream:
            schema: {type: string, format: binary}
components:
  schemas:
    Pet:
      type: object
      properties:
        age: {type: integer}
        name: {type: string}
  securitySchemes:
    main: {type: http, scheme: bearer}
    key: {type: apiKey, in: query, name: api_key}
"##;

const SWAGGER2: &str = r##"{
  "swagger": "2.0",
  "info": {"title": "Old API"},
  "host": "h.test",
  "basePath": "/v2",
  "schemes": ["http"],
  "securityDefinitions": {"login": {"type": "basic"}, "hk": {"type": "apiKey", "in": "header", "name": "X-Key"}},
  "security": [{"login": []}],
  "paths": {
    "/items/{id}": {
      "get": {
        "operationId": "getItem",
        "security": [{"hk": []}],
        "parameters": [
          {"name": "id", "in": "path", "required": true, "type": "integer", "default": 7},
          {"name": "q", "in": "query", "type": "string"}
        ]
      },
      "post": {
        "consumes": ["application/json"],
        "parameters": [{"name": "body", "in": "body", "schema": {"type": "object", "properties": {"n": {"type": "integer"}}}}]
      }
    },
    "/login": {
      "post": {
        "parameters": [{"name": "user", "in": "formData", "type": "string", "default": "u"}]
      }
    },
    "/files": {
      "post": {
        "parameters": [{"name": "f", "in": "formData", "type": "file"}]
      }
    }
  }
}"##;

fn requests(items: &[Item]) -> Vec<&SavedRequest> {
    items
        .iter()
        .flat_map(|item| match item {
            Item::Request(r) => vec![r.as_ref()],
            Item::Folder(f) => requests(&f.items),
        })
        .collect()
}

fn named<'a>(c: &'a Collection, name: &str) -> &'a SavedRequest {
    requests(&c.items)
        .into_iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no request {name}"))
}

fn vars(c: &Collection, more: &[(&str, &str)]) -> Vars {
    let mut out = Vars::default();
    for v in &c.variables {
        out.set(&v.name, &v.value);
    }
    for (k, v) in more {
        out.set(k, v);
    }
    out
}

fn wire(c: &Collection, name: &str, more: &[(&str, &str)]) -> String {
    let inherited = c.auth.clone();
    let bytes = named(c, name)
        .to_raw_with(&vars(c, more), &inherited, &|_: &str| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        })
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn tags_become_folders_and_untagged_operations_stay_at_the_top() {
    let c = import_openapi(OPENAPI3).unwrap();
    assert_eq!(c.name, "Pet API");
    assert_eq!(c.variables, [Param::new("baseUrl", "https://api.test/v1")]);
    let Item::Folder(pets) = &c.items[0] else {
        panic!("{:?}", c.items[0]);
    };
    assert_eq!(pets.name, "pets");
    assert_eq!(pets.description, "The pets.");
    assert_eq!(pets.items.len(), 3);
    assert_eq!(c.items.len(), 4);
    assert_eq!(named(&c, "Create a pet").description, "Adds one.");
    assert_eq!(named(&c, "sendForm").method, "POST");
}

#[test]
fn parameters_become_path_variables_query_rows_and_headers() {
    let c = import_openapi(OPENAPI3).unwrap();
    let r = named(&c, "GET /pets/{petId}");
    assert_eq!(r.url, "{{baseUrl}}/pets/:petId");
    assert_eq!(r.path_variables, [Param::new("petId", "42")]);
    assert_eq!(r.params[0], Param::new("verbose", "true"));
    assert!(!r.params[1].enabled);
    assert_eq!(r.headers, [Param::new("X-Trace", "abc")]);
}

#[test]
fn bodies_follow_their_content_type() {
    let c = import_openapi(OPENAPI3).unwrap();
    let Body::Raw { text, content_type } = &named(&c, "PUT /pets/{petId}").body else {
        panic!("no body from the schema");
    };
    assert_eq!(content_type, "application/json");
    let skeleton: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(skeleton, serde_json::json!({"age": 1, "name": "string"}));
    assert_eq!(
        named(&c, "sendForm").body,
        Body::Form {
            pairs: vec![Param::new("a", "one two")]
        }
    );
    let Body::Multipart { parts } = &named(&c, "POST /upload").body else {
        panic!("not multipart");
    };
    let part = |name: &str| &parts.iter().find(|p| p.name == name).unwrap().value;
    assert_eq!(part("file"), &PartValue::File(String::new()));
    assert_eq!(part("note"), &PartValue::Text("hello".into()));
    assert_eq!(
        named(&c, "PUT /blob").body,
        Body::BinaryFile {
            path: String::new()
        }
    );
}

#[test]
fn security_requirements_become_auth_with_variables() {
    let c = import_openapi(OPENAPI3).unwrap();
    assert_eq!(
        c.auth,
        Auth::Bearer {
            token: "{{bearerToken}}".into()
        }
    );
    assert_eq!(named(&c, "Create a pet").auth, Auth::Inherit);
    assert_eq!(named(&c, "sendForm").auth, Auth::None);
    assert_eq!(
        named(&c, "GET /pets/{petId}").auth,
        Auth::ApiKey {
            name: "api_key".into(),
            value: "{{key}}".into(),
            in_query: true
        }
    );
}

#[test]
fn an_imported_operation_is_the_expected_bytes() {
    let c = import_openapi(OPENAPI3).unwrap();
    let body = "{\n  \"name\": \"Rex\"\n}";
    assert_eq!(
        wire(&c, "Create a pet", &[("bearerToken", FIXTURE_SECRET)]),
        format!(
            "POST /v1/pets HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nAuthorization: Bearer {FIXTURE_SECRET}\r\n\r\n{body}",
            body.len()
        )
    );
    let c = import_openapi(SWAGGER2).unwrap();
    assert_eq!(
        wire(&c, "getItem", &[("hk", FIXTURE_SECRET)]),
        format!(
            "GET /v2/items/7 HTTP/1.1\r\nHost: h.test\r\nX-Key: {FIXTURE_SECRET}\r\n\r\n"
        )
    );
}

#[test]
fn swagger_2_bodies_and_auth_are_read() {
    let c = import_openapi(SWAGGER2).unwrap();
    assert_eq!(c.variables, [Param::new("baseUrl", "http://h.test/v2")]);
    assert!(matches!(c.auth, Auth::Basic { .. }));
    assert!(matches!(
        &named(&c, "POST /items/{id}").body,
        Body::Raw { content_type, .. } if content_type == "application/json"
    ));
    assert_eq!(
        named(&c, "POST /login").body,
        Body::Form {
            pairs: vec![Param::new("user", "u")]
        }
    );
    assert!(matches!(
        &named(&c, "POST /files").body,
        Body::Multipart { parts } if parts[0].value == PartValue::File(String::new())
    ));
}

#[test]
fn a_document_that_is_not_openapi_is_refused() {
    assert_eq!(
        import_openapi("{\"item\": []}"),
        Err(ApiClientError::NotOpenApi("no openapi or swagger key"))
    );
}
