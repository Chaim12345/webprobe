//! Insomnia's v5 files (YAML, one for each collection) as the resource list
//! of a v4 export, which `import` reads.

use serde_json::{Map, Value, json};

/// The `type` of a v5 file: `collection.insomnia.rest/5.0` and its like.
fn is_v5_type(kind: &str) -> bool {
    kind.contains("insomnia") && kind.contains("/5.")
}

/// Whether the YAML `text` is a v5 file, from its top level `type`.
pub(super) fn is_v5_text(text: &str) -> bool {
    text.lines()
        .filter_map(|l| l.strip_prefix("type:"))
        .any(|kind| is_v5_type(kind.trim().trim_matches(['"', '\''])))
}

/// Whether `doc` is a v5 file.
pub(super) fn is_v5(doc: &Value) -> bool {
    doc.get("type")
        .and_then(Value::as_str)
        .is_some_and(is_v5_type)
}

/// The API document of a v5 file that has no request.
pub(super) fn only_document(doc: &Value) -> Option<&Value> {
    let requests = doc.get("collection").and_then(Value::as_array);
    let contents = doc.pointer("/spec/contents")?;
    let is_api = contents.get("openapi").is_some() || contents.get("swagger").is_some();
    (is_api && requests.is_none_or(Vec::is_empty)).then_some(contents)
}

/// The v4 name of what `item` is.
fn kind(item: &Map<String, Value>) -> &'static str {
    let has = |key: &str| item.get(key).is_some_and(|v| !v.is_null());
    let id = item
        .get("meta")
        .and_then(|m| m.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if has("method") {
        "request"
    } else if has("reflectionApi") || has("protoMethodName") {
        "grpc_request"
    } else if !has("url") {
        "request_group"
    } else if id.starts_with("socketio-req") || has("eventListeners") {
        "socketio_request"
    } else if id.starts_with("ws-req") {
        "websocket_request"
    } else {
        "request"
    }
}

/// Put `item` and what is in it into `out` as the v4 resource `kind` inside
/// `parent`. The ids are new ones: a file may lack them or have them twice.
fn add(out: &mut Vec<Value>, mut item: Map<String, Value>, kind: &str, parent: &str) -> String {
    let id = format!("v5-{}", out.len());
    let mut inside = |outer: &str, key: &str| match item.get_mut(outer) {
        Some(o) => o.get_mut(key).map(Value::take).unwrap_or_default(),
        None => Value::Null,
    };
    let moved = [
        ("metaSortKey", inside("meta", "sortKey")),
        ("description", inside("meta", "description")),
        ("preRequestScript", inside("scripts", "preRequest")),
        ("afterResponseScript", inside("scripts", "afterResponse")),
    ];
    let children = item.remove("children");
    item.extend(moved.map(|(key, value)| (key.to_string(), value)));
    item.insert("_id".into(), json!(id));
    item.insert("_type".into(), json!(kind));
    item.insert("parentId".into(), json!(parent));
    out.push(Value::Object(item));
    add_all(out, children, &id);
    id
}

fn add_all(out: &mut Vec<Value>, items: Option<Value>, parent: &str) {
    let Some(Value::Array(items)) = items else {
        return;
    };
    for item in items {
        if let Value::Object(item) = item {
            let kind = kind(&item);
            add(out, item, kind, parent);
        }
    }
}

/// The v5 file `doc` as a v4 export.
pub(super) fn as_v4(doc: Value) -> Value {
    let mut doc = match doc {
        Value::Object(doc) => doc,
        other => return other,
    };
    let collection = doc.remove("collection");
    let environments = doc.remove("environments");
    let cookies = doc.remove("cookieJar");
    doc.remove("spec");
    let mut out = Vec::new();
    let workspace = add(&mut out, doc, "workspace", "");
    add_all(&mut out, collection, &workspace);
    if let Some(Value::Object(mut base)) = environments {
        let others = base.remove("subEnvironments");
        let base = add(&mut out, base, "environment", &workspace);
        if let Some(Value::Array(others)) = others {
            for other in others {
                if let Value::Object(other) = other {
                    add(&mut out, other, "environment", &base);
                }
            }
        }
    }
    if let Some(Value::Object(jar)) = cookies {
        add(&mut out, jar, "cookie_jar", &workspace);
    }
    json!({ "resources": out })
}

#[cfg(test)]
mod tests {
    use crate::api_client::{
        ApiClientError, Auth, Body, Collection, ImportFormat, Param, all_requests, detect_format,
        import_collection,
    };

    const FILE: &str = r#"type: collection.insomnia.rest/5.0
schema_version: "5.1"
name: Shop
meta:
  id: wrk_1
  description: the shop
collection:
  - name: Users
    meta:
      id: fld_1
      sortKey: -5
    children:
      - url: "{{ _.server.host }}/me/:id"
        name: me
        meta:
          id: req_1
          description: who I am
          sortKey: 2
        method: POST
        body:
          mimeType: application/json
          text: |-
            {"a": "{{ _['test-value'] }}"}
        parameters:
          - name: q
            value: "1"
            disabled: false
          - name: off
            value: "2"
            disabled: true
        pathParameters:
          - name: id
            value: "7"
        headers:
          - name: X-A
            value: "{{ _[\"test-value\"] }}"
        authentication:
          type: bearer
          token: "{{ _.keys[1] }}"
        scripts:
          preRequest: insomnia.test();
      - url: https://api.test/first
        name: first
        meta:
          id: req_2
          sortKey: 1
        method: GET
        pathParameters: null
    environment:
      a: 1
  - url: wss://api.test/live
    name: live
    meta:
      id: ws-req_1
      sortKey: -9
headers:
  - name: X-Shared
    value: shared
authentication:
  type: basic
  username: user
  password: pass
cookieJar:
  name: Default Jar
  cookies:
    - key: foo
      value: bar
      domain: api.test
environments:
  name: Base Environment
  data:
    server:
      host: https://api.test
    test-value: 7
    keys:
      - first
      - second
  subEnvironments:
    - name: Staging
      data:
        test-value: 8
"#;

    fn read(text: &str) -> Result<Collection, ApiClientError> {
        assert_eq!(detect_format(text), ImportFormat::Insomnia);
        import_collection(text, ImportFormat::Insomnia)
    }

    #[test]
    fn a_v5_file_keeps_folders_requests_variables_and_auth() {
        let c = read(FILE).unwrap();
        assert_eq!(
            (c.name.as_str(), c.description.as_str()),
            ("Shop", "the shop")
        );
        assert_eq!(
            c.auth,
            Auth::Basic {
                username: "user".into(),
                password: "pass".into()
            }
        );
        let all = all_requests(&c);
        let names: Vec<&str> = all.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            ["Users / first", "Users / me"],
            "in Insomnia's order"
        );
        assert_eq!(all[0].request.auth, Auth::Inherit);
        let me = all[1].request;
        assert_eq!(me.method, "POST");
        assert_eq!(me.description, "who I am");
        assert_eq!(me.url, "{{server.host}}/me/:id");
        assert_eq!(me.path_variables, [Param::new("id", "7")]);
        let on: Vec<bool> = me.params.iter().map(|p| p.enabled).collect();
        assert_eq!(on, [true, false]);
        assert_eq!(
            me.headers,
            [
                Param::new("X-A", "{{test-value}}"),
                Param::new("X-Shared", "shared")
            ]
        );
        assert_eq!(
            me.auth,
            Auth::Bearer {
                token: "{{keys[1]}}".into()
            }
        );
        assert_eq!(
            me.body,
            Body::Raw {
                text: r#"{"a": "{{test-value}}"}"#.into(),
                content_type: "application/json".into()
            }
        );
    }

    #[test]
    fn a_v5_environment_has_a_variable_for_each_nested_value() {
        let c = read(FILE).unwrap();
        let mut variables: Vec<(&str, &str)> = c
            .variables
            .iter()
            .map(|v| (v.name.as_str(), v.value.as_str()))
            .collect();
        variables.sort_unstable();
        assert_eq!(
            variables,
            [
                ("keys[0]", "first"),
                ("keys[1]", "second"),
                ("server.host", "https://api.test"),
                ("test-value", "7"),
            ]
        );
    }

    #[test]
    fn a_v5_import_says_what_it_leaves_out() {
        let notes = read(FILE).unwrap().import_notes.join("\n");
        for said in [
            "scripts are written for Insomnia and were not carried over: me",
            "requests of the type websocket_request are not supported and were left out: live",
            "the environment of a folder was not carried over: Users",
            "Environments: Staging",
            "cookies were not carried over: Default Jar",
        ] {
            assert!(notes.contains(said), "{said} in {notes}");
        }
        assert!(!notes.contains("bar"), "no value in {notes}");
    }

    #[test]
    fn a_v5_file_with_only_an_api_document_is_read_as_that_document() {
        let c = read(
            "type: spec.insomnia.rest/5.0\nname: Pets\nspec:\n  contents:\n    openapi: 3.0.0\n    info:\n      title: Pets\n    servers:\n      - url: https://api.test\n    paths:\n      /pets:\n        get: {}\n",
        )
        .unwrap();
        assert_eq!(all_requests(&c).len(), 1);
    }

    #[test]
    fn a_v5_file_without_a_request_is_refused() {
        for text in [
            "type: environment.insomnia.rest/5.0\nname: Global\nenvironments:\n  data:\n    a: 1\n",
            "type: collection.insomnia.rest/5.0\ncollection: []\n",
        ] {
            let why = read(text).unwrap_err().to_string();
            assert!(why.contains("it holds no request"), "{why}");
        }
    }

    #[test]
    fn a_v5_file_written_as_json_is_read_too() {
        let text = serde_json::json!({"type": "collection.insomnia.rest/5.0", "collection": [
            {"name": "a", "method": "GET", "url": "https://api.test/a"}]})
        .to_string();
        let c = read(&text).unwrap();
        assert_eq!((c.name.as_str(), all_requests(&c).len()), ("Insomnia", 1));
    }
}
