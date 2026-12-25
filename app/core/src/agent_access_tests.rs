use super::*;
use crate::burp_config::ApiConfig;
use std::io::{Read, Write};

fn only(tools: &[&str]) -> Setup {
    Setup {
        name: "an agent".into(),
        tools: Some(tools.iter().map(|t| (*t).to_string()).collect()),
        ..Setup::default()
    }
}

fn paused() -> Setup {
    Setup {
        paused: true,
        ..Setup::default()
    }
}

fn api(keys: &[&str], insecure_mode: bool) -> ApiConfig {
    ApiConfig {
        enabled: true,
        port: 0,
        insecure_mode,
        keys: keys.iter().map(|k| (*k).to_string()).collect(),
        ..Default::default()
    }
}

/// A running API over a session with nothing set up.
fn server(config: &ApiConfig) -> (Arc<Shared>, u16) {
    let shared = Shared::in_memory();
    let address = crate::rest_api::start(&shared, config, Vec::new()).unwrap();
    (shared, address.port())
}

fn request(port: u16, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    let code = answer.split(' ').nth(1).unwrap().parse().unwrap();
    let body = answer.split_once("\r\n\r\n").unwrap().1;
    (code, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn call(port: u16, key: &str, tool: &str, args: &Value) -> Value {
    let body = json!({"tool": tool, "args": args}).to_string();
    let (code, answer) = request(port, "POST", &format!("{key}/v0.1/tools/call"), &body);
    assert_eq!(code, 200, "{answer}");
    answer
}

fn said(answer: &Value) -> &str {
    answer["content"].as_str().unwrap()
}

#[test]
fn a_connection_nobody_has_set_up_may_do_all_as_before() {
    let (shared, port) = server(&api(&["one"], false));
    let (_, listed) = request(port, "GET", "/one/v0.1/tools", "");
    assert_eq!(listed, catalog::list());
    assert_eq!(call(port, "/one", "project_info", &json!({}))["ok"], true);
    assert_eq!(request(port, "GET", "/one/v0.1/dashboard/data", "").0, 200);
    assert_eq!(access(&shared).setup(&Connection::of_key("one")), None);
}

#[test]
fn a_key_gets_its_own_tools_and_another_key_is_not_touched() {
    let (shared, port) = server(&api(&["one", "two"], false));
    let one = Connection::of_key("one");
    access(&shared)
        .set(&one, Some(only(&["project_info"])))
        .unwrap();

    let (_, listed) = request(port, "GET", "/one/v0.1/tools", "");
    let tools = listed["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "project_info");
    assert_eq!(call(port, "/one", "project_info", &json!({}))["ok"], true);

    let refused = call(port, "/one", "cookie_jar_clear", &json!({}));
    assert_eq!(refused["ok"], false);
    assert!(said(&refused).contains("does not allow"), "{refused}");
    // A name it makes up is refused too, and not repeated in the list.
    call(port, "/one", "S3CRET", &json!({}));
    let calls = access(&shared).calls(MAX_CALLS);
    assert!(calls.iter().all(|c| c.tool != "S3CRET"));
    assert!(matches!(calls[0].ended, Ended::Refused(_)));

    assert_eq!(
        call(port, "/two", "cookie_jar_clear", &json!({}))["ok"],
        true
    );
}

/// The routes that are no tool calls are no way around the tools.
#[test]
fn the_other_routes_follow_the_same_tools() {
    let (shared, port) = server(&api(&["one"], false));
    let one = Connection::of_key("one");
    let access = access(&shared);
    access.set(&one, Some(only(&["project_info"]))).unwrap();
    let scan = r#"{"urls":["http://127.0.0.1:9/"]}"#;
    for (method, path, body) in [
        ("POST", "/one/v0.1/scan", scan),
        ("GET", "/one/v0.1/scan/0", ""),
        ("GET", "/one/v0.1/dashboard/data", ""),
        ("GET", "/one/v0.1/dashboard/issue/1", ""),
        // An empty part of the path is no other route.
        ("POST", "/one//v0.1/scan/", scan),
    ] {
        let (code, answer) = request(port, method, path, body);
        assert_eq!(code, 403, "{method} {path}: {answer}");
        assert!(answer["error"].as_str().unwrap().contains("does not allow"));
    }
    assert!(!shared.scan.is_busy(), "no scan was started");
    // What only looks may look.
    access
        .set(&one, Some(only(&["scan_status", "issues_list"])))
        .unwrap();
    assert_eq!(request(port, "GET", "/one/v0.1/dashboard/data", "").0, 200);
    assert_eq!(request(port, "POST", "/one/v0.1/scan", scan).0, 403);
}

#[test]
fn a_pause_holds_on_the_running_server_at_once_and_ends() {
    let (shared, port) = server(&api(&["one", "two"], false));
    let one = Connection::of_key("one");
    assert_eq!(call(port, "/one", "project_info", &json!({}))["ok"], true);
    access(&shared).set(&one, Some(paused())).unwrap();
    let answer = call(port, "/one", "project_info", &json!({}));
    assert_eq!(answer["ok"], false);
    assert!(said(&answer).contains("paused"), "{answer}");
    assert_eq!(request(port, "GET", "/one/v0.1/dashboard/data", "").0, 403);
    // It still sees its tools, so an agent reads the reason from a call.
    let (code, listed) = request(port, "GET", "/one/v0.1/tools", "");
    assert_eq!((code, listed), (200, catalog::list()));
    assert_eq!(call(port, "/two", "project_info", &json!({}))["ok"], true);

    access(&shared).set(&one, None).unwrap();
    assert_eq!(call(port, "/one", "project_info", &json!({}))["ok"], true);
}

#[test]
fn a_pause_stops_the_calls_that_are_running_and_no_others() {
    let access = AgentAccess::with_file(None);
    let (one, two) = (Connection::of_key("one"), Connection::of_key("two"));
    let (mine, other) = (Arc::default(), Arc::default());
    let _running = access.begin(&two, "fuzz", Vec::new(), &other);
    let out = through(&access, &one, "fuzz", &json!({}), &mine, |_| {
        access.set(&one, Some(paused())).unwrap();
        json!({"ok": false})
    });
    assert_eq!(out["ok"], false);
    assert!(mine.load(Ordering::SeqCst));
    assert!(!other.load(Ordering::SeqCst));
    let ended: Vec<Ended> = access
        .calls(MAX_CALLS)
        .into_iter()
        .map(|c| c.ended)
        .collect();
    assert_eq!(ended, [Ended::Failed, Ended::Running]);
}

/// Without a needed key an agent could leave its own out, so those who
/// call without one can be limited as well.
#[test]
fn callers_without_a_key_are_one_connection() {
    let (shared, port) = server(&api(&[], true));
    assert_eq!(call(port, "", "project_info", &json!({}))["ok"], true);
    access(&shared)
        .set(&Connection::Keyless, Some(paused()))
        .unwrap();
    assert_eq!(call(port, "", "project_info", &json!({}))["ok"], false);
}

/// The MCP server's own session goes the same way.
#[test]
fn the_mcp_server_asks_too() {
    let shared = Shared::in_memory();
    let ask = |method: &str, params: Value| {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        crate::mcp_server::handle(&shared, &request).unwrap()
    };
    let setup = only(&["project_info"]);
    access(&shared)
        .set(&Connection::Local, Some(setup))
        .unwrap();
    let listed = ask("tools/list", json!({}));
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 1);
    let answer = ask("tools/call", json!({"name": "cookie_jar_clear"}));
    assert_eq!(answer["result"]["isError"], true);
}

/// No other product code of this crate calls the catalog by itself.
#[test]
fn there_is_one_way_to_the_catalog() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut folders = vec![src.clone()];
    let mut seen = 0;
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "tests.rs" {
                continue;
            }
            seen += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            let product = text.split("#[cfg(test)]\nmod ").next().unwrap();
            let calls = product.matches("catalog::run(").count()
                + product.matches("catalog::call(").count();
            let expected = usize::from(name == "agent_access.rs");
            assert_eq!(calls, expected, "{}", path.display());
        }
    }
    assert!(seen > 15, "{seen} files");
}

#[test]
fn the_setups_are_kept_without_the_key() {
    let dir = std::env::temp_dir().join(format!("wp-agent-access-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join("agent-connections.json");
    let one = Connection::of_key("the-key-itself");
    let access = AgentAccess::with_file(Some(file.clone()));
    access.set(&one, Some(only(&["project_info"]))).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains("the-key-itself"), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // What another process saved meanwhile is kept.
    let other = AgentAccess::with_file(Some(file.clone()));
    other.set(&Connection::Keyless, Some(paused())).unwrap();
    access.set(&one, Some(only(&["issues_list"]))).unwrap();
    let again = AgentAccess::with_file(Some(file.clone()));
    assert_eq!(again.setup(&one), Some(only(&["issues_list"])));
    assert_eq!(again.setup(&Connection::Keyless), Some(paused()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// "Not set up" means every tool, so a file that cannot be read must not
/// look like that, and it is not written over.
#[test]
fn an_unreadable_file_allows_nothing() {
    let dir = std::env::temp_dir().join(format!("wp-agent-broken-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("agent-connections.json");
    for broken in [
        "{",
        r#"{"version": 2, "connections": {}}"#,
        // A word this version does not know could be a limit.
        r#"{"version": 1, "connections": {"keyless": {"name": "", "hosts": []}}}"#,
    ] {
        std::fs::write(&file, broken).unwrap();
        let access = AgentAccess::with_file(Some(file.clone()));
        let one = Connection::of_key("one");
        let answer = access.check(&one, "project_info");
        assert!(matches!(answer, Err(Refusal::Unreadable(_))), "{broken}");
        assert!(access.problem().is_some());
        assert!(access.set(&one, Some(Setup::default())).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), broken);
        // Put right, it is read with the next change.
        std::fs::remove_file(&file).unwrap();
        access.set(&one, Some(paused())).unwrap();
        assert_eq!(access.check(&one, "x"), Err(Refusal::Paused));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pause that cannot be saved holds, and outlives the next change.
#[test]
fn a_pause_does_not_need_the_disk() {
    let dir = std::env::temp_dir().join(format!("wp-agent-nodisk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // The folder's name is taken by a file.
    std::fs::write(&dir, "").unwrap();
    let access = AgentAccess::with_file(None);
    access.setups.lock().file = Some(dir.join("agent-connections.json"));
    access.setups.lock().unsaved = true;
    let (one, two) = (Connection::of_key("one"), Connection::of_key("two"));
    assert!(access.set(&one, Some(paused())).is_err());
    assert_eq!(access.check(&one, "x"), Err(Refusal::Paused));
    assert!(access.set(&two, Some(Setup::default())).is_err());
    assert_eq!(access.check(&one, "x"), Err(Refusal::Paused));
    let _ = std::fs::remove_file(&dir);
}

/// A value for every argument a schema describes, with `marker` in each
/// text.
fn filled(schema: &Value, marker: &str) -> Value {
    if let Some(first) = schema["enum"].as_array().and_then(|e| e.first()) {
        return first.clone();
    }
    for any in ["anyOf", "oneOf"] {
        if let Some(first) = schema[any].as_array().and_then(|e| e.first()) {
            return filled(first, marker);
        }
    }
    match schema["type"].as_str() {
        Some("object") => {
            let mut out = serde_json::Map::new();
            for (name, inner) in schema["properties"].as_object().into_iter().flatten() {
                out.insert(name.clone(), filled(inner, marker));
            }
            out.insert(marker.to_string(), json!(marker));
            Value::Object(out)
        }
        Some("array") => json!([filled(&schema["items"], marker)]),
        Some("integer" | "number") => json!(7),
        Some("boolean") => json!(true),
        _ => json!(marker),
    }
}

/// Whatever text a tool takes, the list does not show it.
#[test]
fn no_text_of_any_tool_reaches_the_list() {
    let markers = [
        "S3cretMarker",
        "GET /S3cretMarker?a=S3cretMarker HTTP/1.1\r\nAuthorization: Bearer S3cretMarker\r\n\r\nS3cretMarker",
        "https://user:S3cretMarker@a.test/x?token=S3cretMarker#S3cretMarker",
        "https://a.test/reset/S3cretMarker0123456789abcdef/S3cretMarkerS3cretMarker",
    ];
    let mut texts = 0;
    for spec in catalog::specs() {
        for marker in markers {
            let args = filled(&spec.parameters, marker);
            texts += args.to_string().matches("S3cretMarker").count();
            for (name, value) in shown(&args) {
                assert!(
                    !name.contains("S3cret") && !value.contains("S3cret"),
                    "{}: {name} = {value}",
                    spec.name
                );
            }
        }
    }
    assert!(texts > 1000, "the schemas were filled: {texts}");
}

#[test]
fn what_is_harmless_is_shown() {
    let args = json!({
        "url": "https://shop.test:8443/api/v1/users/42?q=1",
        "id": 7,
        "deep": true,
        "method": "POST",
        "kind": "eyJhbGciOiJIUzI1NiJ9",
        "raw": "GET / HTTP/1.1",
        "ids": [1, 2, 3, 4, 5],
        "headers": {"Cookie": "a=b"},
        "host": "shop.test",
        "note": "shop.test",
    });
    let shown: BTreeMap<String, String> = shown(&args).into_iter().collect();
    assert_eq!(shown["url"], "https://shop.test:8443/api/v1/users/42?...");
    assert_eq!((&*shown["id"], &*shown["deep"]), ("7", "true"));
    assert_eq!(shown["method"], "POST");
    assert_eq!(shown["kind"], "text, 20 characters", "no short word");
    assert_eq!(shown["raw"], "text, 14 characters");
    assert_eq!(shown["ids"], "[1, 2, 3, and 2 more]");
    assert_eq!(shown["headers"], "1 fields");
    assert_eq!(shown["host"], "shop.test");
    assert_eq!(shown["note"], "text, 9 characters");
    // A token is no host.
    let token = super::shown(&json!({"host": "eyJhbGciOiJ9.eyJzdWIi.c2ln"}));
    assert_eq!(token[0].1, "text, 26 characters");
}

#[test]
fn the_list_is_bounded_and_newest_first() {
    let access = AgentAccess::with_file(None);
    for _ in 0..MAX_CALLS + 5 {
        access.begin(&Connection::Keyless, "fuzz", Vec::new(), &Arc::default());
    }
    let calls = access.calls(MAX_CALLS);
    assert_eq!(calls.len(), MAX_CALLS);
    assert_eq!(calls[0].id, (MAX_CALLS + 5) as u64);
    let many: serde_json::Map<String, Value> =
        (0..90).map(|i| (format!("a{i}"), json!(i))).collect();
    assert_eq!(shown(&Value::Object(many)).len(), MAX_ARGS + 1);
    access.clear_calls();
    assert!(access.calls(MAX_CALLS).is_empty());
}

#[test]
fn read_only_is_what_changes_and_sends_nothing() {
    let tools = read_only_tools();
    assert!(tools.contains("project_info") && tools.contains("issues_list"));
    for tool in [
        "scan_start",
        "send_one",
        "cookie_jar_clear",
        "extension_load",
    ] {
        assert!(!tools.contains(tool), "{tool}");
    }
}

/// A key in place of a limited one does not start with every tool.
#[test]
fn a_new_key_waits_for_the_user_when_a_limited_one_is_gone() {
    let access = AgentAccess::with_file(None);
    let (old, new) = (Connection::of_key("old"), Connection::of_key("new"));
    let present = [new.clone(), Connection::Keyless];
    // Nothing was limited: as before.
    access.set(&old, Some(Setup::default())).unwrap();
    access.hold_new(&present).unwrap();
    assert_eq!(access.check(&new, "fuzz"), Ok(()));
    assert_eq!(access.setup(&new), None);

    // The old key is limited and there: another one is simply another one.
    access.set(&old, Some(only(&["issues_list"]))).unwrap();
    access.hold_new(&[old.clone(), new.clone()]).unwrap();
    assert_eq!(access.check(&new, "fuzz"), Ok(()));

    // It is gone.
    access.hold_new(&present).unwrap();
    assert_eq!(access.check(&new, "issues_list"), Err(Refusal::Undecided));
    let keyless = access.check(&Connection::Keyless, "issues_list");
    assert_eq!(keyless, Err(Refusal::Undecided));
    let left = access.left_over(&present);
    assert_eq!(left.len(), 1);
    // The user gives it the old limits.
    access.take_over(&new, &left[0].0).unwrap();
    assert_eq!(access.check(&new, "issues_list"), Ok(()));
    assert!(access.check(&new, "fuzz").is_err());
    assert!(access.left_over(&present).is_empty());
    // Or all tools, which is a choice and is not asked for again.
    let all = Connection::Keyless;
    access.set(&all, Some(Setup::default())).unwrap();
    access.set(&old, Some(paused())).unwrap();
    access.hold_new(&present).unwrap();
    assert_eq!(access.check(&all, "fuzz"), Ok(()));
    access.forget(&key_id("old")).unwrap();
    assert!(access.left_over(&present).is_empty());
}
