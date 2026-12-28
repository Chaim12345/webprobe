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
    // The catalog is the process's: another test that adds these tools must
    // not do so between an answer and the look at what it should have been.
    #[cfg(feature = "agent")]
    crate::agent_tools::register();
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
        "https://a.test/S3cretMarker/x",
        // As short as a code, letters alone, and no word of a schema.
        "https://a.test/verify/QX7ZKW",
        "https://a.test/invite/qxzkwjvq",
    ];
    let secret = |text: &str| {
        let text = text.to_lowercase();
        ["s3cretmarker", "qx7zkw", "qxzkwjvq"]
            .iter()
            .any(|m| text.contains(m))
    };
    let mut texts = 0;
    for spec in catalog::specs() {
        for marker in markers {
            let args = filled(&spec.parameters, marker);
            texts += args.to_string().matches("S3cretMarker").count();
            for (name, value) in shown(&args) {
                assert!(
                    !secret(&name) && !secret(&value),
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
    assert_eq!(shown["url"], "https://shop.test:8443/...");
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

const TOOLS: &[&str] = &["issues_list"];

fn key(key: &str) -> Connection {
    Connection::of_key(key)
}

/// A key in place of a limited one does not start with every tool.
#[test]
fn a_new_key_waits_for_the_user_when_a_limited_one_is_gone() {
    let access = AgentAccess::with_file(None);
    let (before, after) = (api(&["old"], false), api(&["new"], false));
    // Nothing was limited: as before.
    access.hold_new(&after).unwrap();
    assert_eq!(access.setup(&key("new")), None);

    access.set(&key("old"), Some(only(TOOLS))).unwrap();
    access.hold_new(&api(&["old", "new"], false)).unwrap();
    assert_eq!(access.check(&key("new"), "fuzz"), Ok(()), "another one");
    // It is gone from the settings, and the service still lets it in.
    access.serve(connections(&before));
    assert!(access.left_over(&after).is_empty());
    access.serve(Vec::new());
    access.hold_new(&after).unwrap();
    assert_eq!(
        access.check(&key("new"), "issues_list"),
        Err(Refusal::Undecided)
    );
    // The user gives it the old limits.
    let left = access.left_over(&after);
    assert_eq!(left.len(), 1);
    access.take_over(&key("new"), &left[0].0).unwrap();
    assert_eq!(access.check(&key("new"), "issues_list"), Ok(()));
    assert!(access.check(&key("new"), "fuzz").is_err());
    assert!(access.left_over(&after).is_empty());
}

/// Removing a limited key does not lock out another that has worked.
#[test]
fn a_key_that_has_worked_is_not_new() {
    let access = AgentAccess::with_file(None);
    access.set(&key("a"), Some(only(TOOLS))).unwrap();
    let both = api(&["a", "b"], false);
    access.hold_new(&both).unwrap();
    access.settle(&both).unwrap();
    // "c" was made after that and never let in.
    let later = api(&["b", "c"], false);
    access.hold_new(&later).unwrap();
    access.settle(&later).unwrap();
    assert_eq!(access.check(&key("b"), "fuzz"), Ok(()));
    assert_eq!(access.check(&key("c"), "fuzz"), Err(Refusal::Undecided));
    // Keys come and go; only what says something is kept of them.
    access.settle(&api(&["d"], false)).unwrap();
    assert_eq!(access.setup(&key("b")), None);
    assert!(access.setup(&key("a")).is_some_and(|s| s.limits()));
}

/// Without a needed key the limits of the keys stay, whatever is clicked.
#[test]
fn access_without_a_key_does_not_take_the_limits_of_a_key() {
    let access = AgentAccess::with_file(None);
    access.set(&key("a"), Some(only(TOOLS))).unwrap();
    let open = api(&["a"], true);
    access.hold_new(&open).unwrap();
    // It is held back, and no limit is offered to be moved or forgotten.
    assert_eq!(
        access.check(&Connection::Keyless, "fuzz"),
        Err(Refusal::Undecided)
    );
    assert!(access.left_over(&open).is_empty());
    let all = Some(Setup::default());
    access.set(&Connection::Keyless, all).unwrap();
    access.hold_new(&open).unwrap();
    assert_eq!(access.check(&Connection::Keyless, "fuzz"), Ok(()));
    assert!(access.check(&key("a"), "fuzz").is_err());
}

/// What the desktop does at its start, on a running server.
#[test]
fn the_server_says_whom_it_lets_in() {
    let shared = Shared::in_memory();
    let config = api(&["one"], false);
    before_start(&shared, &config);
    let address = crate::rest_api::start(&shared, &config, Vec::new()).unwrap();
    assert_eq!(access(&shared).serving(), [key("one")]);
    assert_eq!(
        call(address.port(), "/one", "project_info", &json!({}))["ok"],
        true
    );
    crate::rest_api::stop(&shared);
    assert!(access(&shared).serving().is_empty());
}

/// A client that waits for a long call gets its answer when the user
/// pauses it.
#[test]
fn a_pause_ends_a_long_call_of_a_real_client() {
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/", target.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut s in target.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.read(&mut [0u8; 65536]);
                std::thread::park_timeout(std::time::Duration::from_millis(20));
                let _ = s.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });
    let (shared, port) = server(&api(&["one"], false));
    let words: Vec<String> = (0..50_000).map(|i| format!("w{i}")).collect();
    let body = json!({"tool": "discover_content", "origins": [origin],
        "args": {"url": origin, "words": words, "threads": 2}})
    .to_string();
    let client = std::thread::spawn(move || request(port, "POST", "/one/v0.1/tools/call", &body));
    let started = Instant::now();
    let access = access(&shared);
    while access.calls(1).is_empty() {
        assert!(started.elapsed().as_secs() < 30);
        std::thread::yield_now();
    }
    assert_eq!(access.calls(1)[0].ended, Ended::Running);
    access.set(&key("one"), Some(paused())).unwrap();
    assert_eq!(client.join().unwrap().0, 200);
    // 50,000 words at this pace would take minutes.
    assert!(started.elapsed().as_secs() < 60);
    assert_ne!(access.calls(1)[0].ended, Ended::Running);
}

/// A page that asks every few seconds does not fill the list.
#[test]
fn the_same_refusal_again_is_counted() {
    let shared = Shared::in_memory();
    let access = access(&shared);
    access.set(&key("one"), Some(paused())).unwrap();
    for _ in 0..200 {
        assert!(gate(&shared, &key("one"), "scan_status").is_err());
    }
    assert!(gate(&shared, &key("one"), "issue_read").is_err());
    let calls = access.calls(MAX_CALLS);
    assert_eq!(calls.len(), 2);
    assert_eq!((calls[0].times, calls[1].times), (1, 200));
}

/// What an agent makes is marked, what the user makes is not.
#[test]
fn what_an_agent_made_is_marked() {
    let (shared, port) = server(&api(&["one"], false));
    let named = Setup {
        name: "Report helper".into(),
        ..Setup::default()
    };
    access(&shared).set(&key("one"), Some(named)).unwrap();
    let args = json!({"host": "a.test", "port": 80, "request": "GET / HTTP/1.1\r\n\r\n"});
    let content = |answer: &Value| serde_json::from_str::<Value>(said(answer)).unwrap();
    let made = content(&call(port, "/one", "repeater_create", &args));
    let marked = made_tabs(&shared);
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[&made["id"].as_u64().unwrap()], "Report helper");

    let entry = crate::net::HistEntry {
        id: 7,
        host: "a.test".into(),
        port: 80,
        req_raw: b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec().into(),
        ..Default::default()
    };
    shared.push_history(entry);
    let args = json!({"id": 7});
    let highlight = |answer: &Value| {
        let id = content(answer)["id"].as_u64().unwrap();
        let organizer = shared.organizer();
        let organizer = organizer.lock();
        organizer.get(id).unwrap().highlight
    };
    let theirs = call(port, "/one", "organizer_add", &args);
    assert_eq!(highlight(&theirs), Some(MADE_HIGHLIGHT));
    // The program's own session, and a call that failed.
    let caller = catalog::Caller {
        task: 0,
        project: "t",
        goal: "g",
        origins: &[],
        cancel: Arc::default(),
    };
    let own = run(&shared, &Connection::Local, &caller, "organizer_add", args);
    assert_eq!(highlight(&own), None);
    let failed = call(port, "/one", "repeater_create", &json!({}));
    assert_eq!(failed["ok"], false);
    assert_eq!(made_tabs(&shared).len(), 1);
}
