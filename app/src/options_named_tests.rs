//! #2158: nothing in a Burp settings file is dropped without a note.

use super::*;
use serde_json::{Value, json};

/// Every value of `tree` with its path as JSON pointer steps. The objects of
/// a list are looked into.
fn leaves(tree: &Value, at: &str, out: &mut Vec<String>) {
    match tree {
        Value::Object(map) if !map.is_empty() => {
            for (key, value) in map {
                leaves(value, &format!("{at}/{key}"), out);
            }
        }
        Value::Array(items) => {
            out.push(at.to_string());
            for (n, item) in items.iter().enumerate().filter(|(_, i)| i.is_object()) {
                leaves(item, &format!("{at}/{n}"), out);
            }
        }
        _ => out.push(at.to_string()),
    }
}

/// Another value of the same kind.
fn changed(value: &Value) -> Value {
    match value {
        Value::Bool(on) => json!(!on),
        Value::Number(n) => n.as_i64().map_or(json!(7), |n| json!(n + 1)),
        Value::String(text) => json!(format!("{text}x")),
        Value::Array(items) => {
            let mut items = items.clone();
            let more = match items.first() {
                Some(Value::String(_)) => json!("made_up"),
                _ => json!({"made_up": true}),
            };
            items.push(more);
            Value::Array(items)
        }
        Value::Object(_) => json!({"made_up": true}),
        Value::Null => json!("x"),
    }
}

/// The settings in force, with the ones another file has.
fn in_force(app: &App) -> Value {
    let (mut json, _) = project_options_of(app);
    let scan = &app.shared.scan_cfg;
    let (speed, accuracy) = (&scan.speed, &scan.accuracy);
    let config = webprobe_core::scan_config::shared_config(&app.shared);
    json["scan"] = webprobe_core::scan_config::config_to_tree(
        &config.lock().clone(),
        speed.load(Ordering::SeqCst),
        accuracy.load(Ordering::SeqCst),
    );
    json["user"] = webprobe_core::burp_config::export_connections(
        &app.shared.egress.rules.lock(),
        &app.shared.egress.upstream.lock(),
        &mut Vec::new(),
    );
    json["login"] = webprobe_core::burp_config::export_platform_auth(
        &webprobe_core::net::platform_auth::settings(&app.shared),
    );
    json
}

/// The project options that are the whole process's: section and name.
const SHARED: [(&str, &str); 2] = [("connections", "timeouts"), ("dns", "hostname_resolution")];

/// `settings` without the ones that are the whole process's, which another
/// thread may change meanwhile; with them when `path` is one of them.
fn without_shared(settings: &Value, path: &str) -> Value {
    let mut settings = settings.clone();
    for (section, name) in SHARED {
        let at = format!("/project_options/{section}");
        if !path.starts_with(&format!("{at}/{name}"))
            && let Some(section) = settings.pointer_mut(&at).and_then(Value::as_object_mut)
        {
            section.remove(name);
        }
    }
    settings
}

/// Change each value of `burp` in turn and load the file: the paths of
/// those that neither changed a setting nor were named. `load` puts a file
/// in force and gives the notes and the settings.
fn dropped(burp: &Value, load: &(dyn Fn(&Value) -> (Vec<String>, Value) + Sync)) -> Vec<String> {
    let mut paths = Vec::new();
    leaves(burp, "", &mut paths);
    assert!(!paths.is_empty());
    let (notes_before, before) = load(burp);
    let silent = |path: &String| {
        let mut file = burp.clone();
        let place = file.pointer_mut(path).unwrap();
        *place = changed(place);
        let (notes, now) = load(&file);
        // A list is one setting, whatever of it changed.
        let steps = path.trim_start_matches('/').split('/');
        let steps = steps.take_while(|step| step.parse::<usize>().is_err());
        let dotted = steps.collect::<Vec<_>>().join(".");
        let short = dotted.strip_prefix("project_options.").unwrap_or(&dotted);
        // Named in the file as Burp writes it already, or only now.
        let named = notes != notes_before || notes.iter().any(|note| note.contains(short));
        !named && without_shared(&now, path) == without_shared(&before, path)
    };
    // The timeouts and the host names are the whole process's: two files at
    // once would each see the other's, so these go one by one.
    let (one_by_one, paths): (Vec<String>, Vec<String>) = (paths.into_iter()).partition(|path| {
        (SHARED.iter())
            .any(|(section, name)| path.starts_with(&format!("/project_options/{section}/{name}")))
    });
    let mut left: Vec<String> = one_by_one.into_iter().filter(&silent).collect();
    // Each other file is loaded into a window of its own.
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let part = paths.len().div_ceil(workers).max(1);
    left.extend(std::thread::scope(|scope| {
        let parts: Vec<_> = (paths.chunks(part))
            .map(|part| scope.spawn(|| part.iter().filter(|p| silent(p)).cloned().collect()))
            .collect();
        parts
            .into_iter()
            .flat_map(|part: std::thread::ScopedJoinHandle<'_, Vec<String>>| part.join().unwrap())
            .collect::<Vec<_>>()
    }));
    left
}

/// Burp's own defaults, all of its project options.
#[test]
fn no_project_option_of_burp_is_dropped_in_silence() {
    let burp: Value = serde_json::from_str(include_str!(
        "../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
    ))
    .unwrap();
    let left = dropped(&burp, &|file| {
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        let notes = apply_project_options(&mut app, "file", &file.to_string(), file);
        (notes, in_force(&app))
    });
    assert!(left.is_empty(), "{left:#?}");
}

/// What the captures show of Burp's user options, and what none shows.
#[test]
fn no_user_option_is_dropped_in_silence() {
    let mut burp = json!({"user_options": {
        "connections": {
            "platform_authentication": {"do_platform_authentication": true, "credentials": [],
                "prompt_on_authentication_failure": false},
            "socks_proxy": {"dns_over_socks": true, "host": "s", "host_bypass_list": ["h"],
                "password": "", "port": 1080, "use_proxy": true, "username": "", "other": 1},
            "timeouts": {"normal_timeout": 1000},
            "upstream_proxy": {"servers": [], "other": "x"},
        },
        "misc": {"api": {"address": "", "enabled": false, "insecure_mode": false, "keys": [],
            "listen_mode": "loopback_only", "port": 1337, "other": false}},
    }, "made_up": true});
    for text in [
        include_str!("../../qa/baseline-2026-12-07/burp-user.json"),
        include_str!("../../qa/baseline-2026-12-25/user.json"),
        include_str!("../../qa/burp-captures-2026-12-25/burp-2026.12.4/user-options-new.json"),
    ] {
        merge_json(&mut burp, &serde_json::from_str(text).unwrap());
    }
    let left = dropped(&burp, &|file| {
        let shared = webprobe_core::net::Shared::in_memory();
        let mut api = webprobe_core::burp_config::ApiConfig::default();
        let mut notes = Vec::new();
        webprobe_core::burp_config::apply_user_options(file, &mut api, &mut notes);
        webprobe_core::burp_config::apply_user_connections(file, &shared, &mut notes);
        let app = App::new(shared);
        let api = webprobe_core::burp_config::export_user_options(&api);
        (notes, json!([api, in_force(&app)]))
    });
    assert!(left.is_empty(), "{left:#?}");
}
