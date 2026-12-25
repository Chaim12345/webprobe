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
            items.push(json!({"made_up": true}));
            Value::Array(items)
        }
        Value::Object(_) => json!({"made_up": true}),
        Value::Null => json!("x"),
    }
}

#[test]
fn list_what_is_dropped() {
    let burp: Value = serde_json::from_str(include_str!(
        "../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
    ))
    .unwrap();
    let mut paths = Vec::new();
    leaves(&burp, "", &mut paths);
    let fresh = || App::new(webprobe_core::net::Shared::in_memory());
    let mut dropped = 0;
    let mut app = fresh();
    let before = apply_project_options(&mut app, "burp", &burp.to_string(), &burp);
    let was = in_force(&app);
    println!("NOTES {before:#?}");
    let started = std::time::Instant::now();
    for path in &paths {
        let mut tree = burp.clone();
        let place = tree.pointer_mut(path).unwrap();
        let value = changed(place);
        *place = value.clone();
        let mut app = fresh();
        let notes = apply_project_options(&mut app, "file", &tree.to_string(), &tree);
        let now = in_force(&app);
        let dotted = path.trim_start_matches('/').replace('/', ".");
        let short = dotted.strip_prefix("project_options.").unwrap_or(&dotted);
        let named = notes.iter().any(|n| n.contains(short)) || notes != before;
        if !named && was == now {
            dropped += 1;
            println!("DROPPED {path} -> {value}");
        } else if !named {
            // Taken; as what?
            let got = now.pointer(path);
            if got != Some(&value) {
                println!("OTHER {path} -> {value} is {got:?}");
            }
        }
    }
    println!("{dropped} of {} in {:?}", paths.len(), started.elapsed());
}

/// The settings in force, with the scanner's.
fn in_force(app: &App) -> Value {
    let (mut json, _) = project_options_of(app);
    let config = webprobe_core::scan_config::shared_config(&app.shared);
    let config = config.lock().clone();
    let speed = app.shared.scan_cfg.speed.load(Ordering::SeqCst);
    let accuracy = app.shared.scan_cfg.accuracy.load(Ordering::SeqCst);
    let scan = webprobe_core::scan_config::config_to_tree(&config, speed, accuracy);
    json["scan"] = scan;
    json
}
