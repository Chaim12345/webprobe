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

/// Whether `note` names the setting at `path`. A list that is named is so with
/// all it holds; a note on one thing in it says nothing of the rest.
fn names(note: &str, path: &str) -> bool {
    let steps = path.trim_start_matches('/').split('/');
    let steps = steps.take_while(|step| step.parse::<usize>().is_err());
    let dotted = steps.collect::<Vec<_>>().join(".");
    let short = dotted.strip_prefix("project_options.").unwrap_or(&dotted);
    note.match_indices(short).any(|(at, _)| {
        let next = note[at + short.len()..].chars().next();
        next.is_none_or(|c| !(c.is_alphanumeric() || "_.[".contains(c)))
    })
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
        // Named in the file as Burp writes it already, or only now.
        let named = notes != notes_before || notes.iter().any(|note| names(note, path));
        !named && without_shared(&now, path) == without_shared(&before, path)
    };
    // The timeouts and the host names are the whole process's: two files at
    // once would each see the other's, so these go one by one.
    let (one_by_one, paths): (Vec<String>, Vec<String>) = (paths.into_iter()).partition(|path| {
        (SHARED.iter())
            .any(|(section, name)| path.starts_with(&format!("/project_options/{section}/{name}")))
    });
    // So could another test of this program, at just the wrong moment: a path
    // is left out in silence only if it is so each time (#2374).
    let mut left: Vec<String> = (one_by_one.into_iter())
        .filter(|path| (0..5).all(|_| silent(path)))
        .collect();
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
        let mut file = file.clone();
        let mut editor = crate::ui_prefs::Editor::default();
        crate::editor_options::take(&mut file, &mut editor);
        webprobe_core::burp_config::apply_user_options(&file, &mut api, &mut notes);
        webprobe_core::burp_config::apply_user_connections(&file, &shared, &mut notes);
        let app = App::new(shared);
        let api = webprobe_core::burp_config::export_user_options(&api);
        (notes, json!([api, editor, in_force(&app)]))
    });
    assert!(left.is_empty(), "{left:#?}");
}

/// Values that say nothing by themselves, by the end of their path, in the
/// capture with every action filled in.
const SAY_NOTHING: [(&str, &[&str]); 3] = [
    (
        "a recording, or a copy of what the item's request says",
        &[
            "/response",
            "/status_code",
            "/original_value",
            "/method",
            "/url",
        ],
    ),
    (
        "another choice beside it switches it off",
        &[
            "/custom_parameters/0/end_at_fixed_length",
            "/custom_parameters/0/start_af_offset",
            "/custom_parameters/1/end_at_delimiter",
            "/custom_parameters/1/start_after_expression",
            "/custom_parameters/2/end_at_delimiter",
            "/custom_parameters/2/end_at_fixed_length",
            "/custom_parameters/2/end_mode",
            "/custom_parameters/2/start_af_offset",
            "/custom_parameters/2/start_after_expression",
            "/custom_parameters/2/start_at_mode",
            "/custom_parameters/3/end_at_fixed_length",
            "/custom_parameters/3/start_af_offset",
            "/preset_value",
            "/actions/2/request_count",
            "/rules/1/named_params",
            "/rules/3/named_params",
            "/rules/2/exclude_from_scope",
            "/rules/2/include_in_scope",
            "/rules/2/url_scope_advanced_mode",
            "/actions/8/run_macro_action/tolerate_url_mismatch",
            "/actions/8/run_macro_action/update_with_cookies",
            "/actions/8/run_macro_action/update_with_params",
            "/actions/8/run_macro_action/invoke_extension_action",
        ],
    ),
    (
        "of the action `prompt_for_browser_recovery`, which is named as a whole",
        &["/rules/1/actions/3/enabled"],
    ),
];

/// The rules and macros, which Burp's defaults have none of: its own export
/// with every action and every kind of parameter.
#[test]
fn nothing_inside_a_rule_or_a_macro_is_dropped_in_silence() {
    let burp: Value = serde_json::from_str(include_str!(
        "../../qa/burp-captures-2026-12-24/macro-custom-params/project-options.json"
    ))
    .unwrap();
    let burp = json!({"project_options": {"sessions": burp["project_options"]["sessions"]}});
    let left = dropped(&burp, &|file| {
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        let notes = apply_project_options(&mut app, "file", &file.to_string(), file);
        (notes, in_force(&app))
    });
    let ends = |path: &String| {
        let mut all = SAY_NOTHING.iter().flat_map(|(_, ends)| *ends);
        all.any(|end| path.ends_with(end))
    };
    let silent: Vec<_> = left.iter().filter(|path| !ends(path)).collect();
    assert!(silent.is_empty(), "{silent:#?}");
    // An entry that is no longer needed goes.
    for end in SAY_NOTHING.iter().flat_map(|(_, ends)| *ends) {
        assert!(left.iter().any(|path| path.ends_with(end)), "{end}");
    }
}

#[test]
fn a_message_has_first_what_is_said_of_settings_that_were_read() {
    let absent = |n: usize| format!("display.a{n} (not applied by WebProbe)");
    let mut notes: Vec<String> = (0..40).map(absent).collect();
    notes.insert(20, "unsupported setting `x` ignored".into());
    notes.push("Rule 1: run_macro: its macro is not in the file; skipped".into());
    let short = notes_in_short(&notes);
    assert!(short.starts_with("Notes: Rule 1: run_macro"), "{short}");
    assert!(short.ends_with("; and 37 more in the event log"), "{short}");
    assert_eq!(notes_in_short(&notes[..2]).matches(';').count(), 1);
}
