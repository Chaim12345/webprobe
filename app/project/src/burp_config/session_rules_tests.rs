// The part of `burp_config::session_rules::tests` that writes a project file.

use super::session_rules::{apply_session_rules, url_scope_json};
use crate::net::Shared;
use serde_json::json;

#[test]
fn a_project_file_keeps_the_scope_of_burps_rules() {
    let shared = Shared::in_memory();
    let action = |name: &str| {
        json!({
            "enabled": true, "match_cookies": "none", "match_params": "all_except",
            "parameters": ["id"], "type": name,
        })
    };
    let file = json!({"sessions": {"session_handling_rules": {"rules": [{
        "actions": [action("use_cookies")],
        "description": "Token for the API",
        "enabled": true,
        "exclude_from_scope": [],
        "include_in_scope": [{"enabled": true, "prefix": "https://api.test/v1"}],
        "named_params": ["csrf"],
        "restrict_scope_to_named_params": true,
        "tools_scope": ["Scanner", "Repeater"],
        "url_scope": "custom",
        "url_scope_advanced_mode": false,
    }]}}});
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&file, &shared, &mut notes), Some(1));
    let rules = shared.session.rules.lock().clone();
    assert!(url_scope_json(&rules[0].urls).is_some());
    assert_eq!(rules[0].named_params, ["csrf"]);
    for rule in &rules {
        let saved = crate::project::ProjectSessionRule::of(rule);
        let text = serde_json::to_string(&saved).unwrap();
        let back: crate::project::ProjectSessionRule = serde_json::from_str(&text).unwrap();
        let back = back.to_rule();
        assert_eq!(url_scope_json(&back.urls), url_scope_json(&rule.urls));
        assert_eq!(
            (&back.cookies, &back.params, &back.named_params),
            (&rule.cookies, &rule.params, &rule.named_params)
        );
    }
}
