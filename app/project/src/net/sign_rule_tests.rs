// Tests of `net::sign_rule_tests` that open a project file.

use super::*;
use crate::signing::{Hawk, Signing};
use webprobe_support::util;

fn sign_rule(name: &str, scheme: &Signing, tools: &[&str]) -> SessionRule {
    SessionRule {
        name: name.into(),
        action: SIGN_ACTION.into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
        sign: Some(scheme.clone()),
        ..SessionRule::new()
    }
}

fn hawk() -> Signing {
    Signing::Hawk(Hawk {
        id: "tester".into(),
        key: "hawk-key-of-the-test".into(),
        ..Hawk::default()
    })
}

/// A project with a signing rule is saved and opened again with the rule
/// as it was; a rule saved before signing existed opens as it did.
#[test]
fn a_signing_rule_is_saved_with_the_project_and_old_rules_still_open() {
    use crate::project::ProjectSessionRule;
    let rule = sign_rule("sign", &hawk(), &["Scanner", "Repeater"]);
    let dir = std::env::temp_dir().join(format!("webprobe-sign-{}", util::rnd_id(10)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("signed.webprobe");
    let data = crate::project::ProjectData {
        session_rules: vec![ProjectSessionRule::of(&rule)],
        ..Default::default()
    };
    crate::project::save(&path, &data).unwrap();
    let opened = crate::project::open(&path).unwrap();
    let back: Vec<SessionRule> = (opened.session_rules.iter())
        .map(ProjectSessionRule::to_rule)
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(back == vec![rule], "the rule came back changed");

    // A rule as a project from before has it: no `sign` at all.
    let old = serde_json::json!({
        "enabled": true, "name": "auth", "action": "set header",
        "match_text": "", "value": "X-Token: 1", "tools": ["Repeater"],
    });
    let old: ProjectSessionRule = serde_json::from_value(old).unwrap();
    assert!(old.sign.is_none());
    let loaded = old.to_rule();
    assert_eq!(
        (loaded.action.as_str(), loaded.value.as_str()),
        ("set header", "X-Token: 1")
    );
    assert!(loaded.sign.is_none());
    // And written again, it has no new key.
    let written = serde_json::to_value(ProjectSessionRule::of(&loaded)).unwrap();
    assert!(written.get("sign").is_none(), "{written}");
}
