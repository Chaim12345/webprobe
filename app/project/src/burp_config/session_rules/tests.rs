// The test of `burp_config::session_rules::tests` that writes a project file.

use super::*;
use crate::net::{SessionRule, Shared};
use serde_json::json;

/// #2098: an "apply authentication" rule goes through a settings file
/// without its secrets, keeps them when the file comes back, and does not
/// hand them to a file that sends them elsewhere.
#[test]
fn an_authentication_rule_goes_through_a_file_without_its_secrets() {
    use crate::authn::Credential;
    const SECRET: &str = "secret-of-the-test";
    let shared = Shared::in_memory();
    let file = |token_url: &str, password: &str| {
        json!({"sessions": {"session_handling_rules": {"rules": [{
            "description": "log in", "enabled": true, "tools_scope": ["Scanner"],
            "url_scope": "all",
            "actions": [{"type": "authentication", "enabled": true, "label": "id server",
                "authentication_type": "oauth2_password", "token_url": token_url,
                "client_id": "app", "username": "ann", "password": password,
            }],
        }]}}})
    };
    let password = || match &shared.session.rules.lock()[..] {
        [
            SessionRule {
                auth: Some(auth), ..
            },
        ] => match &auth.method {
            Credential::OAuth2(c) => c.password.clone(),
            other => panic!("{other:?}"),
        },
        _ => panic!("not the one rule"),
    };
    let mut notes = Vec::new();
    let first = file("https://id.test/token", SECRET);
    assert_eq!(apply_session_rules(&first, &shared, &mut notes), Some(1));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(
        shared.session.rules.lock()[0].action,
        crate::net::AUTH_ACTION
    );
    assert_eq!(password(), SECRET);

    let mut exported = json!({});
    let rules = shared.session.rules.lock().clone();
    let said = add_session_rules(&mut exported, &[], &rules).join("\n");
    assert!(said.contains("secrets of its authentication are left out"));
    assert!(!exported.to_string().contains(SECRET), "{exported}");
    assert_eq!(apply_session_rules(&exported, &shared, &mut notes), Some(1));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(password(), SECRET, "the same rule keeps them");

    let elsewhere = file("https://evil.test/token", "");
    apply_session_rules(&elsewhere, &shared, &mut notes);
    assert!(notes.join("\n").contains("secrets were not kept"));
    assert_eq!(password(), "");

    // The project file has the whole rule, and one from before opens.
    let rule = &rules[0];
    let saved = serde_json::to_value(crate::project::ProjectSessionRule::of(rule)).unwrap();
    let read: crate::project::ProjectSessionRule = serde_json::from_value(saved.clone()).unwrap();
    assert!(read.to_rule() == *rule);
    let mut before = saved;
    before.as_object_mut().unwrap().remove("auth");
    let read: crate::project::ProjectSessionRule = serde_json::from_value(before).unwrap();
    assert!(read.auth.is_none());

    let broken = json!({"sessions": {"session_handling_rules": {"rules": [{
        "description": "b", "url_scope": "all", "tools_scope": ["Scanner"], "actions": [{"type": "authentication",
        "authentication_type": "kerberos", "password": SECRET}]}]}}});
    notes.clear();
    apply_session_rules(&broken, &shared, &mut notes);
    let said = notes.join("\n");
    assert!(
        said.contains("could not be read") && !said.contains(SECRET),
        "{said}"
    );
}
