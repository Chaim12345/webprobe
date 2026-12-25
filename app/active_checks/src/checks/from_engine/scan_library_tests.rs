// Tests of `scan_library::tests` that run real checks, and the helpers they use.

use serde_json::Value;
use webprobe_engine_base::scan_library::*;

fn cfg(name: &str, json: &str) -> LibraryConfig {
    parse_config(name, json.as_bytes(), false).unwrap()
}

/// "Audit checks - all except time-based detection methods": the time
/// method is off for SQL, OS command and PHP code injection. The
/// time-based checks then do not run for them; the others do.
#[test]
fn detection_methods_turned_off_are_applied() {
    crate::test_checks();
    crate::scan::register_type_checks();
    let text = r#"{"scanner":{"issues_reported":{"select_individual_issues":true,"selected_issues":[
        {"type_index":"0x00100200","enabled":true,"detection_methods":[{"name":"Error messages","enabled":true},{"name":"Time delays","enabled":false}]},
        {"type_index":"0x00100100","enabled":true,"detection_methods":[{"name":"Time delays","enabled":false},{"name":"Burp Collaborator","enabled":true}]},
        {"type_index":"0x00100c00","enabled":true,"detection_methods":[{"name":"Time delays","enabled":false}]},
        {"type_index":"0x00101000","enabled":true,"detection_methods":[]}
    ]}}}"#;
    let c = cfg("nt", text);
    assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
    let tree: Value = serde_json::from_str(text).unwrap();
    let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
    assert!(!got.method_allowed("SQL injection", "Time delays"));
    assert!(got.method_allowed("SQL injection", "Error messages"));
    assert!(!got.method_allowed("OS command injection", "Time delays"));
    assert!(!got.method_allowed("PHP code injection", "Time delays"));
    assert!(got.method_allowed("Unidentified code injection", "Time delays"));
    // Written back with the methods that are off.
    let back = crate::scan_config::config_to_tree(&got, 1, 1);
    let again = tree_to_config(&back, &crate::scan_config::ScanConfig::default()).config;
    assert_eq!(again.issues, got.issues);
    // A method with no check of its own is listed.
    let other = cfg(
        "o",
        r#"{"scanner":{"issues_reported":{"select_individual_issues":true,"selected_issues":[{"type_index":"0x00100200","enabled":true,"detection_methods":[{"name":"Oracle specific","enabled":false}]}]}}}"#,
    );
    let na = not_applied(&[&other]);
    assert!(
        na.iter().any(|l| l.contains("\"Oracle specific\"")),
        "{na:?}"
    );
}
