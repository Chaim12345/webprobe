// Tests of `scan::manual_issue_tests` that open a project file.

use super::*;

/// #1232: a manual issue survives a project save and reload (JSON, as the
/// project file stores it) with its type, fields and evidence, and evidence
/// added after the reload is kept by the next save.
#[test]
fn a_manual_issue_survives_a_project_reload_and_takes_more_evidence() {
    let req = b"GET /admin HTTP/1.1\r\nHost: x.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\n\r\nadmin panel";
    let mut f = ManualIssueForm::for_message("x.test", 443, true, req);
    f.name = "Admin panel without login".into();
    f.severity = "High".into();
    let issue = mk_manual_issue(&f, req, Some(resp)).unwrap();
    let saved = serde_json::to_string(&crate::project::ProjectIssue::from_issue(&issue)).unwrap();
    let mut loaded = serde_json::from_str::<crate::project::ProjectIssue>(&saved)
        .unwrap()
        .to_issue();
    assert!(is_manual_issue(&loaded));
    assert_eq!(loaded.name, "Admin panel without login");
    assert_eq!(
        (loaded.sev.as_str(), loaded.host.as_str()),
        ("high", "x.test")
    );
    assert_eq!(loaded.evidence, issue.evidence);
    let req2 = b"GET /admin/users HTTP/1.1\r\nHost: x.test\r\n\r\n";
    assert!(add_manual_evidence(&mut loaded, req2, Some(resp)));
    let again = serde_json::to_string(&crate::project::ProjectIssue::from_issue(&loaded)).unwrap();
    let reloaded = serde_json::from_str::<crate::project::ProjectIssue>(&again)
        .unwrap()
        .to_issue();
    assert_eq!(reloaded.evidence.len(), 2);
    assert_eq!(&reloaded.evidence[1].request[..], req2);
}
