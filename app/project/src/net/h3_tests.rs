// The test of `net::h3_tests` that writes a project file.

/// The switch is saved in the project only when on, and read back.
#[test]
fn the_http3_switch_round_trips_through_the_project_file() {
    let off = crate::project::ProjectProxy::default();
    assert!(!off.http3);
    let json = serde_json::to_string(&off).unwrap();
    assert!(!json.contains("http3"), "off is not written: {json}");
    let on = crate::project::ProjectProxy { http3: true, ..off };
    let json = serde_json::to_string(&on).unwrap();
    let back: crate::project::ProjectProxy = serde_json::from_str(&json).unwrap();
    assert!(back.http3);
}
