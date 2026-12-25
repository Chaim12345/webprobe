// Tests of `scan::insertion::tests` that run real checks, and the helpers they use.

use crate::checks::*;
use crate::scan_config::ScanConfig;

#[test]
fn collaborator_slots_follow_the_scan_points() {
    crate::test_checks();
    // With URL parameters off, slot #k must name the scan's point k: the
    // dropped query parameter shifts every later point down by one.
    let req = b"GET /p?q=1 HTTP/1.1\r\nHost: h\r\n\r\n";
    let mut cfg = ScanConfig::default();
    cfg.disabled_insertion.insert("url".into());
    let pts = audit_points(&String::from_utf8_lossy(req), &cfg);
    assert_eq!(
        (pts[0].kind.clone(), pts[0].name.as_str()),
        (IpKind::ParamName(NameSite::Url), "")
    );
    let slots = crate::scan::slots_for(req, crate::scan::ScanSpeed::Normal, &cfg);
    assert!(
        !slots.iter().any(|s| s.starts_with("#0:")),
        "no out-of-band check runs on the name point: {slots:?}"
    );
    assert_eq!(pts[1].name, "Referer");
    assert!(slots.contains(&"#1:ext".to_string()), "{slots:?}");
}
