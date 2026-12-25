// The test of core's BCheck library that runs a passive audit, and the
// helpers it uses.

use std::path::PathBuf;

use webprobe_core::bcheck_library::*;

const LEAK: &str = include_str!("../../engine/tests/fixtures/bchecks/passive.bcheck");

fn temp_dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "wp-bclib-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn issue_names(shared: &crate::net::Shared) -> Vec<String> {
    let mut e = crate::net::HistEntry {
        host: "lab.local".into(),
        path: "/".into(),
        ..Default::default()
    };
    e.req_raw = b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec().into();
    e.resp_raw = Some(
        b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nkey: AKIAIOSFODNN7EXAMPLE token=s3cr3t"
            .to_vec()
            .into(),
    );
    crate::scan::passive_check_for(shared, &e)
        .into_iter()
        .map(|i| i.name)
        .collect()
}

/// #1007 acceptance: import two BChecks, disable one, a scan runs only
/// the enabled one; both remain after a restart.
#[test]
fn a_scan_runs_only_the_enabled_library_checks() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let (src_dir, lib) = (temp_dir("src"), temp_dir("lib"));
    let second = LEAK
        .replace("Response-level (passive) check", "Token in response")
        .replace("AKIA[0-9A-Z]{16}", "token=[a-z0-9]+");
    std::fs::write(src_dir.join("a.bcheck"), LEAK).unwrap();
    std::fs::write(src_dir.join("b.bcheck"), &second).unwrap();
    let a = import(&lib, &src_dir.join("a.bcheck")).unwrap();
    let b = import(&lib, &src_dir.join("b.bcheck")).unwrap();
    assert_ne!(a, b);
    set_enabled(&lib, &b, false).unwrap();

    let shared = crate::net::Shared::in_memory();
    install(&shared, Some(&lib));
    let names = issue_names(&shared);
    assert!(
        names.iter().any(|n| n == "Response-level (passive) check"),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n == "Token in response"), "{names:?}");

    // A restart reads the same library: both checks, one switched off.
    let rows = list(&lib);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .map(|r| (r.name.as_str(), r.enabled))
            .collect::<Vec<_>>(),
        [
            ("Response-level (passive) check", true),
            ("Token in response", false)
        ]
    );
    assert_eq!(rows[0].tags, ["passive"]);
    let _ = (
        std::fs::remove_dir_all(src_dir),
        std::fs::remove_dir_all(lib),
    );
}
