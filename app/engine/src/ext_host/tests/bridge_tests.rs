//! The way of a message to the extension's handlers (MX-5): its order, and
//! what happens around the shutdown. Called from `ext_host.rs`, where CI's
//! corpus job looks for the names.

use super::*;
use std::time::{Duration, Instant};

fn request(id: u64, header: &str) -> serde_json::Value {
    let raw = format!("GET /a HTTP/1.1\r\nHost: qa.test\r\n{header}\r\n\r\n");
    serde_json::json!({
        "type": "request", "id": id, "stage": "http", "tool": "Proxy",
        "raw": webprobe_support::util::b64_encode(raw.as_bytes()),
        "host": "qa.test", "port": 80, "secure": false, "notes": "", "highlight": null,
    })
}

fn load(shared: &Arc<crate::net::Shared>) -> Option<(JavaSidecar, std::path::PathBuf)> {
    let Some(dir) = stage_extension("LaneOrderExtension") else {
        skip_without_java();
        return None;
    };
    let link = crate::ext_calls::host_link(shared);
    let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
    Some((sc, dir))
}

/// Four hundred requests written without waiting for one, with messages for
/// the bridge's main loop between them.
pub(super) fn messages_of_a_lane_keep_their_order() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    for n in 0..400u64 {
        if n % 7 == 3 {
            sc.tell(r#"{"type":"persist-snapshot"}"#.into());
        }
        sc.tell(request(100_000 + n, &format!("X-N: {n}")).to_string());
    }
    let end = sc.exchange(request(200_000, "X-End: 1"), HOOK_TIMEOUT);
    let end = end.expect("the bridge answers");
    assert_eq!(end["notes"], "400 seen, wrong:");
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// Messages still on their way when the bridge shuts down are not handled,
/// and an unloading handler still gets answers from WebProbe.
pub(super) fn a_message_after_the_shutdown_does_not_cut_the_bridge_off() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    // The lane exists before the shutdown.
    let first = sc.exchange(request(1_000, "X-N: 0"), HOOK_TIMEOUT);
    first.expect("the bridge answers");
    sc.tell(r#"{"type":"shutdown"}"#.into());
    for n in 0..50 {
        sc.tell(request(2_000 + n, "X-Late: 1").to_string());
        std::thread::sleep(Duration::from_millis(2));
    }
    let until = Instant::now() + Duration::from_secs(20);
    let said = loop {
        let log = sc.errors();
        if let Some(line) = log.iter().find(|l| l.contains("unloading handler: ")) {
            break line.clone();
        }
        assert!(Instant::now() < until, "no word from the handler: {log:#?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(said.contains("answered"), "{said}");
    let _ = std::fs::remove_dir_all(dir);
}
