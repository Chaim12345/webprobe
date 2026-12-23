//! WebProbe sends an extension's bridge no message for a stage that has no
//! handler (MX-5). The tests that start a JVM are called from `ext_host.rs`,
//! where CI's corpus job looks for their names.

use super::*;
use std::time::{Duration, Instant};

const REQUEST: &[u8] = b"GET /a HTTP/1.1\r\nHost: qa.test\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// The four stages of a proxied exchange; the messages come out as they went
/// in.
fn exchange(exts: &[Arc<dyn ProxyHooks>], request: &[u8]) {
    let svc = HttpService::new("qa.test", 80, false);
    let (mut req, mut resp) = (request.to_vec(), RESPONSE.to_vec());
    let mut ann = Annotations {
        split_stages: true,
        ..Annotations::default()
    };
    assert!(run_request_hooks_annotated(
        exts, &svc, "GET", "/a", &mut req, &mut ann
    ));
    assert!(run_http_request_hooks(
        exts, "Proxy", &svc, &mut req, &mut ann
    ));
    assert!(run_http_response_hooks(
        exts, "Proxy", &svc, &req, &mut resp, &mut ann
    ));
    assert!(run_response_hooks_annotated(
        exts, &svc, "GET", "/a", &req, &mut resp, &mut ann
    ));
    assert_eq!((req.as_slice(), resp.as_slice()), (request, RESPONSE));
}

/// Messages sent to the bridge while `f` runs.
fn sent(sc: &JavaSidecar, f: impl FnOnce()) -> u64 {
    let before = sc.next_id.load(Ordering::SeqCst);
    f();
    sc.next_id.load(Ordering::SeqCst) - before
}

#[test]
fn a_stage_counts_as_wanted_until_the_bridge_says_it_has_no_handler() {
    let stages = [Some("proxy"), Some("http"), None];
    let wanted = |counts: HandlerCounts, kind: &str| stages.map(|s| counts.any(kind, s));
    let unknown = HandlerCounts::default();
    assert_eq!(wanted(unknown, "request"), [true; 3]);
    assert_eq!(wanted(unknown, "response"), [true; 3]);
    let told = |http: u64, request: u64, response: u64| {
        HandlerCounts::told(&serde_json::json!({
            "http": http, "proxyRequest": request, "proxyResponse": response,
        }))
    };
    assert_eq!(wanted(told(0, 0, 0), "request"), [false; 3]);
    assert_eq!(wanted(told(1, 0, 0), "response"), [false, true, true]);
    assert_eq!(wanted(told(0, 2, 0), "request"), [true, false, true]);
    assert_eq!(wanted(told(0, 2, 0), "response"), [false; 3]);
    assert_eq!(wanted(told(0, 0, 1), "response"), [true, false, true]);
    // A count that is missing is not zero.
    let half = HandlerCounts::told(&serde_json::json!({"http": 0}));
    assert_eq!(wanted(half, "request"), [true, false, true]);
}

/// An extension with no handler, with an HTTP handler, and with one at every
/// stage gets none, two and four messages for each exchange.
pub(super) fn stages_without_a_handler_cost_no_round_trip() {
    for (name, each) in [
        ("IdleBenchExtension", 0),
        ("DispatchBenchExtension", 2),
        ("TrafficBenchExtension", 4),
    ] {
        let Some(dir) = stage_extension(name) else {
            skip_without_java();
            return;
        };
        let sc = Arc::new(JavaSidecar::spawn(dir.to_str().unwrap()).expect("loads"));
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
        let messages = sent(&sc, || (0..5).for_each(|_| exchange(&exts, REQUEST)));
        assert_eq!(messages, 5 * each, "{name}");
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Handlers that come and go while exchanges are under way: one that is
/// registered when an exchange begins sees it, one that was removed does not
/// (the extension checks its own, 200 times each way).
pub(super) fn a_registered_handler_is_never_left_out() {
    let Some(dir) = stage_extension("HandlerCountExtension") else {
        skip_without_java();
        return;
    };
    let shared = crate::net::Shared::in_memory();
    let link = crate::ext_calls::host_link(&shared);
    let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
    let sc = Arc::new(sc);
    let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
    with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Launch::default(),
        });
    });
    exchange(
        &exts,
        b"GET /a HTTP/1.1\r\nHost: qa.test\r\nX-Go: 1\r\n\r\n",
    );
    let verdict = || {
        sc.errors()
            .into_iter()
            .find(|l| l.contains("handler count: "))
    };
    let until = Instant::now() + Duration::from_secs(120);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                while verdict().is_none() && Instant::now() < until {
                    exchange(&exts, REQUEST);
                }
            });
        }
    });
    let verdict = verdict().expect("the extension finished its rounds");
    assert!(verdict.contains("handler count: passed"), "{verdict}");
    // All are gone: nothing more is sent.
    assert_eq!(sent(&sc, || exchange(&exts, REQUEST)), 0);
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// A bridge that ended is noticed though it has no handler to ask.
pub(super) fn an_idle_bridge_that_ended_is_reported() {
    let Some(dir) = stage_extension("IdleBenchExtension") else {
        skip_without_java();
        return;
    };
    let sc = Arc::new(JavaSidecar::spawn(dir.to_str().unwrap()).expect("loads"));
    let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
    exchange(&exts, REQUEST);
    assert!(sc.healthy());
    if let Some(child) = sc.child.lock().as_mut() {
        child.kill().unwrap();
    }
    let until = Instant::now() + Duration::from_secs(20);
    while sc.healthy() {
        assert!(Instant::now() < until, "nobody noticed");
        exchange(&exts, REQUEST);
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = std::fs::remove_dir_all(dir);
}
