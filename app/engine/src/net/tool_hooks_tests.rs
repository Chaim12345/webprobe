//! Extension HTTP handlers on tool traffic (`tool_hooks`): which sends they
//! see, under which tool name, and what a spoof does.

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex as StdMutex;

/// Records what its HTTP handler saw; spoofs /spoof, drops /drop, and tags
/// every response it is shown.
#[derive(Default)]
struct Recorder {
    seen: StdMutex<Vec<String>>,
}

impl crate::ext_host::ProxyHooks for Recorder {
    fn extension_name(&self) -> &str {
        "Tool hook recorder"
    }
    fn handle_request_received(
        &self,
        _: &crate::ext_host::HttpService,
        _: &str,
        _: &str,
        _: &mut Vec<u8>,
    ) -> crate::ext_host::ProxyAction {
        crate::ext_host::ProxyAction::Continue
    }
    fn handle_http_request(
        &self,
        tool: &str,
        _svc: &crate::ext_host::HttpService,
        req: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> crate::ext_host::ProxyAction {
        let path = String::from_utf8_lossy(req)
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_string();
        self.seen.lock().unwrap().push(format!("req {tool} {path}"));
        if path == "/spoof" {
            ann.spoofed_response =
                Some(b"HTTP/1.1 299 Spoofed\r\nContent-Length: 4\r\n\r\nfake".to_vec());
            return crate::ext_host::ProxyAction::Drop;
        }
        if path == "/drop" {
            return crate::ext_host::ProxyAction::Drop;
        }
        crate::ext_host::ProxyAction::Continue
    }
    fn handle_http_response(
        &self,
        tool: &str,
        _svc: &crate::ext_host::HttpService,
        _req: &[u8],
        resp: &mut Vec<u8>,
        _ann: &mut webprobe_support::ext::Annotations,
    ) -> crate::ext_host::ProxyAction {
        self.seen.lock().unwrap().push(format!("resp {tool}"));
        let at = resp.windows(2).position(|w| w == b"\r\n").unwrap_or(0) + 2;
        resp.splice(at..at, b"X-Hooked: 1\r\n".iter().copied());
        crate::ext_host::ProxyAction::Continue
    }
}

fn loaded(hooks: Arc<dyn webprobe_support::ext::ProxyHooks>) -> crate::ext_host::LoadedExtension {
    crate::ext_host::LoadedExtension {
        enabled: true,
        hooks,
        source: None,
        launch: Default::default(),
    }
}

fn shared_with(rec: &Arc<Recorder>) -> Arc<Shared> {
    let shared = Shared::in_memory();
    let hooks: Arc<dyn webprobe_support::ext::ProxyHooks> = rec.clone();
    crate::ext_host::with_host(&shared, |host| {
        host.extensions.push(loaded(hooks));
    });
    shared
}

/// A loopback origin that answers every request with 200 and counts them.
fn origin() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            counted.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, hits)
}

fn get(path: &str, port: u16) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes()
}

#[test]
fn tool_sends_reach_http_handlers_under_their_tool_name() {
    let rec = Arc::new(Recorder::default());
    let shared = shared_with(&rec);
    let (port, hits) = origin();
    for tool in ["Intruder", "Scanner", "Sequencer", "Target"] {
        let _t = tool_scope(tool);
        let up = send_raw(&shared, "127.0.0.1", port, &get("/a", port));
        let resp = up.resp.expect("a response");
        assert!(
            String::from_utf8_lossy(&resp).contains("X-Hooked: 1"),
            "{tool}: the response handler did not run"
        );
    }
    let seen = rec.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            "req Intruder /a",
            "resp Intruder",
            "req Scanner /a",
            "resp Scanner",
            "req Sequencer /a",
            "resp Sequencer",
            "req Target /a",
            "resp Target"
        ]
    );
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[test]
fn an_extension_send_reaches_http_handlers_as_the_extensions_tool() {
    let rec = Arc::new(Recorder::default());
    let shared = shared_with(&rec);
    let (port, _) = origin();
    let ctx = SendContext {
        extension_send: true,
        ..SendContext::capture()
    };
    let up = send_raw_with(&shared, &ctx, "127.0.0.1", port, &get("/e", port), None);
    assert!(up.resp.is_some());
    assert_eq!(
        rec.seen.lock().unwrap().clone(),
        ["req Extensions /e", "resp Extensions"]
    );
}

#[test]
fn proxy_session_and_untagged_sends_do_not_run_tool_handlers_here() {
    let rec = Arc::new(Recorder::default());
    let shared = shared_with(&rec);
    let (port, _) = origin();
    // No tool: the proxy's own upstream send (its handlers ran at the listener).
    assert!(
        send_raw(&shared, "127.0.0.1", port, &get("/p", port))
            .resp
            .is_some()
    );
    {
        let _t = tool_scope("Proxy");
        assert!(
            send_raw(&shared, "127.0.0.1", port, &get("/p", port))
                .resp
                .is_some()
        );
    }
    {
        let _t = tool_scope("Session");
        assert!(
            send_raw(&shared, "127.0.0.1", port, &get("/m", port))
                .resp
                .is_some()
        );
    }
    assert!(
        rec.seen.lock().unwrap().is_empty(),
        "{:?}",
        rec.seen.lock().unwrap()
    );
}

#[test]
fn a_spoof_answers_the_tool_without_sending_and_without_response_handlers() {
    let rec = Arc::new(Recorder::default());
    let shared = shared_with(&rec);
    let (port, hits) = origin();
    let _t = tool_scope("Intruder");
    let up = send_raw(&shared, "127.0.0.1", port, &get("/spoof", port));
    assert_eq!(
        up.resp.as_deref(),
        Some(&b"HTTP/1.1 299 Spoofed\r\nContent-Length: 4\r\n\r\nfake"[..])
    );
    assert!(up.error.is_none());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the spoofed request went out"
    );
    assert_eq!(rec.seen.lock().unwrap().clone(), ["req Intruder /spoof"]);
}

#[test]
fn a_drop_ends_the_tool_send_with_an_error() {
    let rec = Arc::new(Recorder::default());
    let shared = shared_with(&rec);
    let (port, hits) = origin();
    let _t = tool_scope("Scanner");
    let up = send_raw(&shared, "127.0.0.1", port, &get("/drop", port));
    assert!(up.resp.is_none());
    assert_eq!(up.error.as_deref(), Some("request dropped by extension"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_spoof_stops_the_handler_chain() {
    let first = Arc::new(Recorder::default());
    let second = Arc::new(Recorder::default());
    let shared = Shared::in_memory();
    let a: Arc<dyn webprobe_support::ext::ProxyHooks> = first.clone();
    let b: Arc<dyn webprobe_support::ext::ProxyHooks> = second.clone();
    crate::ext_host::with_host(&shared, |host| {
        host.extensions.push(loaded(a));
        host.extensions.push(loaded(b));
    });
    let (port, _) = origin();
    let _t = tool_scope("Intruder");
    let up = send_raw(&shared, "127.0.0.1", port, &get("/spoof", port));
    assert!(up.resp.is_some());
    assert_eq!(first.seen.lock().unwrap().clone(), ["req Intruder /spoof"]);
    assert!(
        second.seen.lock().unwrap().is_empty(),
        "a later handler saw a spoofed request"
    );
}
