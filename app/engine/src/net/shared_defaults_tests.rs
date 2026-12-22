//! The initial values of `Shared`, pinned. The field groups (`Shared.ws`,
//! `.listen`, `.conn`, ...) were split out of one constructor; a wrong default
//! compiles cleanly and would only show up as odd behaviour at startup.

use super::*;

#[test]
fn a_fresh_shared_starts_with_the_documented_defaults() {
    let shared = Shared::in_memory();
    let o = Ordering::SeqCst;
    // Proxy listener: 8080, HTTP/2 on for HTTPS clients, nothing running.
    assert_eq!(shared.listen.proxy_port.load(o), 8080);
    assert!(shared.listen.http2.load(o));
    assert!(shared.conn.http2.load(o), "Burp's HTTP/2 default is on");
    assert!(!shared.listen.running.load(o) && !shared.listen.restart.load(o));
    assert_eq!(shared.listen.generation.load(o), 0);
    assert!(shared.listen.all.lock().is_empty() && shared.listen.redirects.lock().is_empty());
    // Connections: no keep-alive, nothing open or pooled yet.
    assert!(!crate::scan_config::keep_alive(&shared));
    assert_eq!(shared.conn.active.load(o), 0);
    assert_eq!(shared.conn.opened.load(o), 0);
    assert_eq!(shared.conn.pool_hits.load(o), 0);
    assert_eq!(
        shared.conn.h2c_upgrade.load(o),
        std::env::var("WEBPROBE_H2C").is_ok_and(|v| v == "1")
    );
    // Interception is off at startup (Burp's default).
    assert!(!shared.intercept.on.load(o));
    assert!(shared.intercept.queue.lock().is_empty());
    assert_eq!(shared.intercept.next_id.load(o), 1);
    // WebSockets: both directions intercepted (when Intercept is on), the
    // Sec-WebSocket-Extensions header stripped, the in-scope-only switches off.
    assert!(shared.ws.intercept_client.load(o) && shared.ws.intercept_server.load(o));
    assert!(shared.ws.strip_extensions.load(o));
    assert!(!shared.ws.intercept_in_scope.load(o) && !shared.ws.rules_in_scope_only.load(o));
    assert_eq!(shared.ws.next_id.load(o), 1);
    assert_eq!(shared.ws.next_socket.load(o), 1);
    // Every id counter starts at 1.
    assert_eq!(shared.ids.next_id.load(o), 1);
    assert_eq!(shared.ids.next_issue.load(o), 1);
    assert_eq!(shared.ids.next_crawl.load(o), 1);
    assert_eq!(shared.ids.next_task.load(o), 1);
    // Scanner: enabled, normal speed and accuracy, no extra checks.
    assert!(shared.scan_cfg.enabled.load(o));
    assert_eq!(shared.scan_cfg.speed.load(o), 1);
    assert_eq!(shared.scan_cfg.accuracy.load(o), 1);
    assert!(!shared.scan_cfg.extra_checks.load(o));
    assert!(shared.scan_cfg.locations.lock().is_empty());
    // Crawl capture is on; nothing captured; no wake-up installed.
    assert!(shared.crawl.capture.load(o));
    assert!(shared.crawl.links.lock().is_empty());
    assert!(shared.wakeup.waker.lock().is_none() && shared.wakeup.last_ms.lock().is_none());
    assert_eq!(shared.wakeup.coalesced.load(o), 0);
    // Session handling starts empty.
    assert!(shared.session.rules.lock().is_empty() && shared.session.macros.lock().is_empty());
    // Upstream: no rules, no bypass hosts, no client certificates.
    assert!(shared.egress.rules.lock().is_empty());
    assert!(shared.egress.tls_bypass.lock().is_empty());
    assert!(shared.egress.client_certs.lock().is_empty());
}

/// The WebSockets history table hides handshake rows. A connection id and
/// those two rows used to take 1, 2 and 3, so the first visible message was 4.
#[test]
fn the_first_websocket_message_is_numbered_one() {
    let shared = Shared::in_memory();
    let socket = shared.ws.next_socket.fetch_add(1, Ordering::SeqCst);
    push_ws_handshake(
        &shared,
        socket,
        "chat.test",
        "request",
        b"GET /chat HTTP/1.1\r\n\r\n",
    );
    push_ws_handshake(
        &shared,
        socket,
        "chat.test",
        "response",
        b"HTTP/1.1 101\r\n\r\n",
    );
    let id = push_ws_in(
        &shared,
        socket,
        "chat.test",
        "client -> server",
        "text",
        b"hi",
    );
    assert_eq!(id, 1);
    let shown: Vec<u64> = shared.ws.history.with_rows(|rows| {
        rows.iter()
            .filter(|e| e.direction != "handshake")
            .map(|e| e.id)
            .collect()
    });
    assert_eq!(shown, vec![1]);
}
