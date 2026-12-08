//! The WebSocket subsystem's state, owned as one value of `Shared` (the
//! pattern of `ProxyHistory` and `ScanRun`).

use super::*;

pub struct WsState {
    /// Captured WebSocket handshakes and frames.
    pub history: webprobe_session::ws_history::WsHistory,
    /// WebSocket match and replace rules (Proxy settings) and their "Only
    /// apply to in-scope items" (proxy.ws_match_replace_disable_out_of_scope).
    pub rules: Mutex<webprobe_session::ws_rules::CompiledWsRules>,
    pub rules_in_scope_only: AtomicBool,
    /// proxy.intercept_web_sockets_messages.intercept_in_scope_only (off).
    pub intercept_in_scope: AtomicBool,
    /// proxy.miscellaneous.strip_sec_websocket_extensions_headers_in_incoming_requests (on).
    pub strip_extensions: AtomicBool,
    /// Live proxied WebSockets by connection id (WebSocket Repeater attaches).
    pub live: Mutex<HashMap<u64, LiveWs>>,
    /// The TLS flag and port of connections that have closed, by connection
    /// id, so a history row of a closed socket still names its real target in
    /// menus and sends (#998). Bounded: the oldest ids go first.
    pub closed: Mutex<std::collections::BTreeMap<u64, (bool, u16)>>,
    /// WebSocket message interception per direction. Burp's
    /// proxy.intercept_web_sockets_messages defaults both to true; messages
    /// are only held while Intercept is on (ProjectDefaults.json).
    pub intercept_client: AtomicBool,
    pub intercept_server: AtomicBool,
    /// WebSockets history ids whose payload was edited before forwarding
    /// (Burp's "Edited" column).
    pub edited: Mutex<std::collections::HashSet<u64>>,
    /// WebSockets history numbers. Only rows the history table shows take one
    /// (a handshake is stored for the URL and is not numbered).
    pub next_id: AtomicU64,
    /// Connection ids and WebSocket Repeater session ids. Separate from
    /// `next_id` so opening a socket does not skip history numbers.
    pub next_socket: AtomicU64,
}

impl Default for WsState {
    fn default() -> Self {
        WsState {
            history: webprobe_session::ws_history::WsHistory::new(),
            rules: Mutex::new(webprobe_session::ws_rules::CompiledWsRules::default()),
            rules_in_scope_only: AtomicBool::new(false),
            intercept_in_scope: AtomicBool::new(false),
            strip_extensions: AtomicBool::new(true),
            live: Mutex::new(HashMap::new()),
            closed: Mutex::new(std::collections::BTreeMap::new()),
            intercept_client: AtomicBool::new(true),
            intercept_server: AtomicBool::new(true),
            edited: Mutex::new(std::collections::HashSet::new()),
            next_id: AtomicU64::new(1),
            next_socket: AtomicU64::new(1),
        }
    }
}

/// How many closed connections keep their TLS flag and port.
const CLOSED_KEPT: usize = 4096;

impl WsState {
    /// A connection ended: keep what a history row of it needs later.
    pub fn remember_closed(&self, socket: u64, tls: bool, port: u16) {
        let mut closed = self.closed.lock();
        closed.insert(socket, (tls, port));
        while closed.len() > CLOSED_KEPT {
            closed.pop_first();
        }
    }

    /// The TLS flag and port of a connection, live or closed.
    pub fn service_of(&self, socket: u64) -> Option<(bool, u16)> {
        if let Some(l) = self.live.lock().get(&socket) {
            return Some((l.tls, l.port));
        }
        self.closed.lock().get(&socket).copied()
    }
}

#[cfg(test)]
mod closed_tests {
    use super::*;

    #[test]
    fn a_closed_connection_keeps_its_tls_flag_and_port_within_a_bound() {
        let ws = WsState::default();
        assert_eq!(ws.service_of(7), None);
        ws.remember_closed(7, true, 8443);
        assert_eq!(ws.service_of(7), Some((true, 8443)));
        for s in 100..100 + CLOSED_KEPT as u64 + 10 {
            ws.remember_closed(s, false, 80);
        }
        assert_eq!(ws.closed.lock().len(), CLOSED_KEPT);
        assert_eq!(ws.service_of(7), None, "the oldest is dropped first");
        assert_eq!(
            ws.service_of(100 + CLOSED_KEPT as u64 + 9),
            Some((false, 80))
        );
    }
}
