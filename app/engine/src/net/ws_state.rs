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
    /// menus and sends (#998). Bounded: the connection that closed longest
    /// ago goes first.
    pub closed: Mutex<ClosedServices>,
    /// The port of the proxy listener each connection came in on, by
    /// connection id (#2366). Bounded: the oldest connection goes first.
    listeners: Mutex<std::collections::BTreeMap<u64, u16>>,
    /// WebSocket message interception per direction. Burp's
    /// proxy.intercept_web_sockets_messages defaults both to true; messages
    /// are only held while Intercept is on (ProjectDefaults.json).
    pub intercept_client: AtomicBool,
    pub intercept_server: AtomicBool,
    /// WebSockets history ids whose payload was edited before forwarding
    /// (Burp's "Edited" column).
    pub edited: Mutex<std::collections::HashSet<u64>>,
    /// Notes and highlight a proxy WebSocket handler gave a message, by
    /// history id (Montoya `ProxyWebSocketMessage.annotations()`).
    pub annotations: Mutex<HashMap<u64, webprobe_support::ext::Annotations>>,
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
            closed: Mutex::new(ClosedServices::default()),
            listeners: Mutex::new(std::collections::BTreeMap::new()),
            intercept_client: AtomicBool::new(true),
            intercept_server: AtomicBool::new(true),
            edited: Mutex::new(std::collections::HashSet::new()),
            annotations: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            next_socket: AtomicU64::new(1),
        }
    }
}

/// How many closed connections keep their TLS flag and port.
const CLOSED_KEPT: usize = 4096;

/// How many bytes of closed connections' upgrade requests are kept in all.
/// Over it, the upgrade requests of the connections that closed longest ago
/// go first; their TLS flag and port stay.
const CLOSED_UPGRADE_BYTES: usize = 8 << 20;

/// The TLS flag, port and upgrade request of closed connections, in the
/// order they closed.
#[derive(Default)]
pub struct ClosedServices {
    by_socket: HashMap<u64, (bool, u16)>,
    /// #650 item 6: the upgrade request as sent upstream, so a history row
    /// whose handshake row was evicted still names it in a menu.
    upgrades: HashMap<u64, Vec<u8>>,
    upgrade_bytes: usize,
    order: std::collections::VecDeque<u64>,
}

impl ClosedServices {
    pub fn insert(&mut self, socket: u64, tls: bool, port: u16) {
        self.insert_with_upgrade(socket, tls, port, None);
    }

    fn insert_with_upgrade(&mut self, socket: u64, tls: bool, port: u16, upgrade: Option<Vec<u8>>) {
        if self.by_socket.insert(socket, (tls, port)).is_none() {
            self.order.push_back(socket);
        }
        if let Some(upgrade) = upgrade.filter(|u| !u.is_empty() && u.len() <= CLOSED_UPGRADE_BYTES)
        {
            self.upgrade_bytes += upgrade.len();
            if let Some(old) = self.upgrades.insert(socket, upgrade) {
                self.upgrade_bytes -= old.len();
            }
        }
        while self.by_socket.len() > CLOSED_KEPT {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.by_socket.remove(&oldest);
            if let Some(old) = self.upgrades.remove(&oldest) {
                self.upgrade_bytes -= old.len();
            }
        }
        let mut i = 0;
        while self.upgrade_bytes > CLOSED_UPGRADE_BYTES && i < self.order.len() {
            if let Some(old) = self.upgrades.remove(&self.order[i]) {
                self.upgrade_bytes -= old.len();
            }
            i += 1;
        }
    }

    fn upgrade(&self, socket: u64) -> Option<Vec<u8>> {
        self.upgrades.get(&socket).cloned()
    }

    fn get(&self, socket: u64) -> Option<(bool, u16)> {
        self.by_socket.get(&socket).copied()
    }

    pub fn len(&self) -> usize {
        self.by_socket.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_socket.is_empty()
    }

    fn clear(&mut self) {
        self.by_socket.clear();
        self.upgrades.clear();
        self.upgrade_bytes = 0;
        self.order.clear();
    }
}

impl WsState {
    /// Connection `socket` came in on the proxy listener on port `listener`.
    pub fn came_in(&self, socket: u64, listener: u16) {
        let mut listeners = self.listeners.lock();
        listeners.insert(socket, listener);
        while listeners.len() > CLOSED_KEPT * 2 {
            listeners.pop_first();
        }
    }

    /// The proxy listener's port a connection came in on, when it is known.
    pub fn listener_of(&self, socket: u64) -> Option<u16> {
        self.listeners.lock().get(&socket).copied()
    }

    /// [`Self::listener_of`] every connection known.
    pub fn known_listeners(&self) -> std::collections::BTreeMap<u64, u16> {
        self.listeners.lock().clone()
    }

    /// A connection ended: keep what a history row of it needs later. The
    /// record is made while the connection is still in `live`, and only then
    /// is it removed, so a lookup that runs during teardown finds it in one
    /// place or the other and never falls back to a guess.
    pub fn connection_ended(&self, socket: u64) {
        if let Some(l) = self.live.lock().get(&socket) {
            self.closed.lock().insert_with_upgrade(
                socket,
                l.tls,
                l.port,
                Some(l.handshake.clone()),
            );
        }
        self.live.lock().remove(&socket);
    }

    /// The upgrade request of a connection as sent upstream, live or closed
    /// (#650 item 6), for a history row whose handshake row is gone.
    pub fn upgrade_of(&self, socket: u64) -> Option<Vec<u8>> {
        if let Some(l) = self.live.lock().get(&socket) {
            return (!l.handshake.is_empty()).then(|| l.handshake.clone());
        }
        self.closed.lock().upgrade(socket)
    }

    /// Record a closed connection's service directly (what `connection_ended`
    /// does for a live one).
    pub fn remember_closed(&self, socket: u64, tls: bool, port: u16) {
        self.closed.lock().insert(socket, tls, port);
    }

    /// The history rows are replaced (a project is opened or imported):
    /// connection ids of the old rows mean nothing for the new ones, so the
    /// closed-connection records go too.
    ///
    /// The loaded rows' connection ids came from another session, so they
    /// are moved into a block of ids no connection of this session has had
    /// or will be given (#1083). Rows of one connection stay together, the
    /// saved order of the ids is kept, and a row without a connection (0)
    /// keeps 0. Without this, a socket that was
    /// open when the project was opened, or one opened since, could share an
    /// id with a loaded row and lend it its TLS flag and port.
    pub fn replace_history(&self, rows: Vec<webprobe_session::ws_history::WsEntry>) {
        self.replace_history_with(rows, &[]);
    }

    /// [`WsState::replace_history`] with the TLS flag and port of the saved
    /// connections, `(saved socket, tls, port)`, kept under their new ids so
    /// the rows of a reopened project keep their service (#650 item 6).
    /// Returns the new id of each saved one.
    pub fn replace_history_with(
        &self,
        mut rows: Vec<webprobe_session::ws_history::WsEntry>,
        services: &[(u64, bool, u16)],
    ) -> HashMap<u64, u64> {
        // Distinct saved ids, in order, renumbered densely: the block reserved
        // is as long as the number of connections, not the largest saved id,
        // so a file with a huge id cannot make the counter wrap.
        let mut saved: Vec<u64> = rows.iter().map(|r| r.socket).filter(|&s| s != 0).collect();
        saved.sort_unstable();
        saved.dedup();
        let mut renamed = HashMap::new();
        if !saved.is_empty() {
            let base = self
                .next_socket
                .fetch_add(saved.len() as u64, Ordering::SeqCst);
            for r in rows.iter_mut().filter(|r| r.socket != 0) {
                if let Ok(rank) = saved.binary_search(&r.socket) {
                    r.socket = base + rank as u64;
                }
            }
            renamed.extend(
                saved
                    .iter()
                    .enumerate()
                    .map(|(rank, &old)| (old, base + rank as u64)),
            );
        }
        let mut closed = self.closed.lock();
        closed.clear();
        for &(old, tls, port) in services {
            if let Some(&socket) = renamed.get(&old) {
                closed.insert(socket, tls, port);
            }
        }
        drop(closed);
        // They were of the messages of another project.
        self.annotations.lock().clear();
        self.edited.lock().clear();
        self.history.set_all(rows);
        renamed
    }

    /// The notes and highlight of a message; empty ones when it has none.
    pub fn annotation(&self, id: u64) -> webprobe_support::ext::Annotations {
        self.annotations
            .lock()
            .get(&id)
            .cloned()
            .unwrap_or_default()
    }

    /// Change the notes or the highlight of a message.
    pub fn annotate(&self, id: u64, change: impl FnOnce(&mut webprobe_support::ext::Annotations)) {
        change(self.annotations.lock().entry(id).or_default());
    }

    /// Clear the history. The upgrade requests of the connections that are
    /// open stay: they give the messages still to come their URL.
    pub fn clear_history(&self) {
        let open: Vec<u64> = self.live.lock().keys().copied().collect();
        let kept = (self.history)
            .select(|e| e.direction == "handshake" && open.contains(&e.socket))
            .iter()
            .map(|e| (**e).clone())
            .collect();
        self.history.set_all(kept);
        self.annotations.lock().clear();
        self.edited.lock().clear();
    }

    /// The TLS flag and port of every connection known, live or closed, taken
    /// at once so a caller can look rows up without holding these locks.
    pub fn known_services(&self) -> HashMap<u64, (bool, u16)> {
        let mut all = self.closed.lock().by_socket.clone();
        for (socket, l) in self.live.lock().iter() {
            all.insert(*socket, (l.tls, l.port));
        }
        all
    }

    /// The TLS flag and port of a connection, live or closed.
    pub fn service_of(&self, socket: u64) -> Option<(bool, u16)> {
        if let Some(l) = self.live.lock().get(&socket) {
            return Some((l.tls, l.port));
        }
        self.closed.lock().get(socket)
    }
}

#[cfg(test)]
mod closed_tests {
    use super::*;

    /// Clear history leaves what an open connection's next messages need.
    #[test]
    fn a_cleared_history_keeps_the_upgrade_of_an_open_connection() {
        let ws = WsState::default();
        let (inject, _) = std::sync::mpsc::channel();
        ws.live.lock().insert(
            7,
            LiveWs {
                host: "a.test".into(),
                port: 80,
                tls: false,
                handshake: Vec::new(),
                ext_inject: inject.clone(),
                inject,
            },
        );
        for (id, socket, direction) in [
            (1, 7, "handshake"),
            (2, 8, "handshake"),
            (3, 7, "client -> server"),
        ] {
            ws.history.push(webprobe_session::ws_history::WsEntry {
                id,
                direction: direction.into(),
                ..row(socket)
            });
        }
        ws.annotate(3, |a| a.notes = "seen".into());
        ws.clear_history();
        let left: Vec<u64> = ws.history.every_row().iter().map(|e| e.id).collect();
        assert_eq!(left, [1]);
        assert!(ws.annotation(3).notes.is_empty());
    }

    /// #650 item 6: a closed connection keeps its upgrade request within a
    /// byte budget; over it, the oldest go first and the TLS flag and port
    /// stay.
    #[test]
    fn a_closed_connection_keeps_its_upgrade_request_within_a_byte_budget() {
        let ws = WsState::default();
        let mut closed = ws.closed.lock();
        closed.insert_with_upgrade(1, false, 80, Some(b"GET /a HTTP/1.1\r\n\r\n".to_vec()));
        assert_eq!(
            closed.upgrade(1).as_deref(),
            Some(&b"GET /a HTTP/1.1\r\n\r\n"[..])
        );
        let big = vec![b'x'; CLOSED_UPGRADE_BYTES / 2 + 1];
        closed.insert_with_upgrade(2, true, 443, Some(big.clone()));
        closed.insert_with_upgrade(3, false, 8080, Some(big));
        assert!(closed.upgrade_bytes <= CLOSED_UPGRADE_BYTES);
        assert_eq!(closed.upgrade(1), None, "the oldest upgrade goes first");
        assert_eq!(closed.upgrade(2), None);
        assert!(closed.upgrade(3).is_some());
        assert_eq!(closed.get(1), Some((false, 80)), "TLS flag and port stay");
        assert_eq!(closed.get(2), Some((true, 443)));
        closed.clear();
        assert_eq!(closed.upgrade_bytes, 0);
    }

    /// #650 item 6: the upgrade request is found while the connection is
    /// live and after it closed.
    #[test]
    fn upgrade_of_answers_for_a_live_and_then_a_closed_connection() {
        let ws = WsState::default();
        let (tx, _rx) = std::sync::mpsc::channel();
        let (ext_tx, _ext_rx) = std::sync::mpsc::channel();
        let upgrade = b"GET /chat HTTP/1.1\r\nHost: h.test:8080\r\n\r\n".to_vec();
        ws.live.lock().insert(
            5,
            LiveWs {
                host: "h.test".into(),
                port: 8080,
                tls: false,
                handshake: upgrade.clone(),
                inject: tx,
                ext_inject: ext_tx,
            },
        );
        assert_eq!(ws.upgrade_of(5), Some(upgrade.clone()));
        ws.connection_ended(5);
        assert!(ws.live.lock().is_empty());
        assert_eq!(ws.upgrade_of(5), Some(upgrade));
        assert_eq!(ws.service_of(5), Some((false, 8080)));
        assert_eq!(ws.upgrade_of(6), None);
    }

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
        assert_eq!(
            ws.service_of(7),
            None,
            "the oldest to close is dropped first"
        );
        assert_eq!(
            ws.service_of(100 + CLOSED_KEPT as u64 + 9),
            Some((false, 80))
        );
    }

    /// The eviction follows the order connections closed, not their ids: a
    /// low-numbered, long-lived socket that closes last is kept.
    #[test]
    fn a_late_closing_low_id_socket_is_not_evicted_first() {
        let ws = WsState::default();
        for s in 1000..1000 + CLOSED_KEPT as u64 {
            ws.remember_closed(s, false, 80);
        }
        ws.remember_closed(1, true, 443);
        assert_eq!(ws.service_of(1), Some((true, 443)));
        assert_eq!(ws.service_of(1000), None, "the first to close went");
        assert_eq!(ws.closed.lock().len(), CLOSED_KEPT);
    }

    /// The relay's end of a connection goes through `connection_ended`: the
    /// service is known during and after it, and the live entry is gone.
    #[test]
    fn an_ended_live_connection_keeps_its_service() {
        let ws = WsState::default();
        ws.live.lock().insert(
            9,
            LiveWs {
                host: "h".into(),
                port: 8443,
                tls: true,
                handshake: Vec::new(),
                inject: std::sync::mpsc::channel().0,
                ext_inject: std::sync::mpsc::channel().0,
            },
        );
        assert_eq!(ws.service_of(9), Some((true, 8443)));
        ws.connection_ended(9);
        assert!(ws.live.lock().get(&9).is_none());
        assert_eq!(ws.service_of(9), Some((true, 8443)));
        assert_eq!(ws.known_services().get(&9), Some(&(true, 8443)));
    }

    fn live(port: u16, tls: bool) -> LiveWs {
        LiveWs {
            host: "h".into(),
            port,
            tls,
            handshake: Vec::new(),
            inject: std::sync::mpsc::channel().0,
            ext_inject: std::sync::mpsc::channel().0,
        }
    }

    fn row(socket: u64) -> webprobe_session::ws_history::WsEntry {
        webprobe_session::ws_history::WsEntry {
            id: 0,
            ts: 0,
            host: "h".into(),
            direction: "client -> server".into(),
            opcode: "text".into(),
            payload: Default::default(),
            socket,
        }
    }

    /// #1083: a socket open when a project is opened, and one opened after,
    /// never shares an id with a loaded row, so a row cannot take another
    /// connection's TLS flag and port.
    #[test]
    fn loaded_rows_never_share_a_connection_id_with_this_session() {
        let ws = WsState::default();
        let open = ws.next_socket.fetch_add(1, Ordering::SeqCst);
        ws.live.lock().insert(
            open,
            LiveWs {
                host: "h".into(),
                port: 8443,
                tls: true,
                handshake: Vec::new(),
                inject: std::sync::mpsc::channel().0,
                ext_inject: std::sync::mpsc::channel().0,
            },
        );
        ws.replace_history(vec![row(1), row(1), row(2), row(0)]);
        let sockets: Vec<u64> = ws.history.every_row().iter().map(|e| e.socket).collect();
        assert_eq!(
            sockets[0], sockets[1],
            "rows of one connection stay together"
        );
        assert_ne!(sockets[0], sockets[2]);
        assert_eq!(sockets[3], 0, "a row without a connection keeps 0");
        for s in &sockets[..3] {
            assert_ne!(*s, open);
            assert_eq!(
                ws.service_of(*s),
                None,
                "a loaded row resolves to no live socket"
            );
        }
        let next = ws.next_socket.fetch_add(1, Ordering::SeqCst);
        assert!(!sockets.contains(&next), "a later socket gets a fresh id");
    }

    /// In a session that has opened no socket, consecutive saved ids keep
    /// their numbers. A connection started after the load gets a new id, and
    /// the loaded rows never resolve to its service.
    #[test]
    fn a_connection_started_after_a_load_is_not_lent_to_loaded_rows() {
        let ws = WsState::default();
        ws.replace_history(vec![row(2), row(1)]);
        let sockets: Vec<u64> = ws.history.every_row().iter().map(|e| e.socket).collect();
        assert_eq!(sockets, vec![2, 1]);
        let new = ws.next_socket.fetch_add(1, Ordering::SeqCst);
        assert_eq!(new, 3);
        ws.live.lock().insert(new, live(8443, true));
        for s in sockets {
            assert_eq!(
                ws.service_of(s),
                None,
                "row {s} took the new socket's service"
            );
            assert!(!ws.known_services().contains_key(&s));
        }
    }

    /// A saved id near u64::MAX does not make the counter wrap.
    #[test]
    fn a_huge_saved_connection_id_is_renumbered_without_overflow() {
        let ws = WsState::default();
        ws.next_socket.fetch_add(5, Ordering::SeqCst);
        ws.replace_history(vec![row(u64::MAX), row(u64::MAX), row(7)]);
        let sockets: Vec<u64> = ws.history.every_row().iter().map(|e| e.socket).collect();
        assert_eq!(sockets, vec![7, 7, 6], "dense ids from 6, saved order kept");
        assert_eq!(ws.next_socket.load(Ordering::SeqCst), 8);
    }

    /// Replacing the history (a project is opened) forgets the closed
    /// connections: their ids mean nothing for the new rows.
    #[test]
    fn replacing_the_history_clears_the_closed_records() {
        let ws = WsState::default();
        ws.remember_closed(5, true, 8443);
        ws.replace_history(Vec::new());
        assert_eq!(ws.service_of(5), None);
    }
}
