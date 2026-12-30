//! The rows of Proxy > WebSockets history: which messages pass the filter, in
//! the order of the table. New messages are added to them, and the history is
//! gone through again only for another filter or order (#1877).

use std::collections::HashMap;
use std::sync::Arc;

use eframe::egui;
use webprobe_core::ws_history::WsCursor;

use crate::background_view::{Build, FRAME_ROWS, Stop};
use crate::bambda_tables::Applied;
use crate::net;
use crate::row_cache::RowCache;

/// WebSockets history display filter (ProjectDefaults.json
/// web_sockets_history_display_filter).
#[derive(Clone, Debug, Default, Hash, PartialEq)]
pub struct WsFilter {
    pub hide_incoming: bool,
    pub hide_outgoing: bool,
    pub in_scope_only: bool,
    pub term: String,
    pub case_sensitive: bool,
    pub negative: bool,
    pub regex: bool,
    pub hide_control: bool,
    pub only_commented: bool,
    pub only_highlighted: bool,
    /// Only what came in on this proxy listener port; empty for every one.
    pub listener: String,
}

/// Burp's `proxy.web_sockets_history_display_filter` in project options
/// (shape and defaults from a Burp 2026.7 export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`). WebProbe's
/// own "hide control frames" switch has no Burp key and is not written.
impl WsFilter {
    pub fn to_burp_options(&self) -> serde_json::Value {
        serde_json::json!({
            "by_annotation": {
                "show_only_commented_items": self.only_commented,
                "show_only_highlighted_items": self.only_highlighted
            },
            "by_listener": { "listener_port": self.listener.trim() },
            "by_request_type": {
                "hide_incoming_messages": self.hide_incoming,
                "hide_outgoing_messages": self.hide_outgoing,
                "show_only_in_scope_items": self.in_scope_only
            },
            "by_search": {
                "case_sensitive": self.case_sensitive,
                "negative_search": self.negative,
                "regex": self.regex,
                "term": self.term
            },
            "filter_disabled": false,
            "filter_mode": "SETTINGS"
        })
    }

    /// Absent keys keep their value; settings WebProbe does not offer,
    /// when switched on, are reported in `notes`.
    pub fn apply_burp_options(&mut self, v: &serde_json::Value, notes: &mut Vec<String>) {
        let flag = |path: &str| v.pointer(path).and_then(serde_json::Value::as_bool);
        for (slot, path) in [
            (
                &mut self.hide_incoming,
                "/by_request_type/hide_incoming_messages",
            ),
            (
                &mut self.hide_outgoing,
                "/by_request_type/hide_outgoing_messages",
            ),
            (
                &mut self.in_scope_only,
                "/by_request_type/show_only_in_scope_items",
            ),
            (
                &mut self.only_commented,
                "/by_annotation/show_only_commented_items",
            ),
            (
                &mut self.only_highlighted,
                "/by_annotation/show_only_highlighted_items",
            ),
            (&mut self.case_sensitive, "/by_search/case_sensitive"),
            (&mut self.negative, "/by_search/negative_search"),
            (&mut self.regex, "/by_search/regex"),
        ] {
            if let Some(b) = flag(path) {
                *slot = b;
            }
        }
        if let Some(t) = v
            .pointer("/by_search/term")
            .and_then(serde_json::Value::as_str)
        {
            self.term = t.to_string();
        }
        if flag("/filter_disabled") == Some(true) {
            notes.push(
                "proxy.web_sockets_history_display_filter.filter_disabled is not supported; ignored"
                    .to_string(),
            );
        }
        if (v.pointer("/filter_mode")).is_some_and(|mode| mode != "SETTINGS") {
            notes.push("proxy.web_sockets_history_display_filter.filter_mode: a script is not run from an options file; add it to the Bambda library. The settings filter is used".to_string());
        }
        if let Some(port) = v
            .pointer("/by_listener/listener_port")
            .and_then(serde_json::Value::as_str)
        {
            self.listener = port.trim().to_string();
        }
    }
}

/// Burp's direction wording in WebSockets history and the intercept table.
pub fn ws_direction_label(direction: &str) -> &'static str {
    match direction {
        "client -> server" => "\u{2192} To server",
        "server -> client" => "\u{2190} To client",
        _ => "Handshake",
    }
}

impl WsFilter {
    /// The search term as an expression; `None` without one, or when the
    /// user's own is invalid.
    fn term(&self) -> Option<regex::bytes::Regex> {
        let term = &self.term;
        (!term.is_empty())
            .then(|| crate::message_search::term(term, self.regex, self.case_sensitive))
            .flatten()
    }

    /// Whether the user's expression is invalid, and so matches nothing.
    pub fn is_broken(&self) -> bool {
        self.regex && !self.term.is_empty() && self.term().is_none()
    }

    /// The filter with its search term compiled, once for all rows.
    pub fn compile(&self) -> CompiledWsFilter {
        CompiledWsFilter {
            term: self.term(),
            filter: self.clone(),
        }
    }
}

pub struct CompiledWsFilter {
    filter: WsFilter,
    term: Option<regex::bytes::Regex>,
}

impl CompiledWsFilter {
    /// Whether message `e` passes. The term is looked for in its bytes and in
    /// the URL of its connection.
    pub fn shows(&self, e: &net::WsEntry, url: &str, in_scope: impl FnOnce() -> bool) -> bool {
        let f = &self.filter;
        if (f.hide_outgoing && e.direction == "client -> server")
            || (f.hide_incoming && e.direction == "server -> client")
            || (f.hide_control && matches!(e.opcode.as_str(), "ping" | "pong" | "close"))
            || (f.in_scope_only && !in_scope())
        {
            return false;
        }
        if f.term.is_empty() {
            return true;
        }
        self.term.as_ref().is_some_and(|term| {
            let found = term.is_match(e.host.as_bytes())
                || term.is_match(url.as_bytes())
                || term.is_match(&e.payload);
            found != f.negative
        })
    }
}

/// The URL a WebSocket connection was opened on, from its upgrade request:
/// Burp's URL column shows the whole URL, not only the host. `tls` is known
/// only while the connection is live; without it an origin-form request
/// gives `host/path` with no scheme. `None` when the request has no target.
fn ws_url(host: &str, upgrade_request: &str, tls: Option<bool>) -> Option<String> {
    let target = upgrade_request.lines().next()?.split_whitespace().nth(1)?;
    if crate::util::is_absolute_url(target) {
        return Some(target.to_string());
    }
    let authority = upgrade_request
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("host")
                .then(|| value.trim().to_string())
        })
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| host.to_string());
    let scheme = match tls {
        Some(true) => "https://",
        Some(false) => "http://",
        None => "",
    };
    Some(format!("{scheme}{authority}{target}"))
}

/// One WebSockets history cell as a sort key: numbers sort as numbers.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum WsSortKey {
    Number(u64),
    Text(String),
}

/// The sort key of `e` for table column `col` (#, URL, Direction, Edited,
/// Length, Opcode, Time).
pub fn ws_sort_key(e: &net::WsEntry, col: usize, edited: bool) -> WsSortKey {
    match col {
        0 => WsSortKey::Number(e.id),
        1 => WsSortKey::Text(e.host.to_ascii_lowercase()),
        2 => WsSortKey::Text(ws_direction_label(&e.direction).to_string()),
        3 => WsSortKey::Number(u64::from(edited)),
        4 => WsSortKey::Number(e.payload.len() as u64),
        5 => WsSortKey::Text(e.opcode.clone()),
        _ => WsSortKey::Number(e.ts),
    }
}

/// What the WebSockets history rows were built from.
#[derive(Clone, Debug, PartialEq)]
pub struct WsKey {
    pub filter: WsFilter,
    pub bambda: u64,
    /// Empty unless "in scope only" is on.
    pub scope: String,
    /// The sorted column and whether ascending; `None` is arrival order.
    pub sort: Option<(usize, bool)>,
    /// How many messages were edited, when the table is in that order.
    pub edited: usize,
    /// How many have notes and how many a highlight, when the filter or the
    /// order asks for these.
    pub annotated: (usize, usize),
}

/// What the upgrade request says of a connection.
struct Connection {
    url: String,
}

impl Connection {
    /// The path and query of the URL, which may be without a scheme.
    fn path(&self) -> &str {
        let after = self.url.find("://").map_or(0, |at| at + 3);
        let rest = &self.url[after..];
        rest.find('/').map_or("/", |at| &rest[at..])
    }
}

type Connections = HashMap<u64, Connection>;

/// For [`WsKey::annotated`].
pub fn annotated(shared: &net::Shared, filter: &WsFilter, sort_col: usize) -> (usize, usize) {
    if !(filter.only_commented || filter.only_highlighted || sort_col == 7) {
        return (0, 0);
    }
    let all = shared.ws.annotations.lock();
    let notes = all.values().filter(|a| !a.notes.is_empty()).count();
    let colours = all.values().filter(|a| a.highlight.is_some()).count();
    (notes, colours)
}

/// Decides about each message, on the UI thread or on a worker.
struct Reader {
    shared: Arc<net::Shared>,
    filter: CompiledWsFilter,
    scope: Option<net::ScopeRules>,
    bambda: Option<Arc<Applied>>,
    sort: Option<(usize, bool)>,
}

impl Reader {
    fn sort_key(&self, e: &net::WsEntry) -> WsSortKey {
        let col = self.sort.map_or(0, |(col, _)| col);
        if col == 7 {
            let notes = self.shared.ws.annotation(e.id).notes;
            return WsSortKey::Text(notes.to_lowercase());
        }
        let edited = col == 3 && self.shared.ws.edited.lock().contains(&e.id);
        ws_sort_key(e, col, edited)
    }

    /// The message's place in the table, when it is shown. An upgrade request
    /// is not, and names the URL of its connection.
    fn read(&self, e: &net::WsEntry, connections: &mut Connections) -> Option<(WsSortKey, u64)> {
        // Of a closed connection too: its row still names its real scheme
        // (#998).
        let service = || self.shared.ws.service_of(e.socket);
        if e.direction == "handshake" {
            if e.opcode == "request" && e.socket != 0 {
                let tls = service().map(|(tls, _)| tls);
                if let Some(url) = ws_url(&e.host, &e.text(), tls) {
                    connections.insert(e.socket, Connection { url });
                }
            }
            return None;
        }
        let connection = connections.get(&e.socket);
        let in_scope = || {
            let path = connection.map_or("/", Connection::path);
            self.scope.as_ref().is_some_and(|scope| match service() {
                Some((tls, port)) => scope.in_scope_exchange(tls, &e.host, port, path),
                None => scope.in_scope_on_some_port(&e.host, path),
            })
        };
        let url = connection.map_or("", |c| c.url.as_str());
        let f = &self.filter.filter;
        let annotated = || {
            let a = self.shared.ws.annotation(e.id);
            (!f.only_commented || !a.notes.is_empty())
                && (!f.only_highlighted || a.highlight.is_some())
        };
        let of_listener = || {
            let wanted = f.listener.trim();
            let listener = || self.shared.ws.listener_of(e.socket);
            wanted.is_empty() || listener().is_some_and(|port| port.to_string() == wanted)
        };
        let shown = (!(f.only_commented || f.only_highlighted) || annotated())
            && of_listener()
            && self.filter.shows(e, url, in_scope)
            && self.bambda.as_ref().is_none_or(|run| run.keeps(e.id));
        shown.then(|| (self.sort_key(e), e.id))
    }
}

/// `rows`, which came in this order, in the order of the table. Rows that sort
/// alike stay in the order they came, and in the reverse one when descending.
fn in_order(mut rows: Vec<(WsSortKey, u64)>, sort: Option<(usize, bool)>) -> Vec<(WsSortKey, u64)> {
    if let Some((_, ascending)) = sort {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if !ascending {
            rows.reverse();
        }
    }
    rows
}

/// Put `fresh`, the newest rows in the order of the table, among `old`: the
/// same as sorting all of them, for a binary search each. `key` is `None` for a
/// row that has just gone.
fn merge(
    old: Vec<u64>,
    fresh: Vec<(WsSortKey, u64)>,
    sort: Option<(usize, bool)>,
    key: impl Fn(u64) -> Option<WsSortKey>,
) -> Vec<u64> {
    let place = |new: &WsSortKey| match sort {
        None => old.len(),
        Some((_, ascending)) => old.partition_point(|id| {
            key(*id).is_none_or(|old| if ascending { old <= *new } else { old > *new })
        }),
    };
    let places: Vec<usize> = fresh.iter().map(|(key, _)| place(key)).collect();
    let mut out = Vec::with_capacity(old.len() + fresh.len());
    let mut from = 0;
    for (at, (_, id)) in places.into_iter().zip(fresh) {
        let at = at.max(from);
        out.extend_from_slice(&old[from..at]);
        out.push(id);
        from = at;
    }
    out.extend_from_slice(&old[from..]);
    out
}

struct Built {
    ids: Vec<u64>,
    connections: Connections,
    at: WsCursor,
    oldest: Option<u64>,
}

/// The rows of the table and how far the history was read for them.
#[derive(Default)]
pub struct WsRows {
    /// (Row number, message id).
    pub rows: RowCache<WsKey, Vec<(usize, u64)>>,
    connections: Connections,
    at: WsCursor,
    /// The oldest message of the history then: those before it are gone.
    oldest: Option<u64>,
    build: Build<Built>,
}

fn numbered(ids: Vec<u64>) -> Vec<(usize, u64)> {
    ids.into_iter().enumerate().collect()
}

impl WsRows {
    /// The URL of a connection of the history, from its upgrade request.
    pub fn url(&self, socket: u64) -> Option<&str> {
        self.connections.get(&socket).map(|c| c.url.as_str())
    }

    /// Rows that stand for themselves, for a test of the table.
    #[cfg(test)]
    pub fn holding(rows: Vec<(usize, u64)>) -> Self {
        WsRows {
            rows: RowCache::holding(rows),
            ..Default::default()
        }
    }

    #[cfg(test)]
    pub fn is_building(&self) -> bool {
        self.build.is_running()
    }

    /// Have the rows for `key`. A long history is gone through on a worker, and
    /// the rows on screen stay until the new ones are there.
    pub fn update(
        &mut self,
        ctx: &egui::Context,
        shared: &Arc<net::Shared>,
        key: &WsKey,
        scope: Option<net::ScopeRules>,
        bambda: Option<Arc<Applied>>,
    ) {
        let history = &shared.ws.history;
        // `None`: another history was loaded.
        let unread = history.unread(&self.at);
        let current = self.rows.is_current(key);
        if current && unread == Some(0) {
            self.build.cancel();
            return;
        }
        let reader = Reader {
            shared: shared.clone(),
            filter: key.filter.compile(),
            scope,
            bambda,
            sort: key.sort,
        };
        if current && unread.is_some_and(|n| n <= FRAME_ROWS) {
            self.add_new(ctx, reader);
            return;
        }
        let start = history.start();
        let build_key = format!("{key:?}|{start:?}");
        let make = move |stop: &Stop| {
            let history = &reader.shared.ws.history;
            let (mut at, mut connections) = (start, Connections::new());
            let oldest = history.oldest();
            let read = |e: &net::WsRow| {
                (!stop.is_set())
                    .then(|| reader.read(e, &mut connections))
                    .flatten()
            };
            let rows = history.read_new(&mut at, read).unwrap_or_default();
            let ids = in_order(rows, reader.sort).into_iter().map(|r| r.1);
            Built {
                ids: ids.collect(),
                connections,
                at,
                oldest,
            }
        };
        let rows = history.len();
        if let Some(built) = self.build.get(ctx, "ws-history", &build_key, rows, make) {
            self.rows.put(key, numbered(built.ids));
            (self.connections, self.at) = (built.connections, built.at);
            self.oldest = built.oldest;
        }
    }

    fn add_new(&mut self, ctx: &egui::Context, reader: Reader) {
        let history = &reader.shared.ws.history;
        let connections = &mut self.connections;
        let Some(fresh) = history.read_new(&mut self.at, |e| reader.read(e, connections)) else {
            // Another history came since it was asked: the next frame builds
            // anew.
            self.rows.invalidate();
            ctx.request_repaint();
            return;
        };
        let oldest = history.oldest();
        if fresh.is_empty() && oldest == self.oldest {
            return;
        }
        let rows = std::mem::take(self.rows.rows_mut());
        let mut ids: Vec<u64> = rows.into_iter().map(|(_, id)| id).collect();
        if oldest != self.oldest {
            ids.retain(|id| Some(*id) >= oldest || history.row(*id).is_some());
            self.oldest = oldest;
        }
        let fresh = in_order(fresh, reader.sort);
        let key = |id| history.row(id).map(|e| reader.sort_key(&e));
        *self.rows.rows_mut() = numbered(merge(ids, fresh, reader.sort, key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_messages_with_notes_or_a_highlight() {
        let shared = net::Shared::in_memory();
        for id in 1..=3 {
            shared.ws.history.push(net::WsEntry {
                id,
                ts: id,
                host: "a.test".into(),
                direction: "client -> server".into(),
                opcode: "text".into(),
                payload: b"x".to_vec().into(),
                socket: 0,
            });
        }
        shared.ws.annotate(2, |a| a.notes = "seen".into());
        shared.ws.annotate(3, |a| a.highlight = Some(0));
        let shown = |filter: WsFilter| {
            let (ctx, mut rows) = (egui::Context::default(), WsRows::default());
            let mut key = key(filter, None);
            key.annotated = annotated(&shared, &key.filter, 0);
            while !rows.rows.is_current(&key) || rows.is_building() {
                rows.update(&ctx, &shared, &key, None, None);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            rows.rows.iter().map(|r| r.1).collect::<Vec<_>>()
        };
        let commented = WsFilter {
            only_commented: true,
            ..Default::default()
        };
        let highlighted = WsFilter {
            only_highlighted: true,
            ..Default::default()
        };
        assert_eq!(shown(WsFilter::default()), [1, 2, 3]);
        assert_eq!(shown(commented), [2]);
        assert_eq!(shown(highlighted), [3]);
    }

    fn message(id: u64, socket: u64, payload: &[u8]) -> net::WsEntry {
        net::WsEntry {
            id,
            ts: id,
            host: "shop.test".into(),
            direction: "client -> server".into(),
            opcode: "text".into(),
            payload: payload.into(),
            socket,
        }
    }

    fn upgrade(id: u64, socket: u64, path: &str) -> net::WsEntry {
        net::WsEntry {
            direction: "handshake".into(),
            opcode: "request".into(),
            ..message(
                id,
                socket,
                format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n").as_bytes(),
            )
        }
    }

    fn key(filter: WsFilter, sort: Option<(usize, bool)>) -> WsKey {
        WsKey {
            filter,
            bambda: 0,
            scope: String::new(),
            sort,
            edited: 0,
            annotated: (0, 0),
        }
    }

    fn ids(rows: &WsRows) -> Vec<u64> {
        rows.rows.iter().map(|row| row.1).collect()
    }

    fn ws_row_visible(f: &WsFilter, e: &net::WsEntry, in_scope: impl Fn(&str) -> bool) -> bool {
        f.compile().shows(e, "", || in_scope(&e.host))
    }

    #[test]
    fn ws_filter_by_direction_and_search() {
        let e = |dir: &str, op: &str, p: &str| net::WsEntry {
            id: 1,
            ts: 0,
            host: "h".into(),
            direction: dir.into(),
            opcode: op.into(),
            payload: p.as_bytes().into(),
            socket: 0,
        };
        // Burp's export round-trips, and a fresh filter writes its defaults.
        let text = include_str!("../../qa/burp-comparison-2026-12-07/mcp/project-options.json");
        let json: serde_json::Value = serde_json::from_str(text).unwrap();
        let burp = json
            .pointer("/proxy/web_sockets_history_display_filter")
            .unwrap();
        let mut g = WsFilter::default();
        let mut notes = Vec::new();
        g.apply_burp_options(burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(&g.to_burp_options(), burp);
        assert_eq!(&WsFilter::default().to_burp_options(), burp);
        g.apply_burp_options(
            &serde_json::json!({"by_request_type": {"hide_outgoing_messages": true}, "by_annotation": {"show_only_highlighted_items": true}, "filter_disabled": true}),
            &mut notes,
        );
        assert!(g.only_highlighted && !g.only_commented);
        assert!(g.hide_outgoing && notes.len() == 1, "{notes:?}");
        let mut f = WsFilter::default();
        let out = e("client -> server", "text", "Hello");
        let inc = e("server -> client", "text", "world");
        assert!(ws_row_visible(&f, &out, |_| true));
        f.hide_outgoing = true;
        assert!(!ws_row_visible(&f, &out, |_| true) && ws_row_visible(&f, &inc, |_| true));
        f = WsFilter {
            term: "hello".into(),
            ..Default::default()
        };
        assert!(ws_row_visible(&f, &out, |_| true) && !ws_row_visible(&f, &inc, |_| true));
        f.case_sensitive = true;
        assert!(!ws_row_visible(&f, &out, |_| true));
        f = WsFilter {
            term: "w.rld".into(),
            regex: true,
            negative: true,
            ..Default::default()
        };
        assert!(ws_row_visible(&f, &out, |_| true) && !ws_row_visible(&f, &inc, |_| true));
        f = WsFilter {
            hide_control: true,
            ..Default::default()
        };
        assert!(!ws_row_visible(
            &f,
            &e("server -> client", "ping", ""),
            |_| true
        ));
        f = WsFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert!(!ws_row_visible(&f, &out, |_| false));
    }

    #[test]
    fn ws_url_comes_from_the_upgrade_request() {
        let origin =
            "GET /chat?room=1 HTTP/1.1\r\nHost: shop.test:8443\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(
            ws_url("shop.test", origin, Some(true)).as_deref(),
            Some("https://shop.test:8443/chat?room=1")
        );
        assert_eq!(
            ws_url("shop.test", origin, None).as_deref(),
            Some("shop.test:8443/chat?room=1")
        );
        let absolute = "GET http://127.0.0.1:9/ws HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n";
        assert_eq!(
            ws_url("127.0.0.1", absolute, None).as_deref(),
            Some("http://127.0.0.1:9/ws")
        );
        assert_eq!(
            ws_url("h", "GET /x HTTP/1.1\r\n\r\n", Some(false)).as_deref(),
            Some("http://h/x")
        );
        assert_eq!(ws_url("h", "", None), None);
    }

    #[test]
    fn ws_sort_keys_order_numbers_as_numbers_and_text_without_case() {
        let entry = |id: u64, host: &str, len: usize| net::WsEntry {
            id,
            host: host.into(),
            payload: vec![0; len].into(),
            ts: 0,
            direction: "client -> server".into(),
            opcode: "text".into(),
            socket: 0,
        };
        let (a, b) = (entry(9, "b.test", 100), entry(10, "A.test", 9));
        assert!(ws_sort_key(&a, 0, false) < ws_sort_key(&b, 0, false));
        assert!(ws_sort_key(&b, 1, false) < ws_sort_key(&a, 1, false));
        assert!(ws_sort_key(&b, 4, false) < ws_sort_key(&a, 4, false));
        assert!(ws_sort_key(&a, 3, false) < ws_sort_key(&a, 3, true));
    }

    /// Rows added one by one are the rows of a table built from all of them,
    /// whatever its order.
    #[test]
    fn new_messages_are_added_where_a_new_table_would_have_them() {
        let ctx = egui::Context::default();
        let filter = WsFilter {
            term: "x".into(),
            ..Default::default()
        };
        for sort in [None, Some((4, true)), Some((4, false)), Some((0, false))] {
            let shared = net::Shared::in_memory();
            let key = key(filter.clone(), sort);
            let mut grown = WsRows::default();
            for id in 1..=60u64 {
                let text = if id % 5 == 0 { "other" } else { "xxxxxxx" };
                let len = 1 + (id * 7 % 5) as usize;
                shared
                    .ws
                    .history
                    .push(message(id, 0, &text.as_bytes()[..len]));
                if id % 3 != 0 {
                    grown.update(&ctx, &shared, &key, None, None);
                }
            }
            grown.update(&ctx, &shared, &key, None, None);
            assert_eq!(grown.rows.rebuilds(), 1, "{sort:?}");
            let mut whole = WsRows::default();
            whole.update(&ctx, &shared, &key, None, None);
            assert_eq!(ids(&grown), ids(&whole), "{sort:?}");
            assert_eq!(grown.rows.len(), 48);
            let numbers = grown.rows.iter().map(|row| row.0);
            assert!(numbers.eq(0..48), "the rows are numbered as they stand");
        }
    }

    #[test]
    fn messages_that_went_and_another_history_leave_no_rows() {
        use webprobe_core::ws_history::MAX_WS_HISTORY_ROWS;
        let ctx = egui::Context::default();
        let shared = net::Shared::in_memory();
        let key = key(WsFilter::default(), None);
        let many = (1..=MAX_WS_HISTORY_ROWS as u64).map(|id| message(id, 0, b"x"));
        shared.ws.history.set_all(many.collect());
        let mut rows = WsRows::default();
        rows.update(&ctx, &shared, &key, None, None);
        while rows.is_building() {
            std::thread::yield_now();
            rows.update(&ctx, &shared, &key, None, None);
        }
        assert_eq!(rows.rows.len(), MAX_WS_HISTORY_ROWS);
        let mut last = MAX_WS_HISTORY_ROWS as u64;
        while shared.ws.history.oldest() == Some(1) {
            last += 1;
            shared.ws.history.push(message(last, 0, b"x"));
        }
        rows.update(&ctx, &shared, &key, None, None);
        assert_eq!(rows.rows.rebuilds(), 1);
        assert_eq!(rows.rows.len(), shared.ws.history.len());
        assert_eq!(rows.rows.first().map(|r| r.1), shared.ws.history.oldest());

        shared.ws.history.set_all(vec![message(5, 0, b"y")]);
        rows.update(&ctx, &shared, &key, None, None);
        assert_eq!(ids(&rows), [5]);
        shared.ws.history.clear();
        rows.update(&ctx, &shared, &key, None, None);
        assert!(ids(&rows).is_empty());
    }

    /// #2366: by the port of the proxy listener.
    #[test]
    fn messages_of_one_listener_can_be_shown_alone() {
        let ctx = egui::Context::default();
        let shared = net::Shared::in_memory();
        for (id, socket) in [(1, 1), (2, 2), (3, 3)] {
            shared.ws.history.push(message(id, socket, b"x"));
        }
        shared.ws.came_in(1, 8080);
        shared.ws.came_in(2, 8081);
        let mut filter = WsFilter::default();
        let mut notes = Vec::new();
        let burp = serde_json::json!({"by_listener": {"listener_port": "8081"}});
        filter.apply_burp_options(&burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let written = filter.to_burp_options();
        assert_eq!(written["by_listener"], burp["by_listener"]);
        let mut rows = WsRows::default();
        rows.update(&ctx, &shared, &key(filter, None), None, None);
        // The listener of connection 3 is not known.
        assert_eq!(ids(&rows), [2]);
    }

    /// The path a connection was opened on counts, and the port when known.
    #[test]
    fn the_scope_is_asked_about_the_connection_s_own_url() {
        let ctx = egui::Context::default();
        let shared = net::Shared::in_memory();
        for entry in [
            upgrade(1, 1, "/chat"),
            upgrade(2, 2, "/admin/feed"),
            message(3, 1, b"a"),
            message(4, 2, b"b"),
        ] {
            shared.ws.history.push(entry);
        }
        let mut scope = net::ScopeRules::default();
        for (include, pattern) in [
            (true, "https://shop.test/"),
            (false, "https://shop.test/admin"),
        ] {
            scope.push(net::ScopeRule {
                enabled: true,
                include,
                pattern: pattern.into(),
                is_regex: false,
            });
        }
        let filter = WsFilter {
            in_scope_only: true,
            ..Default::default()
        };
        let mut rows = WsRows::default();
        rows.update(&ctx, &shared, &key(filter, None), Some(scope), None);
        assert_eq!(ids(&rows), [3]);
        assert_eq!(rows.url(2), Some("shop.test/admin/feed"));
        let path = |url: &str| Connection { url: url.into() }.path().to_owned();
        assert_eq!(path("https://h.test:8443/a?b=/c"), "/a?b=/c");
        assert_eq!(path("https://h.test"), "/");
    }

    #[test]
    fn the_search_reads_bytes_and_the_url_and_an_invalid_expression_matches_nothing() {
        let shows = |f: &WsFilter, payload: &[u8]| {
            let url = "https://shop.test/chat";
            f.compile().shows(&message(1, 1, payload), url, || true)
        };
        let mut f = WsFilter {
            term: "token".into(),
            ..Default::default()
        };
        assert!(shows(&f, b"\xff\xfeTOKEN\x00") && !shows(&f, b"tok"));
        f.term = "/chat".into();
        assert!(shows(&f, b""));
        (f.term, f.regex) = ("(".into(), true);
        assert!(f.is_broken() && !shows(&f, b"("));
        f.negative = true;
        assert!(!shows(&f, b"("));
    }
}
