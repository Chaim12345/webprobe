//! The Logger's rows, kept by the engine so that they exist without a
//! window: a tool's send is written here as it happens, and the proxy's
//! rows are followed from the HTTP history. The desktop's Logger tab, the
//! project file and the agent tools all read this one store.

use super::*;
use webprobe_support::logger::{CaptureFilter, CaptureRow, LogEntry, Logger};

/// The Logger and how far it has followed the HTTP history.
pub struct LoggerState {
    pub logger: Logger,
    /// Burp's "Logging on" switch: while off, traffic makes no rows, and
    /// what passed meanwhile is not added later.
    pub on: bool,
    /// Highest history id already looked at.
    pub seen: u64,
    at: webprobe_session::history::Cursor,
}

impl Default for LoggerState {
    fn default() -> Self {
        LoggerState {
            logger: Logger::default(),
            on: true,
            seen: 0,
            at: Default::default(),
        }
    }
}

tool_slot!(
    /// The one Logger of a `Shared`. Taken before the history lock and the
    /// scope lock, never while holding either.
    pub LogStore(Mutex<LoggerState>)
);

/// The Logger of `shared`.
pub fn log_store(shared: &Shared) -> LogStore {
    shared.tool_state.get_or_insert::<LogStore>()
}

/// Bring the Logger up to date with the HTTP history.
pub fn sync_logger(shared: &Shared) {
    log_store(shared).lock().follow(shared);
}

impl LoggerState {
    /// The capture filter, when it turns anything away.
    fn filtering(&self) -> Option<CaptureFilter> {
        let capture = &self.logger.capture;
        (capture.capture_enabled && !capture.is_default()).then(|| capture.clone())
    }

    /// Add a row for each proxied exchange that is new in the history. Costs
    /// the new rows only.
    fn follow(&mut self, shared: &Shared) {
        // Loading a project replaces history with ids that can be lower
        // than what was already mirrored; resync rather than go dark.
        if shared.history.max_id() < self.seen {
            self.seen = 0;
        }
        let (seen, on) = (self.seen, self.on);
        let mut newest = seen;
        let mut pick = |e: &HistEntry| {
            newest = newest.max(e.id);
            // #1666: a Scanner or crawl request listed in history has its
            // own row, from the send; its history row would list it twice.
            (on && e.id > seen && e.source.is_proxy()).then(|| e.clone())
        };
        let new = match shared.history.read_new(&mut self.at, &mut pick) {
            Some(new) => new,
            // Earlier rows changed: read again from the start.
            None => shared
                .history
                .read_new(&mut self.at, &mut pick)
                .unwrap_or_default(),
        };
        self.seen = newest;
        if new.is_empty() {
            return;
        }
        let filter = self.filtering();
        for e in new {
            let mime = response_mime(&e);
            // An exchange the capture filter turns away never becomes a row
            // and is not looked at again.
            if let Some(capture) = &filter
                && !capture.accepts(&CaptureRow {
                    tool: "Proxy",
                    status: &e.status,
                    mime: &mime,
                    in_scope: shared
                        .scope
                        .lock()
                        .in_scope_exchange(e.https, &e.host, e.port, &e.path),
                    parameterized: e.params,
                    request: &e.req_raw,
                    response: e.resp_raw.as_deref().unwrap_or_default(),
                })
            {
                continue;
            }
            self.logger.push(LogEntry {
                ts: e.ts,
                tool: "Proxy".to_string(),
                req_len: e.req_raw.len(),
                resp_len: e.resp_raw.as_ref().map_or(e.resp_len, |r| r.len()),
                method: e.method,
                host: e.host,
                port: e.port,
                path: e.path,
                status: e.status,
                mime,
                source: "proxy".to_string(),
                hist_id: Some(e.id),
                // F-26 (#1317): one exchange, one identity.
                item_uuid: e.item_uuid,
                ..Default::default()
            });
        }
    }
}

/// Add a tool's send: `row` holds what is known of it but its messages,
/// which are kept up to the Logger's capture sizes.
pub(super) fn log_send(
    shared: &Shared,
    mut row: LogEntry,
    request: &[u8],
    response: Option<&[u8]>,
) {
    let store = log_store(shared);
    let (request_cap, response_cap, filter) = {
        let state = store.lock();
        if !state.on {
            return;
        }
        let l = &state.logger;
        (l.request_cap, l.response_cap, state.filtering())
    };
    if let Some(capture) = filter
        && !capture.accepts(&CaptureRow {
            tool: &row.tool,
            status: &row.status,
            mime: &row.mime,
            in_scope: shared
                .scope
                .lock()
                .in_scope_exchange(row.https, &row.host, row.port, &row.path),
            parameterized: row.path.contains('?')
                || webprobe_support::util::find_head_end(request)
                    .is_some_and(|end| end < request.len()),
            request,
            response: response.unwrap_or_default(),
        })
    {
        return;
    }
    let keep = |b: &[u8], cap: usize| -> Arc<[u8]> { Arc::from(&b[..b.len().min(cap)]) };
    row.truncated = request.len() > request_cap || response.is_some_and(|r| r.len() > response_cap);
    row.request = Some(keep(request, request_cap));
    row.response = response.map(|r| keep(r, response_cap));
    let mut state = store.lock();
    // The proxied exchanges that came first are listed first.
    state.follow(shared);
    state.logger.push(row);
}

/// The rows of the tools' own sends, oldest first.
#[cfg(test)]
pub(crate) fn tool_rows(shared: &Shared) -> Vec<LogEntry> {
    let store = log_store(shared);
    let state = store.lock();
    let sent = state.logger.entries.iter().filter(|e| e.hist_id.is_none());
    sent.cloned().collect()
}

/// `type/subtype` of the recorded response's Content-Type, else the entry's
/// URL extension, else empty. Reads only the response head.
pub fn response_mime(entry: &HistEntry) -> String {
    if let Some(resp) = &entry.resp_raw {
        let head_end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
        let head = String::from_utf8_lossy(&resp[..head_end]);
        for line in head.lines() {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-type")
            {
                let essence = value.split(';').next().unwrap_or("").trim().to_lowercase();
                if !essence.is_empty() {
                    return essence;
                }
            }
        }
    }
    entry.extension.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: u64, path: &str) -> HistEntry {
        HistEntry {
            id,
            ts: id * 10,
            method: "GET".into(),
            host: "example.com".into(),
            port: 80,
            path: path.into(),
            status: "200".into(),
            item_uuid: Some(format!("uuid-{id}")),
            req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n\r\n{}"
                    .to_vec()
                    .into(),
            ),
            extension: "bin".into(),
            ..Default::default()
        }
    }

    fn paths(shared: &Shared) -> Vec<String> {
        let store = log_store(shared);
        let state = store.lock();
        state
            .logger
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect()
    }

    /// F-26 (#1317, design D1): one exchange, one identity, and the row
    /// says what the history item does.
    #[test]
    fn a_followed_row_copies_its_history_item() {
        let shared = Shared::in_memory();
        shared.push_history(item(7, "/a"));
        sync_logger(&shared);
        let store = log_store(&shared);
        let state = store.lock();
        let e = &state.logger.entries[0];
        assert_eq!((e.id, e.hist_id, e.ts), (1, Some(7), 70));
        assert_eq!((e.tool.as_str(), e.source.as_str()), ("Proxy", "proxy"));
        assert_eq!(
            (e.method.as_str(), e.host.as_str(), e.port),
            ("GET", "example.com", 80)
        );
        assert_eq!((e.status.as_str(), e.req_len), ("200", 18));
        assert_eq!(e.mime, "application/json");
        assert_eq!(e.item_uuid, shared.history.get(7).unwrap().item_uuid);
    }

    /// New history rows are added once and in order, also after earlier
    /// rows were removed and after a project whose ids start lower.
    #[test]
    fn the_history_is_followed_through_removals_and_a_new_project() {
        let shared = Shared::in_memory();
        for id in [3, 4, 9] {
            shared.push_history(item(id, &format!("/{id}")));
        }
        sync_logger(&shared);
        sync_logger(&shared);
        assert_eq!(paths(&shared), ["/3", "/4", "/9"]);
        shared
            .history
            .replace_all(vec![item(4, "/4"), item(9, "/9")]);
        shared.push_history(item(10, "/10"));
        sync_logger(&shared);
        assert_eq!(paths(&shared), ["/3", "/4", "/9", "/10"]);
        shared.history.replace_all(vec![item(1, "/new")]);
        sync_logger(&shared);
        assert_eq!(paths(&shared), ["/3", "/4", "/9", "/10", "/new"]);
    }

    /// The rows exist with no window, in the order the traffic passed, and
    /// "Logging on" covers both kinds: what passed while it was off is not
    /// added when it is turned on.
    #[test]
    fn tools_and_proxy_are_logged_in_order_and_only_while_logging_is_on() {
        let shared = Shared::in_memory();
        let send = |path: &str| {
            let row = LogEntry {
                tool: "Repeater".into(),
                path: path.into(),
                ..Default::default()
            };
            log_send(&shared, row, b"GET / HTTP/1.1\r\n\r\n", None);
        };
        shared.push_history(item(1, "/proxied"));
        send("/sent");
        assert_eq!(paths(&shared), ["/proxied", "/sent"]);
        log_store(&shared).lock().on = false;
        shared.push_history(item(2, "/unseen"));
        send("/unsent");
        sync_logger(&shared);
        log_store(&shared).lock().on = true;
        shared.push_history(item(3, "/later"));
        sync_logger(&shared);
        assert_eq!(paths(&shared), ["/proxied", "/sent", "/later"]);
    }

    /// A stored message is cut at the capture size and says so.
    #[test]
    fn a_long_message_is_cut_at_the_capture_size() {
        let shared = Shared::in_memory();
        log_store(&shared).lock().logger.response_cap = 4;
        log_send(&shared, LogEntry::default(), b"GET", Some(b"123456"));
        log_send(&shared, LogEntry::default(), b"GET", Some(b"1234"));
        let rows = tool_rows(&shared);
        assert_eq!(rows[0].response.as_deref(), Some(&b"1234"[..]));
        assert_eq!((rows[0].truncated, rows[1].truncated), (true, false));
    }

    #[test]
    fn response_mime_prefers_content_type_then_extension() {
        let mut entry = item(1, "/a");
        assert_eq!(response_mime(&entry), "application/json");
        entry.resp_raw = None;
        assert_eq!(
            response_mime(&entry),
            "bin",
            "falls back to the URL extension"
        );
    }

    /// The Logger's capture filter: an exchange it turns away never becomes
    /// a row, and is not looked at again on the next frame.
    #[test]
    fn the_capture_filter_keeps_exchanges_out_of_the_logger() {
        let shared = Shared::in_memory();
        let push = |id: u64, path: &str, status: &str| {
            shared.push_history(HistEntry {
                id,
                method: "GET".into(),
                host: "example.com".into(),
                port: 80,
                path: path.into(),
                status: status.into(),
                req_raw: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(
                    format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\nhi")
                        .into_bytes()
                        .into(),
                ),
                ..Default::default()
            });
        };
        log_store(&shared)
            .lock()
            .logger
            .capture
            .by_status_code
            .capture_4xx = false;
        push(1, "/ok", "200");
        push(2, "/missing", "404");
        sync_logger(&shared);
        let paths = || -> Vec<String> {
            log_store(&shared)
                .lock()
                .logger
                .entries
                .iter()
                .map(|e| e.path.clone())
                .collect()
        };
        assert_eq!(paths(), vec!["/ok"]);
        assert_eq!(
            log_store(&shared).lock().seen,
            2,
            "the turned-away row is not revisited"
        );
        // Changing the filter applies to traffic from now on only.
        log_store(&shared).lock().logger.capture = CaptureFilter::default();
        push(3, "/gone", "410");
        sync_logger(&shared);
        assert_eq!(paths(), vec!["/ok", "/gone"]);
        // Switched off, the rules do nothing.
        log_store(&shared)
            .lock()
            .logger
            .capture
            .by_status_code
            .capture_2xx = false;
        log_store(&shared).lock().logger.capture.capture_enabled = false;
        push(4, "/again", "200");
        sync_logger(&shared);
        assert_eq!(paths(), vec!["/ok", "/gone", "/again"]);
    }

    /// #1666: a Scanner request listed in HTTP history is in the Logger
    /// once, as the Scanner's tool exchange; its history row is not
    /// mirrored as a second, Proxy row. A proxied exchange still is.
    #[test]
    fn a_scanner_request_in_history_is_in_the_logger_once() {
        let shared = Shared::in_memory();
        {
            let _tool = tool_scope("Scanner");
            log_tool_exchange(
                &shared,
                &SendContext::capture(),
                "example.com",
                80,
                false,
                b"GET /scanned HTTP/1.1\r\nHost: example.com\r\n\r\n",
                &Upstream {
                    resp: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi".to_vec()),
                    ..Default::default()
                },
            );
        }
        let scanned = shared.history.last().expect("listed in history");
        assert_eq!(scanned.source, HistSource::Scanner);
        shared.push_history(HistEntry {
            id: scanned.id + 1,
            method: "GET".into(),
            host: "example.com".into(),
            port: 80,
            path: "/browsed".into(),
            status: "200".into(),
            req_raw: b"GET /browsed HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec().into()),
            ..Default::default()
        });
        sync_logger(&shared);
        sync_logger(&shared);
        let rows: Vec<(String, String)> = log_store(&shared)
            .lock()
            .logger
            .entries
            .iter()
            .map(|e| (e.tool.to_string(), e.path.clone()))
            .collect();
        assert_eq!(
            rows.iter().filter(|(_, path)| path == "/scanned").count(),
            1,
            "{rows:?}"
        );
        assert!(
            rows.contains(&("Scanner".to_string(), "/scanned".to_string())),
            "{rows:?}"
        );
        assert!(
            rows.contains(&("Proxy".to_string(), "/browsed".to_string())),
            "{rows:?}"
        );
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(
            log_store(&shared).lock().seen,
            scanned.id + 1,
            "the mirror moved past both rows"
        );
    }
}
