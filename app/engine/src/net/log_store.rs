//! The Logger's rows, kept by the engine so that they exist without a
//! window: a tool's send is written here as it happens, and the proxy's
//! rows are followed from the HTTP history. The desktop's Logger tab, the
//! project file and the agent tools all read this one store.

use super::*;
use crate::log_expr::{Compiled, Exchange, LoggerRules, RowVerdict};
use webprobe_support::logger::{CaptureFilter, CaptureRow, LogEntry, Logger};

/// The Logger and how far it has followed the HTTP history.
pub struct LoggerState {
    pub logger: Logger,
    /// Burp's "Logging on" switch: while off, traffic makes no rows, and
    /// what passed meanwhile is not added later.
    pub on: bool,
    /// Highest history id already looked at.
    pub seen: u64,
    /// Rows up to this id were looked at before the history was last read
    /// from its start. Not `seen`: a request that ends after a later one
    /// comes with a lower id than what was seen, and is new.
    known: u64,
    /// `ProxyHistory::loads` of the history followed.
    loads: u64,
    at: webprobe_session::history::Cursor,
    /// NX-14: the filter expression, highlight rules and extra columns.
    /// Shared so that a view can key its rows by them without a copy.
    pub rules: Arc<LoggerRules>,
    /// Bumped when the rows are replaced by a loaded project's, which are
    /// not new traffic to the continuous export.
    pub loaded: u64,
}

impl Default for LoggerState {
    fn default() -> Self {
        LoggerState {
            logger: Logger::default(),
            on: true,
            seen: 0,
            known: 0,
            loads: 0,
            at: Default::default(),
            rules: Default::default(),
            loaded: 0,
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

/// What `compiled` says about `row`. A proxied row's messages are read from
/// its history item, and only when the rules look at them. Call it without
/// the Logger's lock: a stored body may be read from disk.
pub fn evaluate_logger_row(shared: &Shared, compiled: &Compiled, row: &LogEntry) -> RowVerdict {
    let item = row
        .hist_id
        .filter(|_| compiled.needs_history())
        .and_then(|id| shared.history.entry(id));
    let exchange = match &item {
        Some(i) => Exchange::new(row, i.https, Some(&i.req_raw), i.resp_raw.as_deref()),
        None => Exchange::new(
            row,
            row.https,
            row.request.as_deref(),
            row.response.as_deref(),
        ),
    };
    compiled.evaluate(&exchange)
}

/// Bring the Logger up to date with the HTTP history.
pub fn sync_logger(shared: &Shared) {
    log_store(shared).lock().follow(shared, usize::MAX);
}

/// The most rows [`sync_logger_for_a_frame`] adds.
const FRAME_ROWS: usize = 1_000;

/// [`sync_logger`] for a front end that calls it on every frame: a project
/// just loaded takes several calls. True while there is more to add.
pub fn sync_logger_for_a_frame(shared: &Shared) -> bool {
    let store = log_store(shared);
    let mut state = store.lock();
    state.follow(shared, FRAME_ROWS);
    shared.history.unread(&state.at).is_none_or(|n| n > 0)
}

impl LoggerState {
    /// The capture filter, when it turns anything away.
    fn filtering(&self) -> Option<CaptureFilter> {
        let capture = &self.logger.capture;
        (capture.capture_enabled && !capture.is_default()).then(|| capture.clone())
    }

    /// Add a row for each proxied exchange that is new in the history, of
    /// the next `limit` rows. Costs the new rows only.
    fn follow(&mut self, shared: &Shared, limit: usize) {
        let (loads, max_id) = (shared.history.loads(), shared.history.max_id());
        if max_id < self.seen {
            // Another project's rows, all of them new, or the newest rows
            // were deleted and their ids are given out again.
            self.seen = if loads == self.loads { max_id } else { 0 };
        }
        self.loads = loads;
        if shared.history.unread(&self.at).is_none() {
            // Earlier rows changed: read again from the start.
            self.at = Default::default();
        }
        if self.at == Default::default() {
            self.known = self.seen;
        }
        let mut left = limit;
        // Some at a time: the items are read whole, and a long history's do
        // not fit in memory.
        while left > 0 && shared.history.unread(&self.at).is_some_and(|n| n > 0) {
            let step = left.min(FRAME_ROWS);
            if !self.follow_some(shared, step) {
                return;
            }
            left -= step;
        }
    }

    /// False when rows were removed just now, which is for the next call to
    /// sort out.
    fn follow_some(&mut self, shared: &Shared, limit: usize) -> bool {
        let (known, on) = (self.known, self.on);
        let mut newest = self.seen;
        let mut pick = |e: &webprobe_session::history::Row| {
            newest = newest.max(e.id);
            // #1666: a Scanner or crawl request listed in history has its
            // own row, from the send; its history row would list it twice.
            (on && e.id > known && e.source.is_proxy()).then(|| {
                // Not waited for in a frame when a project was opened just
                // now: only the item's identity is then missing.
                let content_type = webprobe_support::hist::Listed::content_type(e);
                (e.listed(), e.is_in(), content_type)
            })
        };
        let new = shared.history.read_some(&mut self.at, limit, &mut pick);
        self.seen = newest;
        let Some(new) = new else {
            return false;
        };
        let filter = self.filtering();
        for (e, is_in, content_type) in new {
            // The messages of an opened project are in its file (DL-6). They
            // are not read for a row, and not for every row at once: this
            // runs in a frame.
            let messages = [Some(&e.req_raw), e.resp_raw.as_ref()];
            let in_file =
                !is_in || (messages.into_iter().flatten()).any(|body| body.filed_as().is_some());
            let mime = if !in_file {
                response_mime(&e)
            } else if content_type.is_empty() {
                e.extension.clone()
            } else {
                content_type
            };
            // An exchange the capture filter turns away never becomes a row
            // and is not looked at again. Its search term is for traffic as
            // it is captured, which what is in the file was before.
            if let Some(capture) = &filter {
                let mut row = CaptureRow {
                    tool: "Proxy",
                    status: &e.status,
                    mime: &mime,
                    in_scope: shared
                        .scope
                        .lock()
                        .in_scope_exchange(e.https, &e.host, e.port, &e.path),
                    parameterized: e.params,
                    request: &[],
                    response: &[],
                };
                let accepted = if in_file {
                    capture.accepts_listed(&row)
                } else {
                    row.request = &e.req_raw;
                    row.response = e.resp_raw.as_deref().unwrap_or_default();
                    capture.accepts(&row)
                };
                if !accepted {
                    continue;
                }
            }
            self.logger.push(LogEntry {
                ts: e.ts,
                tool: "Proxy".to_string(),
                req_len: if in_file { 0 } else { e.req_raw.len() },
                resp_len: match &e.resp_raw {
                    Some(resp) if !in_file => resp.len(),
                    _ => e.resp_len,
                },
                method: e.method.clone(),
                host: e.host.clone(),
                port: e.port,
                path: e.path.clone(),
                status: e.status.clone(),
                mime,
                source: "proxy".to_string(),
                timing: e.timing,
                param_count: (!in_file).then(|| counted_parameters(&e.req_raw)).flatten(),
                hist_id: Some(e.id),
                // F-26 (#1317): one exchange, one identity.
                item_uuid: e.item_uuid.clone(),
                ..Default::default()
            });
        }
        true
    }
}

/// The Logger's Param count. `None` for a request too long to be read for it.
fn counted_parameters(request: &[u8]) -> Option<u32> {
    const LONGEST: usize = 64 << 10;
    let short = request.len() <= LONGEST;
    short.then(|| webprobe_support::organizer::parameter_count(request) as u32)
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
    row.param_count = counted_parameters(request);
    row.request = Some(keep(request, request_cap));
    row.response = response.map(|r| keep(r, response_cap));
    let mut state = store.lock();
    // The proxied exchanges that came first are listed first.
    state.follow(shared, usize::MAX);
    state.logger.push(row);
}

/// The rows of the tools' own sends, oldest first.
#[cfg(any(test, feature = "test-support"))]
pub fn tool_rows(shared: &Shared) -> Vec<LogEntry> {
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

    /// UG-19: what the Logger's Param count and Start response timer show, for
    /// both kinds of row.
    #[test]
    fn a_row_has_the_number_of_parameters_and_the_time_of_its_exchange() {
        let shared = Shared::in_memory();
        let timing = webprobe_support::hist::Timing {
            sent_ms: 5,
            start_nanos: Some(7_000_000),
            end_nanos: None,
        };
        let request = b"POST /a?x=1&y=2 HTTP/1.1\r\nCookie: s=1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nb=2";
        let mut proxied = item(1, "/a?x=1&y=2");
        proxied.req_raw = request.to_vec().into();
        proxied.timing = Some(timing);
        shared.push_history(proxied);
        log_send(&shared, LogEntry::default(), request, None);
        let long = [&request[..], &[b'x'; 70_000]].concat();
        log_send(&shared, LogEntry::default(), &long, None);
        let store = log_store(&shared);
        let store = store.lock();
        let counts: Vec<_> = (store.logger.entries.iter())
            .map(|e| e.param_count)
            .collect();
        assert_eq!(counts, [Some(4), Some(4), None]);
        assert_eq!(store.logger.entries[0].timing, Some(timing));
    }

    #[test]
    fn a_request_that_ends_after_a_later_one_is_logged() {
        let shared = Shared::in_memory();
        shared.push_history(item(2, "/quick"));
        sync_logger(&shared);
        shared.push_history(item(1, "/slow"));
        sync_logger(&shared);
        assert_eq!(paths(&shared), ["/quick", "/slow"]);
    }

    #[test]
    fn deleting_history_rows_does_not_log_the_others_again() {
        let shared = Shared::in_memory();
        for id in 1..=4 {
            shared.push_history(item(id, &format!("/{id}")));
        }
        sync_logger(&shared);
        let all = ["/1", "/2", "/3", "/4"];
        for gone in [4, 1] {
            shared.history.remove_where(|e| e.id == gone);
            sync_logger(&shared);
            assert_eq!(paths(&shared), all, "after deleting {gone}");
        }
        // The next row takes the id of the deleted one, and is new.
        shared.push_history(item(4, "/new"));
        sync_logger(&shared);
        assert_eq!(paths(&shared).last().unwrap(), "/new");
        shared.history.clear();
        sync_logger(&shared);
        shared.push_history(item(1, "/first"));
        sync_logger(&shared);
        assert_eq!(paths(&shared).last().unwrap(), "/first");
        assert_eq!(paths(&shared).len(), 6);
    }

    #[test]
    fn a_long_history_is_taken_in_over_several_frames() {
        let shared = Shared::in_memory();
        let n = FRAME_ROWS as u64 + 10;
        shared.history.extend((1..=n).map(|id| item(id, "/p")));
        assert!(sync_logger_for_a_frame(&shared));
        assert_eq!(paths(&shared).len(), FRAME_ROWS);
        assert!(!sync_logger_for_a_frame(&shared));
        assert_eq!(paths(&shared).len(), n as usize);
    }

    /// The Logger lists the items of an opened project without reading their
    /// messages, a million of which would be read in the frames after it.
    #[test]
    fn the_items_of_an_opened_project_are_listed_without_their_messages() {
        let name = format!(
            "wp-logger-{}-{:016x}.wpdb",
            std::process::id(),
            rand::random::<u64>()
        );
        let path = std::env::temp_dir().join(name);
        let saved = Shared::in_memory();
        saved.history.extend((1..=5).map(|id| item(id, "/p")));
        let length = saved.history.get(1).unwrap().resp_raw.unwrap().len();
        crate::project::save(&path, &crate::project::capture_engine(&saved)).unwrap();
        let data = crate::project::open(&path).unwrap();
        let shared = Shared::in_memory();
        let ready = crate::project::prepare_history(&data);
        shared.history.replace_with(ready);
        // A term none of them has: it is for traffic as it comes in.
        log_store(&shared).lock().logger.capture.by_search.term = "nowhere".into();
        #[cfg(debug_assertions)]
        let reads = crate::project::db::reads_here();
        while sync_logger_for_a_frame(&shared) {}
        #[cfg(debug_assertions)]
        assert_eq!(crate::project::db::reads_here(), reads);
        let store = log_store(&shared);
        let state = store.lock();
        assert_eq!(state.logger.entries.len(), 5);
        let row = &state.logger.entries[0];
        assert_eq!(
            (row.mime.as_str(), row.resp_len),
            ("application/json", length)
        );
        assert_eq!(row.hist_id, Some(1));
        let _ = std::fs::remove_file(&path);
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
