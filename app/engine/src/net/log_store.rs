//! The Logger's rows, kept by the engine so that they exist without a
//! window: a tool's send is written here as it happens, and the proxy's
//! rows are followed from the HTTP history. The desktop's Logger tab, the
//! project file and the agent tools all read this one store.

use super::*;
use crate::log_expr::{Compiled, Exchange, LoggerRules, RowVerdict};
use webprobe_session::history::{Leaving, ProxyHistory, Row, Shot};
use webprobe_support::body::Body;
use webprobe_support::logger::{CaptureFilter, CaptureRow, Items, LogEntry, Logger};

/// What a history row says of its exchange, for the Logger row that refers
/// to it. Nothing is waited for: the timing of an item whose record is still
/// in a project file is left out, as it was when rows were copies.
fn fill_from(item: &Row, row: &mut LogEntry) {
    row.ts = item.ts;
    row.method = item.method().to_string();
    row.host = item.host().to_string();
    row.port = item.port;
    row.https = item.https;
    row.path = item.path().to_string();
    row.status = item.status().to_string();
    row.resp_len = item.resp_len();
    let content_type = webprobe_support::hist::Listed::content_type(item);
    row.mime = if content_type.is_empty() {
        item.extension().to_string()
    } else {
        content_type
    };
    row.timing = (item.is_in())
        .then(|| webprobe_support::hist::Listed::timing(item))
        .flatten();
}

/// The HTTP history as the Logger's rows are read from it: at one moment,
/// and after every row whose item left the history got its copy. Made by
/// [`LoggerState::items`] only, for as long as one reader goes through rows;
/// not to be kept, as it holds on to the history's rows.
pub struct HistoryItems(Shot);

impl Items for HistoryItems {
    fn fill(&self, hist_id: u64, row: &mut LogEntry) -> bool {
        let item = self.0.row(hist_id);
        item.inspect(|item| fill_from(item, row)).is_some()
    }

    fn messages(&self, hist_id: u64) -> (Option<Body>, Option<Body>) {
        self.0.row(hist_id).map_or((None, None), messages_of)
    }
}

/// The two messages of a history row, for a row of the Logger to keep.
/// Nothing of a project file is read for them, and no handle into one is
/// kept: a file that something still reads from copies every message a
/// save removes. So a message in the on-disk store is its handle, one of a
/// project file that is at hand is put in the store, and one that would
/// have to be read is left out. So is an item whose record is still in the
/// file, which names its messages.
fn messages_of(item: Row) -> (Option<Body>, Option<Body>) {
    let kept = |message: Body| {
        if message.filed_as().is_none() {
            Some(message)
        } else {
            (message.is_at_hand()).then(|| webprobe_support::body::spill(&message))
        }
    };
    if item.is_in() {
        (kept(item.request()), item.response().and_then(kept))
    } else {
        (None, None)
    }
}

/// Rows the history removed, by their ids.
struct Removed(HashMap<u64, Row>);

impl Items for Removed {
    fn fill(&self, hist_id: u64, row: &mut LogEntry) -> bool {
        let item = self.0.get(&hist_id);
        item.inspect(|item| fill_from(item, row)).is_some()
    }

    fn messages(&self, hist_id: u64) -> (Option<Body>, Option<Body>) {
        (self.0.get(&hist_id).cloned()).map_or((None, None), messages_of)
    }
}

/// What left the history, to be copied into the rows that refer to it.
enum Left {
    Rows(Removed),
    All(HistoryItems),
}

/// What the history hands the Logger when rows leave it. Its lock is the
/// last one taken: the history's is held when rows are put here.
#[derive(Default)]
struct Leavers {
    left: Mutex<Vec<Left>>,
    /// Whether a Logger row may refer to a history item. While none does,
    /// nothing that leaves is held on to.
    referred: AtomicBool,
}

/// The Logger and how far it has followed the HTTP history.
pub struct LoggerState {
    /// The rows. A proxied row is read from its history item: go through
    /// [`LoggerState::items`] to read rows.
    pub logger: Logger,
    leavers: Arc<Leavers>,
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
            leavers: Default::default(),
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
    if let Some(store) = shared.tool_state.get::<LogStore>() {
        return store;
    }
    let store = shared.tool_state.get_or_insert::<LogStore>();
    // Made just now (or by another thread, which then asks for the same):
    // from here on the history says which rows leave it, so that the
    // Logger's rows for them keep what they show (#1696).
    let leavers = store.lock().leavers.clone();
    let state = Arc::downgrade(&store.0);
    shared.history.on_leave(Some(Arc::new(move |leaving| {
        if !leavers.referred.load(Ordering::SeqCst) {
            return;
        }
        leavers.left.lock().push(match leaving {
            Leaving::Rows(rows) => Left::Rows(Removed(
                rows.iter().map(|(_, r)| (r.id, r.clone())).collect(),
            )),
            Leaving::All(all) => Left::All(HistoryItems(all.clone())),
        });
        // Copied at once when the Logger is free, so that what left is not
        // held on to; else by the Logger's next reader, before it reads.
        // Not waited for: the Logger's lock is taken before the history's.
        if let Some(state) = state.upgrade()
            && let Some(mut state) = state.try_lock()
        {
            state.settle();
        }
    })));
    store
}

/// The Logger row `id` of `shared`, if it is still retained.
pub fn logger_row(shared: &Shared, id: u64) -> Option<LogEntry> {
    let store = log_store(shared);
    let mut state = store.lock();
    let items = state.items(&shared.history);
    state.logger.get(id, &items)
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
    /// The history for reading the Logger's rows from: [`HistoryItems`].
    pub fn items(&mut self, history: &ProxyHistory) -> HistoryItems {
        // The history first: an item that leaves after this is still in it,
        // and one that left before is copied below.
        let items = HistoryItems(history.shot());
        self.settle();
        items
    }

    /// Give every row whose history item left the history its copy of what
    /// the item said.
    fn settle(&mut self) {
        let left = std::mem::take(&mut *self.leavers.left.lock());
        for left in left {
            match left {
                Left::Rows(rows) => self.logger.detach(&rows, |id| rows.0.contains_key(&id)),
                Left::All(all) => self.logger.detach(&all, |_| true),
            };
        }
        // Not while a row is being made for an item: `follow` says so.
        if !self.logger.refers() {
            self.leavers.referred.store(false, Ordering::SeqCst);
        }
    }

    /// Put the rows of a saved project in the place of those there are.
    /// A row for an item of `history` is read from it again.
    pub fn restore(&mut self, history: &ProxyHistory, rows: impl IntoIterator<Item = LogEntry>) {
        let revision = self.logger.revision.wrapping_add(1);
        let fresh = Logger::new(self.logger.cap);
        let old = std::mem::replace(&mut self.logger, fresh);
        self.logger.revision = revision;
        self.logger.memory_limit = old.memory_limit;
        self.logger.request_cap = old.request_cap;
        self.logger.response_cap = old.response_cap;
        self.logger.capture = old.capture;
        // As in `follow`: said before the history is read.
        self.settle();
        self.leavers.referred.store(true, Ordering::SeqCst);
        let items = HistoryItems(history.shot());
        for row in rows {
            self.logger.push_saved(row, &items);
        }
        self.settle();
    }

    /// The capture filter, when it turns anything away.
    fn filtering(&self) -> Option<CaptureFilter> {
        let capture = &self.logger.capture;
        (capture.capture_enabled && !capture.is_default()).then(|| capture.clone())
    }

    /// Add a row for each proxied exchange that is new in the history, of
    /// the next `limit` rows. Costs the new rows only.
    fn follow(&mut self, shared: &Shared, limit: usize) {
        // Items that left before are settled before an id of theirs is
        // given again.
        self.settle();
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
        // Said before the history is read: an item that is read and then
        // leaves is so held for the row that refers to it.
        self.leavers.referred.store(true, Ordering::SeqCst);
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
            // The row keeps the item's number and what the history does not
            // say of it; the rest is read from the item (#1696).
            self.logger.push_item(
                e.id,
                if in_file { 0 } else { e.req_raw.len() },
                (!in_file).then(|| counted_parameters(&e.req_raw)).flatten(),
                // F-26 (#1317): one exchange, one identity.
                e.item_uuid.clone(),
            );
        }
        // An item that left while its row was made.
        self.settle();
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
    let keep = |b: &[u8], cap: usize| Body::from(&b[..b.len().min(cap)]);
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
    logger_rows(shared)
        .into_iter()
        .filter(|e| e.hist_id.is_none())
        .collect()
}

/// Every row of the Logger, oldest first.
pub fn logger_rows(shared: &Shared) -> Vec<LogEntry> {
    let store = log_store(shared);
    let mut state = store.lock();
    let items = state.items(&shared.history);
    state.logger.rows(.., &items).collect()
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

    /// `rows` as they are once their history items have left: each proxied
    /// row has the two messages of its item, and no longer its number.
    fn left(shared: &Shared, mut rows: Vec<LogEntry>) -> Vec<LogEntry> {
        for row in &mut rows {
            if let Some(item) = row.hist_id.take().and_then(|id| shared.history.get(id)) {
                row.request = Some(item.req_raw.clone());
                row.response = item.resp_raw.clone();
            }
        }
        rows
    }

    fn paths(shared: &Shared) -> Vec<String> {
        logger_rows(shared).into_iter().map(|e| e.path).collect()
    }

    /// F-26 (#1317, design D1): one exchange, one identity, and the row
    /// says what the history item does.
    #[test]
    fn a_followed_row_copies_its_history_item() {
        let shared = Shared::in_memory();
        shared.push_history(item(7, "/a"));
        sync_logger(&shared);
        let e = &logger_rows(&shared)[0];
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

    /// #1696: a proxied row keeps no copy of its history item, and says
    /// what it said after the item is gone: the history is cleared, and the
    /// ids of its items are given out again.
    #[test]
    fn clearing_the_history_leaves_the_loggers_rows_as_they_were() {
        let shared = Shared::in_memory();
        for id in 1..=3 {
            let mut e = item(id, &format!("/{id}?a=1"));
            e.https = id == 2;
            e.timing = Some(webprobe_support::hist::Timing {
                sent_ms: id,
                start_nanos: Some(id * 1_000_000),
                end_nanos: None,
            });
            shared.push_history(e);
        }
        sync_logger(&shared);
        let store = log_store(&shared);
        assert!(store.lock().logger.annotate(2, |m| {
            m.note = "mine".into();
            m.highlight = Some(4);
        }));
        assert!(store.lock().logger.refers(), "read from the history");
        let before = logger_rows(&shared);
        assert_eq!(before.len(), 3);
        assert_eq!(before[1].path, "/2?a=1");
        assert_eq!((before[1].https, before[1].param_count), (true, Some(0)));
        assert_eq!(before[1].timing.map(|t| t.sent_ms), Some(2));
        assert_eq!(before[1].mime, "application/json");
        assert!(before[1].request.is_none(), "read from the item");

        // #2044: its messages too, which the history's store still holds.
        let before = left(&shared, before);
        assert!(before[1].response.as_deref().unwrap().ends_with(b"{}"));
        shared.history.clear();
        assert!(!store.lock().logger.refers(), "each row has its copy");
        assert_eq!(logger_rows(&shared), before);
        // The next exchange takes the id of a cleared one.
        shared.push_history(item(1, "/after"));
        sync_logger(&shared);
        let after = logger_rows(&shared);
        assert_eq!(after[..3], before[..]);
        assert_eq!(
            (after[3].path.as_str(), after[3].hist_id),
            ("/after", Some(1))
        );
        assert_eq!(logger_row(&shared, 2).unwrap().note, "mine");
    }

    /// Deleting one item gives its row a copy and leaves the others reading
    /// theirs; an item that comes back is not read twice.
    #[test]
    fn a_deleted_items_row_is_the_only_one_that_gets_a_copy() {
        let shared = Shared::in_memory();
        (1..=4).for_each(|id| shared.push_history(item(id, &format!("/{id}"))));
        sync_logger(&shared);
        let mut before = logger_rows(&shared);
        before[1] = left(&shared, vec![before[1].clone()]).remove(0);
        let removed = shared.history.remove_where(|e| e.id == 2);
        assert_eq!(logger_rows(&shared), before);
        let own = |shared: &Shared| -> Vec<bool> {
            let store = log_store(shared);
            let state = store.lock();
            // Without a history, only a row of the Logger's own has a path.
            let rows = state.logger.rows(.., &());
            rows.map(|e| !e.path.is_empty()).collect()
        };
        assert_eq!(own(&shared), [false, true, false, false]);
        shared.history.restore(removed);
        before[3] = left(&shared, vec![before[3].clone()]).remove(0);
        shared.history.retain(|e| e.id != 4);
        assert_eq!(logger_rows(&shared), before);
        assert_eq!(own(&shared), [false, true, false, true]);
        // A change of an item that stays is read from it.
        shared.history.update(3, |e| e.status = "418".into());
        assert_eq!(logger_row(&shared, 3).unwrap().status, "418");
    }

    /// Rows leave the history while the Logger is being read: the history
    /// does not wait for the Logger, and the reader copies them first.
    #[test]
    fn items_that_leave_while_the_logger_is_held_are_copied_by_its_reader() {
        let shared = Shared::in_memory();
        (1..=3).for_each(|id| shared.push_history(item(id, &format!("/{id}"))));
        sync_logger(&shared);
        let before = left(&shared, logger_rows(&shared));
        let store = log_store(&shared);
        let mut state = store.lock();
        shared.history.retain(|e| e.id != 1);
        shared.history.clear();
        shared.push_history(item(1, "/another"));
        let items = state.items(&shared.history);
        let rows: Vec<_> = state.logger.rows(.., &items).collect();
        assert_eq!(rows, before);
        assert!(state.leavers.left.lock().is_empty());
    }

    /// The rows of a saved project: one that says what its history item
    /// says is read from it again, any other stays as it was saved.
    #[test]
    fn saved_rows_refer_to_their_history_items_again() {
        let shared = Shared::in_memory();
        (1..=3).for_each(|id| shared.push_history(item(id, &format!("/{id}"))));
        let sent = LogEntry {
            tool: "Repeater".into(),
            path: "/sent".into(),
            ..Default::default()
        };
        log_send(&shared, sent, b"GET /sent HTTP/1.1\r\n\r\n", None);
        let store = log_store(&shared);
        store.lock().logger.annotate(2, |m| m.note = "kept".into());
        let mut saved = logger_rows(&shared);
        // As rows were saved before they referred to an item: no scheme.
        saved.iter_mut().for_each(|row| row.https = false);
        // The item this row was made for is not the one with its number now.
        saved[2].path = "/other".into();
        let opened = Shared::in_memory();
        (1..=3).for_each(|id| opened.push_history(item(id, &format!("/{id}"))));
        let store = log_store(&opened);
        store.lock().restore(&opened.history, saved.clone());
        assert_eq!(logger_rows(&opened), saved);
        assert_eq!(store.lock().logger.next_id, 5);
        let own: Vec<bool> = {
            let state = store.lock();
            let rows = state.logger.rows(.., &());
            rows.map(|e| !e.path.is_empty()).collect()
        };
        assert_eq!(own, [false, false, true, true]);
        let mut cleared = left(&opened, saved[..2].to_vec());
        cleared.extend_from_slice(&saved[2..]);
        opened.history.clear();
        assert_eq!(logger_rows(&opened), cleared);
    }

    /// #2044: what a row keeps of the messages of an item that left. They are
    /// where the history stored them, cut at the Logger's capture sizes and
    /// counted against its memory limit, as a tool's are.
    #[test]
    fn a_row_keeps_the_messages_of_its_item_within_the_loggers_limits() {
        let shared = Shared::in_memory();
        let long = |id: u64, len: usize| {
            let mut e = item(id, &format!("/{id}"));
            let body = vec![b'a' + id as u8; len];
            e.resp_raw = Some([&b"HTTP/1.1 200 OK\r\n\r\n"[..], &body].concat().into());
            e
        };
        (1..=3).for_each(|id| shared.push_history(long(id, 3_000)));
        sync_logger(&shared);
        let store = log_store(&shared);
        store.lock().logger.response_cap = 2_000;
        let stored = shared.history.get(2).unwrap().resp_raw.unwrap();
        assert!(stored.is_stored(), "in the on-disk store");
        shared.history.clear();
        let rows = logger_rows(&shared);
        let kept = rows[1].response.clone().unwrap();
        assert_eq!(kept.len(), 2_000);
        assert_eq!(kept[..], stored[..2_000]);
        assert!(rows[1].truncated && rows[1].hist_id.is_none());
        // The same place in the store, not a copy of the bytes.
        assert_eq!(
            kept.stored_key().map(|(segment, at, _)| (segment, at)),
            stored.stored_key().map(|(segment, at, _)| (segment, at))
        );
        assert_eq!(
            rows[1].request.as_deref(),
            Some(&b"GET / HTTP/1.1\r\n\r\n"[..])
        );
        // Past the memory limit the oldest rows lose their messages.
        (4..=6).for_each(|id| shared.push_history(long(id, 1_000)));
        sync_logger(&shared);
        store.lock().logger.memory_limit = 2_500;
        shared.history.clear();
        let held: Vec<bool> = (logger_rows(&shared).iter())
            .map(|row| row.response.is_some())
            .collect();
        assert_eq!(held, [false, false, false, false, true, true]);
        assert_eq!(paths(&shared), ["/1", "/2", "/3", "/4", "/5", "/6"]);
    }

    /// #2044: the messages of a row whose item left are read by everything
    /// that reads a row: the filter expression, and the export with bodies.
    #[test]
    fn the_messages_of_an_item_that_left_are_read_from_its_row() {
        let shared = Shared::in_memory();
        (1..=2).for_each(|id| shared.push_history(item(id, &format!("/{id}"))));
        sync_logger(&shared);
        // Another project's rows take the place of these.
        shared.history.replace_all(vec![item(1, "/other")]);
        let row = logger_row(&shared, 1).unwrap();
        assert_eq!(row.path, "/1");
        let rules = LoggerRules {
            expression: "response.body contains \"{}\"".into(),
            ..Default::default()
        };
        let verdict = evaluate_logger_row(&shared, &Compiled::new(&rules), &row);
        assert!(verdict.keep, "the response is the row's own");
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
        let rows = logger_rows(&shared);
        let counts: Vec<_> = rows.iter().map(|e| e.param_count).collect();
        assert_eq!(counts, [Some(4), Some(4), None]);
        assert_eq!(rows[0].timing, Some(timing));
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
        let rows = logger_rows(&shared);
        assert_eq!(rows.len(), 5);
        let row = &rows[0];
        assert_eq!(
            (row.mime.as_str(), row.resp_len),
            ("application/json", length)
        );
        assert_eq!(row.hist_id, Some(1));
        let _ = std::fs::remove_file(&path);
    }

    /// #2044: the items of an opened project leave. Nothing of the file is
    /// read for it, and no row keeps a handle into the file: a row has the
    /// messages that were at hand, as copies in the store, and none that
    /// were still to be read from the file.
    #[test]
    fn the_items_of_an_opened_project_leave_without_their_file_being_read() {
        let name = format!(
            "wp-logger-left-{}-{:016x}.wpdb",
            std::process::id(),
            rand::random::<u64>()
        );
        let path = std::env::temp_dir().join(name);
        let saved = Shared::in_memory();
        // More than are read in when a project is opened, and than the
        // Logger lists.
        let n = 6_000;
        // Each item has messages of its own: a project keeps one copy of
        // messages that are the same.
        saved.history.extend((1..=n).map(|id| {
            let mut e = item(id, "/p");
            e.req_raw = format!("GET /p HTTP/1.1\r\nX-Item: {id}\r\n\r\n").into();
            e.resp_raw = Some(format!("HTTP/1.1 200 OK\r\n\r\nitem {id}").into());
            e
        }));
        let response = saved.history.get(n).unwrap().resp_raw.unwrap().to_vec();
        crate::project::save(&path, &crate::project::capture_engine(&saved)).unwrap();
        let data = crate::project::open(&path).unwrap();
        let shared = Shared::in_memory();
        let ready = crate::project::prepare_history(&data);
        shared.history.replace_with(ready);
        while sync_logger_for_a_frame(&shared) {}
        // The newest item was looked at: its messages are at hand.
        let shown = shared.history.entry(n).unwrap();
        shown.req_raw.read_ahead();
        shown.resp_raw.as_ref().unwrap().read_ahead();
        drop(shown);
        #[cfg(debug_assertions)]
        let reads = crate::project::db::reads_here();
        shared.history.clear();
        #[cfg(debug_assertions)]
        assert_eq!(crate::project::db::reads_here(), reads);
        let rows = logger_rows(&shared);
        assert_eq!(rows.len(), webprobe_support::logger::DEFAULT_CAP);
        assert!(
            rows.iter()
                .all(|row| row.path == "/p" && row.hist_id.is_none())
        );
        let (first, last) = (&rows[0], &rows[rows.len() - 1]);
        assert!(first.request.is_none() && first.response.is_none());
        assert_eq!(last.response.as_ref().unwrap()[..], response[..]);
        let messages = (rows.iter()).flat_map(|row| [row.request.as_ref(), row.response.as_ref()]);
        assert!(
            messages
                .flatten()
                .all(|message| message.filed_as().is_none()),
            "no row holds the project file open"
        );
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
            let rows = logger_rows(&shared).into_iter();
            rows.map(|e| e.path).collect()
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
        let rows: Vec<(String, String)> = logger_rows(&shared)
            .into_iter()
            .map(|e| (e.tool, e.path))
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
