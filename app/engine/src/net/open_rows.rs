//! Requests that the proxy has taken and not finished (#2398). Proxy history
//! shows them above its rows, without a number: a request gets its row, and
//! the row its number, when it is over. So the project file, the search
//! index, the site map and the live tasks see one finished exchange.
use super::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use webprobe_support::ext::Annotations;

/// Open requests have ids from here on, which no row of the history has.
const FIRST: u64 = 1 << 63;

/// Most requests are over sooner, and a table that showed them would flicker.
pub const SHOWN_AFTER: Duration = Duration::from_millis(200);

/// How many finished requests are remembered for [`OpenRows::became`].
const ENDED: usize = 256;

/// In [`Rows::closed`]: of no history, so nothing is written for it.
const NO_ROW_YET: (u64, u64) = (0, u64::MAX);

/// Whether a table's `id` is that of an open request.
pub fn is_open_row(id: u64) -> bool {
    id >= FIRST
}

/// How far an open request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStage {
    /// With interception, the rules or an extension.
    Taken,
    Sent,
    /// Its response is with interception or an extension.
    Answered,
}

impl OpenStage {
    /// For the Notes column.
    pub fn label(self) -> &'static str {
        match self {
            OpenStage::Taken => "Not sent yet",
            OpenStage::Sent => "Sent, no complete response yet",
            OpenStage::Answered => "Response not passed on yet",
        }
    }

    /// The note of its row when the project closes before it is over.
    fn closed(self) -> &'static str {
        match self {
            OpenStage::Taken => "Not sent when the project was closed",
            OpenStage::Sent => "No complete response when the project was closed",
            OpenStage::Answered => "Response not passed on when the project was closed",
        }
    }
}

struct Open {
    since: Instant,
    ts: u64,
    stage: OpenStage,
    to: (String, u16),
    https: bool,
    listener: u16,
    request: Vec<u8>,
    /// Counts the changes of the request.
    version: u64,
    /// Made when a table asks for it: most requests are over before.
    entry: std::sync::OnceLock<HistEntry>,
}

impl Open {
    fn entry(&self, id: u64) -> &HistEntry {
        self.entry.get_or_init(|| {
            let request = webprobe_codec::codec::normalize_request(&self.request);
            let parts = util::parse_http(&request);
            let mut e = HistEntry {
                id,
                ts: self.ts,
                method: parts.method.clone(),
                host: self.to.0.clone(),
                port: self.to.1,
                https: self.https,
                path: path_of(&parts),
                listener_port: self.listener,
                req_raw: request.to_vec().into(),
                ..Default::default()
            };
            (e.params, e.extension, ..) = derive_history_fields(&e);
            e
        })
    }
}

#[derive(Default)]
struct Rows {
    /// How many there have been.
    count: u64,
    open: BTreeMap<u64, Open>,
    /// Finished ones and the rows they became, the latest last.
    ended: VecDeque<(u64, u64)>,
    /// Those that a closing project took: the row, and the history it is in.
    closed: HashMap<u64, (u64, u64)>,
}

/// The open requests of a proxy.
#[derive(Default)]
pub struct OpenRows {
    all: Mutex<Rows>,
}

crate::net::tool_slot!(
    /// The proxy's open requests.
    pub OpenRowsSlot(OpenRows)
);

/// An open request as a table shows it.
pub struct ShownOpen {
    pub entry: HistEntry,
    pub stage: OpenStage,
}

impl OpenRows {
    /// The requests that have been open for `age`, newest first.
    pub fn shown(&self, age: Duration) -> Vec<ShownOpen> {
        let rows = self.all.lock();
        (rows.open.iter().rev())
            .filter(|(_, open)| open.since.elapsed() >= age)
            .map(|(id, open)| ShownOpen {
                entry: open.entry(*id).clone(),
                stage: open.stage,
            })
            .collect()
    }

    /// Whether one was taken so lately that a table may not have shown it.
    pub fn any_new(&self) -> bool {
        let rows = self.all.lock();
        (rows.open.values()).any(|open| open.since.elapsed() < SHOWN_AFTER * 5)
    }

    pub fn get(&self, id: u64) -> Option<HistEntry> {
        let rows = self.all.lock();
        rows.open.get(&id).map(|open| open.entry(id).clone())
    }

    /// Changes when the request of `id` does.
    pub fn version(&self, id: u64) -> u64 {
        self.all.lock().open.get(&id).map_or(0, |open| open.version)
    }

    /// The history row that the open request `id` became.
    pub fn became(&self, id: u64) -> Option<u64> {
        let rows = self.all.lock();
        (rows.ended.iter())
            .find(|(open, _)| *open == id)
            .map(|(_, row)| *row)
    }
}

/// One open request. The table shows it until this is dropped.
pub(super) struct OpenRow {
    rows: OpenRowsSlot,
    id: u64,
}

impl OpenRow {
    /// Show `request` for `to` from now on. None for what gets no row, or gets
    /// it at once: traffic that is not logged, and a WebSocket's handshake.
    pub(super) fn new(
        shared: &Shared,
        request: &[u8],
        to: &(String, u16),
        https: bool,
        listener: u16,
    ) -> Option<Self> {
        let parts = util::parse_http(request);
        let upgrade = util::get_header(&parts.headers, "Upgrade");
        if upgrade.is_some_and(|to| to.eq_ignore_ascii_case("websocket"))
            || not_logged(shared, (to.0.as_str(), to.1, https), &path_of(&parts))
        {
            return None;
        }
        let rows = shared.open_rows();
        let id = {
            let mut rows = rows.all.lock();
            let id = FIRST + rows.count;
            rows.count += 1;
            let open = Open {
                since: Instant::now(),
                ts: util::now_secs(),
                stage: OpenStage::Taken,
                to: to.clone(),
                https,
                listener,
                request: request.to_vec(),
                version: 0,
                entry: Default::default(),
            };
            rows.open.insert(id, open);
            id
        };
        shared.wake_beside();
        Some(OpenRow { rows, id })
    }

    /// It goes to its server as `request`, for `to`.
    pub(super) fn sent(&self, request: &[u8], to: (&str, u16)) {
        if let Some(open) = self.rows.all.lock().open.get_mut(&self.id) {
            open.stage = OpenStage::Sent;
            if open.request != request || (open.to.0.as_str(), open.to.1) != to {
                open.request = request.to_vec();
                open.to = (to.0.to_string(), to.1);
                open.version += 1;
                open.entry = Default::default();
            }
        }
    }

    pub(super) fn answered(&self) {
        if let Some(open) = self.rows.all.lock().open.get_mut(&self.id) {
            open.stage = OpenStage::Answered;
        }
    }

    /// Write its row. A closing project has one already ([`close_open_rows`]):
    /// `write` puts the finished exchange in its place, unless that project is
    /// gone. The row's id, and 0 without one.
    pub(super) fn finish(&self, shared: &Shared, write: impl FnOnce() -> u64) -> u64 {
        let closed = self.rows.all.lock().closed.remove(&self.id);
        if let Some((row, history)) = closed {
            if history != shared.history.loads() {
                return 0;
            }
            shared.history.remove_where(|e| e.id == row);
        }
        let row = write();
        let mut rows = self.rows.all.lock();
        rows.open.remove(&self.id);
        if row != 0 {
            rows.ended.push_back((self.id, row));
            if rows.ended.len() > ENDED {
                rows.ended.pop_front();
            }
        }
        row
    }
}

impl Drop for OpenRow {
    fn drop(&mut self) {
        let mut rows = self.rows.all.lock();
        rows.open.remove(&self.id);
        rows.closed.remove(&self.id);
    }
}

/// The project is about to be saved for the last time: requests that are
/// still open get their rows now, with a note that says how far they were.
pub fn close_open_rows(shared: &Shared) {
    let rows = shared.open_rows();
    let open = {
        let mut rows = rows.all.lock();
        let open = std::mem::take(&mut rows.open);
        // One that is over before its row is there leaves it as it is.
        rows.closed.extend(open.keys().map(|id| (*id, NO_ROW_YET)));
        open
    };
    for (id, open) in open {
        let ann = Annotations {
            origin: Some(open.to.clone()),
            ..Default::default()
        };
        let row = record_entry(
            shared,
            &open.request,
            None,
            Some(open.stage.closed().into()),
            open.to.1,
            open.https,
            open.listener,
            false,
            &ann,
            true,
            Originals::default(),
        );
        if let Some(closed) = rows.all.lock().closed.get_mut(&id) {
            *closed = (row, shared.history.loads());
        }
    }
}
