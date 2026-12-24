//! Proxy WebSockets history (R-07): every message as bytes with its kind
//! (text, binary, ping, pong, close, handshake), owned by one type with
//! private rows. Payloads are `body::Body`, so large ones live in the
//! on-disk store, not in RAM. Readers ask for what they need (`walk`, `newest`,
//! `select`, `row`): none of them can run code of its own while the lock is
//! held. The view checks a cheap `stamp` instead of reading the history each
//! frame.

use std::ops::{ControlFlow, Deref};
use std::sync::atomic::{AtomicU64, Ordering};
use webprobe_support::sync::RwLock;

use crate::follow::{Change, Followed, Follower};
use crate::rows::{self, BATCH};

use webprobe_support::body::Body;

/// One WebSocket message (or the upgrade handshake) seen by the Proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsEntry {
    pub id: u64,
    pub ts: u64,
    pub host: String,
    /// "client -> server", "server -> client" or "handshake".
    pub direction: String,
    /// "text", "binary", "ping", "pong", "close", "request"/"response"
    /// (handshake), or a note for a frame that was not captured.
    pub opcode: String,
    /// The message bytes, exactly as sent (inflated when the connection
    /// used permessage-deflate).
    pub payload: Body,
    /// The connection the message belongs to (0: unknown, older projects).
    pub socket: u64,
}

/// A message of the history, shared with whoever looks at it.
pub type WsRow = std::sync::Arc<WsEntry>;

impl WsEntry {
    /// The payload as text (lossy for binary data; display only).
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.payload)
    }

    pub fn is_binary(&self) -> bool {
        self.opcode == "binary"
    }
}

/// Keep at most this many rows after each batch eviction. Evicting 1024 at
/// once avoids an O(n) front removal for every message.
pub const MAX_WS_HISTORY_ROWS: usize = 100_000;
const EVICT_BATCH: usize = 1024;

#[derive(Default)]
pub struct WsHistory {
    rows: RwLock<Vec<WsRow>>,
    stamp: AtomicU64,
    /// Bumped when the rows were replaced as a whole or cleared: what comes
    /// next is another history, and a walk of the one before ends.
    loads: AtomicU64,
    /// How many of the oldest rows went for the bound since then.
    evicted: AtomicU64,
    /// Payload bytes kept in memory (not in the body store), for the bound.
    inline_bytes: AtomicU64,
    follower: Followed<WsEntry>,
}

/// How far a reader has followed the history: see [`WsHistory::read_new`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WsCursor {
    /// Which history it is.
    loads: u64,
    /// The messages read, those that have gone since included.
    read: u64,
}

fn inline_len(b: &Body) -> u64 {
    if b.is_stored() { 0 } else { b.len() as u64 }
}

/// Drop the oldest batch when the bound is exceeded, returning their inline
/// byte count so the memory accounting stays exact.
fn bound_rows(rows: &mut Vec<WsRow>) -> u64 {
    if rows.len() <= MAX_WS_HISTORY_ROWS + EVICT_BATCH {
        return 0;
    }
    let excess = rows.len() - MAX_WS_HISTORY_ROWS;
    let released = rows
        .iter()
        .take(excess)
        .map(|e| inline_len(&e.payload))
        .sum();
    rows.drain(..excess);
    released
}

impl rows::Numbered for WsEntry {
    fn number(&self) -> u64 {
        self.id
    }
}

impl rows::Batched for WsHistory {
    type List = Vec<WsRow>;

    fn held(&self) -> impl Deref<Target = Vec<WsRow>> {
        self.rows.read()
    }

    fn generation(&self) -> u64 {
        self.loads.load(Ordering::SeqCst)
    }
}

impl WsHistory {
    /// Which load of the history this is: it changes when another project's
    /// messages take the place of these.
    pub fn loads(&self) -> u64 {
        self.loads.load(Ordering::SeqCst)
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Tell `follower` of every change from now on, and first of the rows
    /// after the first `known`; `None` ends that. Rows dropped for the
    /// bound are not told.
    pub fn follow(&self, known: usize, follower: Option<Follower<WsEntry>>) {
        let rows = self.rows.write();
        self.follower
            .set(follower, rows.iter().skip(known).cloned());
    }

    /// Add a message; its payload moves to the body store when large.
    pub fn push(&self, mut e: WsEntry) {
        e.payload = webprobe_support::body::spill(&e.payload);
        self.inline_bytes
            .fetch_add(inline_len(&e.payload), Ordering::Relaxed);
        let mut rows = self.rows.write();
        let e: WsRow = e.into();
        self.follower.tell(|| Change::Put(e.clone()));
        rows.push(e);
        let before = rows.len();
        let released = bound_rows(&mut rows);
        let evicted = before - rows.len();
        self.evicted.fetch_add(evicted as u64, Ordering::SeqCst);
        drop(rows);
        self.inline_bytes.fetch_sub(released, Ordering::Relaxed);
        self.stamp.fetch_add(1, Ordering::SeqCst);
    }

    /// Replace everything (a project was loaded).
    pub fn set_all(&self, rows: Vec<WsEntry>) {
        let rows: Vec<WsRow> = rows
            .into_iter()
            .map(|mut e| {
                e.payload = webprobe_support::body::spill(&e.payload);
                e.into()
            })
            .collect();
        let mut rows = rows;
        bound_rows(&mut rows);
        self.inline_bytes.store(
            rows.iter().map(|e| inline_len(&e.payload)).sum(),
            Ordering::Relaxed,
        );
        let mut held = self.rows.write();
        self.follower.tell(|| Change::Replaced(rows.clone()));
        *held = rows;
        self.evicted.store(0, Ordering::SeqCst);
        self.loads.fetch_add(1, Ordering::SeqCst);
        drop(held);
        self.stamp.fetch_add(1, Ordering::SeqCst);
    }

    pub fn clear(&self) {
        self.set_all(Vec::new());
    }

    pub fn len(&self) -> usize {
        self.rows.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Changes whenever the history changes: views redo their row list only then.
    pub fn stamp(&self) -> u64 {
        self.stamp.load(Ordering::SeqCst)
    }

    /// Payload bytes held in memory (the rest is in the body store).
    pub fn inline_bytes(&self) -> u64 {
        self.inline_bytes.load(Ordering::Relaxed)
    }
}

/// How each question about the history is asked. In all of them `keep` and
/// `f` run with no lock held, so they may take their time, take other locks
/// and record messages.
impl WsHistory {
    /// Give `f` each message, oldest first, until it breaks or the messages
    /// there were at the start are done. Another history loaded meanwhile ends
    /// it.
    pub fn walk(&self, f: impl FnMut(&WsRow) -> ControlFlow<()>) {
        self.walk_by(BATCH, f);
    }

    /// [`Self::walk`] with `batch_size` handles taken at a time: a small number
    /// for a reader that spends long on each message, so that it soon sees
    /// that the history was cleared.
    pub fn walk_by(&self, batch_size: usize, f: impl FnMut(&WsRow) -> ControlFlow<()>) {
        rows::walk_up(self, batch_size, f);
    }

    /// Give `f` each message, newest first, until it breaks. Messages recorded
    /// meanwhile are not given; another history loaded meanwhile ends it.
    pub fn walk_newest(&self, f: impl FnMut(&WsRow) -> ControlFlow<()>) {
        rows::walk_down(self, f);
    }

    /// The place before the first message.
    pub fn start(&self) -> WsCursor {
        WsCursor {
            loads: self.loads.load(Ordering::SeqCst),
            read: 0,
        }
    }

    /// How many messages [`Self::read_new`] has yet to read from `at`; `None`
    /// when another history was loaded.
    pub fn unread(&self, at: &WsCursor) -> Option<usize> {
        let rows = self.rows.read();
        let evicted = self.evicted.load(Ordering::SeqCst);
        let end = evicted + rows.len() as u64;
        (at.loads == self.loads.load(Ordering::SeqCst))
            .then(|| (end - at.read.clamp(evicted, end)) as usize)
    }

    /// The id of the oldest message there is.
    pub fn oldest(&self) -> Option<u64> {
        self.rows.read().first().map(|e| e.id)
    }

    /// What `pick` takes from the messages since `at`, oldest first; `at` moves
    /// to the end. `None` when another history was loaded: `at` is at its start,
    /// and the reader drops what it has. When that happens while it reads, it
    /// returns what it has, and the next call says `None`.
    pub fn read_new<T>(
        &self,
        at: &mut WsCursor,
        mut pick: impl FnMut(&WsRow) -> Option<T>,
    ) -> Option<Vec<T>> {
        let mut new = Vec::new();
        let mut end = None;
        loop {
            let batch = {
                let rows = self.rows.read();
                if at.loads != self.loads.load(Ordering::SeqCst) {
                    if end.is_some() {
                        return Some(new);
                    }
                    *at = self.start();
                    return None;
                }
                let evicted = self.evicted.load(Ordering::SeqCst);
                let end = *end.get_or_insert(evicted + rows.len() as u64);
                let from = at.read.max(evicted);
                if from >= end {
                    return Some(new);
                }
                at.read = end.min(from + BATCH as u64);
                rows[(from - evicted) as usize..(at.read - evicted) as usize].to_vec()
            };
            new.extend(batch.iter().filter_map(&mut pick));
        }
    }

    /// The newest `limit` messages that `keep` accepts, newest first.
    pub fn newest(&self, limit: usize, mut keep: impl FnMut(&WsEntry) -> bool) -> Vec<WsRow> {
        let mut out = Vec::new();
        if limit > 0 {
            self.walk_newest(|e| {
                if keep(e) {
                    out.push(e.clone());
                }
                if out.len() < limit {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            });
        }
        out
    }

    /// The messages `keep` accepts, oldest first.
    pub fn select(&self, mut keep: impl FnMut(&WsEntry) -> bool) -> Vec<WsRow> {
        let mut out = Vec::new();
        self.walk(|e| {
            if keep(e) {
                out.push(e.clone());
            }
            ControlFlow::Continue(())
        });
        out
    }

    /// The upgrade request recorded for connection `socket`, when it is still
    /// in the history. A socket of 0 is no connection.
    pub fn upgrade_request(&self, socket: u64) -> Option<WsRow> {
        let mut found = None;
        self.walk(|e| {
            if socket != 0
                && e.socket == socket
                && e.direction == "handshake"
                && e.opcode == "request"
            {
                found = Some(e.clone());
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        found
    }

    /// The message with `id` (payload handles are cheap to copy).
    pub fn row(&self, id: u64) -> Option<WsRow> {
        let rows = self.rows.read();
        rows::index_of(&*rows, id).map(|i| rows[i].clone())
    }

    /// Every message as the history was at one moment, oldest first: for a
    /// save, which must be of one state. It holds the lock for the whole list,
    /// so every other reader uses one of the above.
    pub fn every_row(&self) -> Vec<WsRow> {
        self.rows.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, payload: Vec<u8>) -> WsEntry {
        WsEntry {
            id,
            ts: 0,
            host: "h".into(),
            direction: "server -> client".into(),
            opcode: "binary".into(),
            payload: payload.into(),
            socket: 1,
        }
    }

    #[test]
    fn a_hundred_thousand_messages_keep_bounded_memory_and_cheap_windows() {
        let h = WsHistory::new();
        let s0 = h.stamp();
        for i in 0..100_000u64 {
            // Every 1000th message is large; the rest are small.
            let len = if i % 1000 == 0 { 64 * 1024 } else { 40 };
            h.push(entry(i, vec![(i % 251) as u8; len]));
        }
        assert_eq!(h.len(), 100_000);
        assert!(h.stamp() > s0);
        // Large payloads went to the body store: only small ones stay inline.
        assert!(h.inline_bytes() <= 100_000 * 256, "{}", h.inline_bytes());
        let big = h.row(5000).unwrap();
        assert!(
            big.payload.is_stored()
                && big.payload.len() == 64 * 1024
                && big.payload.iter().all(|&b| b == (5000 % 251) as u8)
        );
        // A view takes ids (no payload copies) and then only its window.
        let even: Vec<u64> = h.select(|e| e.id % 2 == 0).iter().map(|e| e.id).collect();
        assert_eq!(even.len(), 50_000);
        assert_eq!(h.row(even[100]).map(|e| e.id), Some(200));
    }

    #[test]
    fn old_rows_are_evicted_in_batches_with_exact_inline_accounting() {
        let h = WsHistory::new();
        for i in 0..(MAX_WS_HISTORY_ROWS + EVICT_BATCH + 1) as u64 {
            h.push(entry(i, vec![b'x'; 40]));
        }
        assert_eq!(h.len(), MAX_WS_HISTORY_ROWS);
        assert_eq!(h.inline_bytes(), (MAX_WS_HISTORY_ROWS * 40) as u64);
        assert_eq!(h.every_row()[0].id, (EVICT_BATCH + 1) as u64);
    }

    /// A history at the size where the next message evicts the oldest batch,
    /// with ids from 1.
    fn full() -> (WsHistory, u64) {
        let h = WsHistory::new();
        let n = (MAX_WS_HISTORY_ROWS + EVICT_BATCH) as u64;
        for id in 1..=n {
            h.push(entry(id, vec![b'x']));
        }
        (h, n)
    }

    #[test]
    fn a_follower_reads_each_message_once() {
        let (h, n) = full();
        let ids = |e: &WsRow| Some(e.id);
        let mut at = h.start();
        assert_eq!(h.unread(&at), Some(h.len()));
        assert_eq!(h.read_new(&mut at, ids).unwrap().len(), h.len());
        assert_eq!(h.unread(&at), Some(0));
        // The next message makes the oldest go.
        h.push(entry(n + 1, vec![b'x']));
        assert!(h.oldest() > Some(1));
        assert_eq!(h.unread(&at), Some(1));
        assert_eq!(h.read_new(&mut at, ids).unwrap(), [n + 1]);
        assert!(h.read_new(&mut at, ids).unwrap().is_empty());
        // One that is far behind reads what there is.
        let mut start = h.start();
        assert_eq!(h.read_new(&mut start, ids).unwrap().len(), h.len());

        h.set_all(vec![entry(1, vec![])]);
        assert_eq!(h.unread(&at), None);
        assert!(h.read_new(&mut at, ids).is_none());
        assert_eq!(h.read_new(&mut at, ids).unwrap(), [1]);
        // Another history while it reads ends it.
        let mut at = h.start();
        let load = |e: &WsRow| {
            h.set_all(vec![entry(7, vec![])]);
            Some(e.id)
        };
        assert_eq!(h.read_new(&mut at, load).unwrap(), [1]);
        assert!(h.read_new(&mut at, ids).is_none());
    }

    #[test]
    fn rows_evicted_during_a_walk_make_it_neither_skip_nor_repeat() {
        let (h, n) = full();
        let mut ids = Vec::new();
        h.walk(|e| {
            // The end of the second batch: the rows that go were all given.
            if e.id == 2 * BATCH as u64 {
                h.push(entry(n + 1, vec![b'x']));
            }
            ids.push(e.id);
            ControlFlow::Continue(())
        });
        assert!(h.row(1).is_none(), "the oldest rows were evicted");
        assert_eq!(ids, (1..=n).collect::<Vec<_>>());

        let (h, n) = full();
        let mut ids = Vec::new();
        h.walk_newest(|e| {
            if e.id == n {
                h.push(entry(n + 1, vec![b'x']));
            }
            ids.push(e.id);
            ControlFlow::Continue(())
        });
        let oldest_left = (EVICT_BATCH + 2) as u64;
        assert_eq!(ids, (oldest_left..=n).rev().collect::<Vec<_>>());
    }

    #[test]
    fn another_history_ends_a_walk_of_the_one_before() {
        let h = WsHistory::new();
        for id in 1..=2 * BATCH as u64 {
            h.push(entry(id, vec![b'x']));
        }
        let mut given = 0;
        h.walk(|e| {
            if e.id == 2 {
                h.set_all((1..=5000).map(|id| entry(id, vec![b'y'])).collect());
            }
            given += 1;
            ControlFlow::Continue(())
        });
        assert_eq!(given, BATCH);
        let mut given = 0;
        h.walk_newest(|_| {
            if given == 0 {
                h.clear();
            }
            given += 1;
            ControlFlow::Continue(())
        });
        assert_eq!(given, BATCH);
    }

    #[test]
    fn questions_are_answered_in_the_order_they_say() {
        let h = WsHistory::new();
        for id in 1..=6 {
            let mut e = entry(id, vec![b'x']);
            e.socket = id % 2;
            if id >= 5 {
                e.direction = "handshake".into();
                e.opcode = "request".into();
            }
            h.push(e);
        }
        let ids = |rows: Vec<WsRow>| rows.iter().map(|e| e.id).collect::<Vec<_>>();
        assert_eq!(ids(h.newest(2, |_| true)), [6, 5]);
        assert_eq!(ids(h.newest(1, |e| e.id < 4)), [3]);
        assert!(h.newest(0, |_| true).is_empty());
        assert_eq!(ids(h.select(|e| e.id > 4)), [5, 6]);
        assert_eq!(h.upgrade_request(1).map(|e| e.id), Some(5));
        assert_eq!(h.upgrade_request(0), None, "no connection");
        assert_eq!(h.row(4).map(|e| e.id), Some(4));
        assert_eq!(ids(h.every_row()), [1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn binary_payloads_keep_their_bytes() {
        let h = WsHistory::new();
        let bytes = vec![0xff, 0xfe, 0x00, 0xc3, 0x28, 0x80];
        h.push(entry(1, bytes.clone()));
        assert_eq!(&*h.row(1).unwrap().payload, bytes.as_slice());
    }
}
