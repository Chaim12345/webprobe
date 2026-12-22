//! Proxy history (and the crawl's site map items) as an owned type (N-07).
//!
//! The entries are private: every write goes through a method that moves the
//! bodies into the on-disk store (`HistEntry::spilled`), so a path that
//! forgets to spill no longer compiles. Readers get short, scoped access
//! (`with_rows`, `get`, `snapshot`) and never hold the lock while doing UI or
//! network work.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::Mutex;

#[derive(Default)]
pub struct ProxyHistory {
    rows: Mutex<Vec<HistEntry>>,
    /// Largest id ever held (0 when empty), maintained on writes so readers
    /// answer "was anything added?" in O(1) instead of scanning every row.
    max_id: AtomicU64,
    /// Bumped by every in-place change (notes, highlight, replace, clear),
    /// so a cache keyed on the history also sees edits that keep its
    /// length and newest id (#952 review).
    edits: AtomicU64,
    /// Bumped when a stored response may have gone, come back or changed
    /// (not by a note, a highlight or a late IP address), for an index over
    /// the responses that otherwise only follows new rows.
    responses: AtomicU64,
    /// How many rows are not proxy traffic (a tool's send listed in
    /// history, #1666), so [`Self::proxied_len`] is O(1). A row's source
    /// never changes once it is stored.
    tool_rows: AtomicUsize,
}

/// How far a reader has followed the history: see
/// [`ProxyHistory::read_new`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    rows: usize,
    last_id: u64,
}

fn tool_rows_in(rows: &[HistEntry]) -> usize {
    rows.iter().filter(|e| !e.source.is_proxy()).count()
}

/// Make room for the next row of a full, large table an eighth at a time.
/// `Vec` doubles, which for a table of rows this size left on average half
/// a row of unused capacity per row held (#1696).
fn grow_gently(rows: &mut Vec<HistEntry>) {
    const LARGE: usize = 4096;
    if rows.len() == rows.capacity() && rows.len() >= LARGE {
        rows.reserve_exact(rows.len() / 8);
    }
}

/// Where the entry with `id` is. Proxy threads wait for the lock this runs
/// under, and the detail panes ask on every frame, so it must not walk the
/// table: the newest row first (live tasks and the crawl queue ask for the
/// row just recorded), then a binary search, since ids rise with position
/// but for a few neighbours (a row is numbered when its exchange starts and
/// appended when it ends) and restored rows. Only when that misses is the
/// table walked, newest first.
pub fn index_of(rows: &[HistEntry], id: u64) -> Option<usize> {
    let last = rows.len().checked_sub(1)?;
    if rows[last].id == id {
        return Some(last);
    }
    let at = rows.partition_point(|e| e.id < id);
    // Around the place the search lands: rows that finished out of order.
    let near = at.saturating_sub(16)..(at + 16).min(rows.len());
    if let Some(i) = near.clone().find(|&i| rows[i].id == id) {
        return Some(i);
    }
    rows.iter().rposition(|e| e.id == id)
}

impl ProxyHistory {
    /// Append one entry (bodies spilled).
    pub fn push(&self, e: HistEntry) {
        let e = e.spilled();
        self.max_id.fetch_max(e.id, Ordering::SeqCst);
        if !e.source.is_proxy() {
            self.tool_rows.fetch_add(1, Ordering::SeqCst);
        }
        let mut rows = self.rows.lock();
        grow_gently(&mut rows);
        rows.push(e);
    }

    /// Append several entries (bodies spilled), in order.
    pub fn extend(&self, entries: impl IntoIterator<Item = HistEntry>) {
        let entries: Vec<HistEntry> = entries.into_iter().map(HistEntry::spilled).collect();
        for e in &entries {
            self.max_id.fetch_max(e.id, Ordering::SeqCst);
        }
        self.tool_rows
            .fetch_add(tool_rows_in(&entries), Ordering::SeqCst);
        self.rows.lock().extend(entries);
    }

    /// Replace every entry (project load), bodies spilled.
    pub fn replace_all(&self, entries: impl IntoIterator<Item = HistEntry>) {
        let entries: Vec<HistEntry> = entries.into_iter().map(HistEntry::spilled).collect();
        let max = entries.iter().map(|e| e.id).max().unwrap_or(0);
        self.max_id.store(max, Ordering::SeqCst);
        self.tool_rows
            .store(tool_rows_in(&entries), Ordering::SeqCst);
        let mut rows = self.rows.lock();
        *rows = entries;
        self.responses.fetch_add(1, Ordering::SeqCst);
        drop(rows);
        self.edits.fetch_add(1, Ordering::SeqCst);
    }

    pub fn clear(&self) {
        let mut rows = self.rows.lock();
        rows.clear();
        self.responses.fetch_add(1, Ordering::SeqCst);
        drop(rows);
        self.tool_rows.store(0, Ordering::SeqCst);
        self.max_id.store(0, Ordering::SeqCst);
        self.edits.fetch_add(1, Ordering::SeqCst);
    }

    /// The largest id in the history (0 when empty), maintained on writes.
    pub fn max_id(&self) -> u64 {
        self.max_id.load(Ordering::SeqCst)
    }

    /// The rows added since a mirror pass, for consumers that copy new
    /// entries out on every frame (the Logger mirror). `cursor` is the row
    /// count mirrored so far and `cursor_id` the id of the row at
    /// `cursor - 1` from that pass; both come from the previous return.
    /// When earlier rows changed since (a deletion, a project load), the
    /// cursor no longer lines up and every row is returned with `resynced`
    /// set. Without a cursor a mirror pass scanned the whole history on
    /// every frame and held the lock while doing it, so proxy threads
    /// stalled behind the UI at large histories.
    pub fn rows_since(&self, cursor: usize, cursor_id: u64) -> (Vec<HistEntry>, usize, u64, bool) {
        let rows = self.rows.lock();
        let valid = cursor <= rows.len()
            && (cursor == 0 || rows.get(cursor - 1).map(|e| e.id) == Some(cursor_id));
        let start = if valid { cursor } else { 0 };
        let out: Vec<HistEntry> = rows[start..].to_vec();
        let new_cursor = rows.len();
        let new_cursor_id = rows.last().map(|e| e.id).unwrap_or(0);
        (out, new_cursor, new_cursor_id, !valid)
    }

    /// What `pick` takes from the rows added since `at`, which moves to the
    /// end. `None` when the rows before `at` changed (a removal, a project
    /// load): `at` is back at the start, and the reader drops what it has
    /// and reads again. A fresh cursor reads every row.
    pub fn read_new<T>(
        &self,
        at: &mut Cursor,
        pick: impl FnMut(&HistEntry) -> Option<T>,
    ) -> Option<Vec<T>> {
        let rows = self.rows.lock();
        let lines_up =
            at.rows <= rows.len() && (at.rows == 0 || rows[at.rows - 1].id == at.last_id);
        if !lines_up {
            *at = Cursor::default();
            return None;
        }
        let new = rows[at.rows..].iter().filter_map(pick).collect();
        *at = Cursor {
            rows: rows.len(),
            last_id: rows.last().map_or(0, |e| e.id),
        };
        Some(new)
    }

    pub fn len(&self) -> usize {
        self.rows.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many entries are proxy traffic (see [`Self::proxied_snapshot`]).
    pub fn proxied_len(&self) -> usize {
        let rows = self.rows.lock();
        rows.len()
            .saturating_sub(self.tool_rows.load(Ordering::SeqCst))
    }

    /// (number of entries, id of the newest): changes whenever entries are
    /// added or removed, for caches keyed on the history.
    pub fn edits(&self) -> u64 {
        self.edits.load(Ordering::SeqCst)
    }

    /// (number of entries, id of the newest): changes whenever entries are
    /// added or removed, for caches keyed on the history. In-place edits
    /// are counted by [`Self::edits`].
    pub fn stamp(&self) -> (usize, u64) {
        let rows = self.rows.lock();
        (rows.len(), rows.last().map(|e| e.id).unwrap_or(0))
    }

    /// Changes whenever a stored response was removed, restored or
    /// replaced; new rows and other edits leave it alone. Read it before the
    /// rows: a change in between is then seen the next time.
    pub fn responses_rev(&self) -> u64 {
        self.responses.load(Ordering::SeqCst)
    }

    /// The entry with `id`.
    pub fn get(&self, id: u64) -> Option<HistEntry> {
        let rows = self.rows.lock();
        index_of(&rows, id).map(|i| rows[i].clone())
    }

    /// The newest entry.
    pub fn last(&self) -> Option<HistEntry> {
        self.rows.lock().last().cloned()
    }

    /// Every entry, oldest first. Cheap: bodies are shared handles.
    pub fn snapshot(&self) -> Vec<HistEntry> {
        self.rows.lock().clone()
    }

    /// The entries the proxy recorded, oldest first: every row whose
    /// source is the proxy. Rows a tool's send added (#1666) are left
    /// out, for readers that mean "what was browsed".
    pub fn proxied_snapshot(&self) -> Vec<HistEntry> {
        self.rows
            .lock()
            .iter()
            .filter(|e| e.source.is_proxy())
            .cloned()
            .collect()
    }

    /// Read access for the length of `f`. Keep `f` short: proxy threads
    /// wait for this lock to record traffic.
    pub fn with_rows<R>(&self, f: impl FnOnce(&[HistEntry]) -> R) -> R {
        f(&self.rows.lock())
    }

    /// Keep the entries `keep` accepts; returns how many were removed.
    pub fn retain(&self, keep: impl FnMut(&HistEntry) -> bool) -> usize {
        let mut rows = self.rows.lock();
        let before = rows.len();
        rows.retain(keep);
        let removed = before - rows.len();
        if removed > 0 {
            let max = rows.iter().map(|e| e.id).max().unwrap_or(0);
            self.max_id.store(max, Ordering::SeqCst);
            self.tool_rows.store(tool_rows_in(&rows), Ordering::SeqCst);
            self.responses.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// Remove the entries `pick` selects and hand them back with the index
    /// each one had, oldest first, so [`Self::restore`] can undo the removal.
    pub fn remove_where(
        &self,
        mut pick: impl FnMut(&HistEntry) -> bool,
    ) -> Vec<(usize, HistEntry)> {
        let mut rows = self.rows.lock();
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(rows.len());
        for (i, e) in std::mem::take(&mut *rows).into_iter().enumerate() {
            if pick(&e) {
                removed.push((i, e));
            } else {
                kept.push(e);
            }
        }
        *rows = kept;
        if !removed.is_empty() {
            let max = rows.iter().map(|e| e.id).max().unwrap_or(0);
            self.max_id.store(max, Ordering::SeqCst);
            self.tool_rows.store(tool_rows_in(&rows), Ordering::SeqCst);
            self.responses.fetch_add(1, Ordering::SeqCst);
            self.edits.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// Put back what [`Self::remove_where`] returned: each entry returns to
    /// the index it had, with its id, so the rows are in their old order;
    /// rows recorded since stay after them. An entry whose id is in use
    /// again (traffic recorded since took it) is left out. Returns how many
    /// were put back.
    pub fn restore(&self, removed: Vec<(usize, HistEntry)>) -> usize {
        let mut rows = self.rows.lock();
        let taken: std::collections::HashSet<u64> = rows.iter().map(|e| e.id).collect();
        let mut removed = removed
            .into_iter()
            .filter(|(_, e)| !taken.contains(&e.id))
            .peekable();
        let mut current = std::mem::take(&mut *rows).into_iter().peekable();
        let mut out = Vec::with_capacity(current.len() + removed.size_hint().0);
        let mut restored = 0;
        loop {
            let due = removed.peek().is_some_and(|(i, _)| *i <= out.len());
            if due || current.peek().is_none() {
                let Some((_, e)) = removed.next() else { break };
                self.max_id.fetch_max(e.id, Ordering::SeqCst);
                out.push(e);
                restored += 1;
            } else if let Some(e) = current.next() {
                out.push(e);
            }
        }
        *rows = out;
        if restored > 0 {
            self.tool_rows.store(tool_rows_in(&rows), Ordering::SeqCst);
            self.responses.fetch_add(1, Ordering::SeqCst);
            self.edits.fetch_add(1, Ordering::SeqCst);
        }
        restored
    }

    fn edit(&self, e: &mut HistEntry, f: impl FnOnce(&mut HistEntry)) {
        // The same bytes at the same place: the response was not touched.
        let at = |e: &HistEntry| e.resp_raw.as_ref().map(|b| (b.as_ptr() as usize, b.len()));
        let (before, held) = (at(e), e.resp_raw.clone());
        f(e);
        if at(e) != before {
            self.responses.fetch_add(1, Ordering::SeqCst);
        }
        drop(held);
        *e = std::mem::take(e).spilled();
    }

    /// Change the entry with `id` in place (notes, highlight); false when
    /// there is none. Bodies set by `f` are spilled.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut HistEntry)) -> bool {
        let mut rows = self.rows.lock();
        let Some(i) = index_of(&rows, id) else {
            return false;
        };
        self.edit(&mut rows[i], f);
        self.edits.fetch_add(1, Ordering::SeqCst);
        true
    }

    /// Change every entry `pick` selects; returns how many.
    pub fn update_where(
        &self,
        mut pick: impl FnMut(&HistEntry) -> bool,
        mut f: impl FnMut(&mut HistEntry),
    ) -> usize {
        let mut rows = self.rows.lock();
        let mut n = 0;
        for e in rows.iter_mut().filter(|e| pick(e)) {
            self.edit(e, &mut f);
            n += 1;
        }
        if n > 0 {
            self.edits.fetch_add(1, Ordering::SeqCst);
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_reads_each_row_once_until_earlier_rows_change() {
        let row = |id: u64| HistEntry {
            id,
            ..Default::default()
        };
        let h = ProxyHistory::default();
        let mut at = Cursor::default();
        let read = |at: &mut Cursor| h.read_new(at, |e| Some(e.id));
        assert_eq!(read(&mut at), Some(vec![]));
        h.extend([row(1), row(2)]);
        assert_eq!(read(&mut at), Some(vec![1, 2]));
        assert_eq!(read(&mut at), Some(vec![]));
        h.push(row(3));
        assert_eq!(read(&mut at), Some(vec![3]));
        // A row went and another came: as many rows, another history.
        h.retain(|e| e.id != 1);
        h.push(row(4));
        assert_eq!(read(&mut at), None);
        assert_eq!(read(&mut at), Some(vec![2, 3, 4]));
        h.clear();
        assert_eq!(read(&mut at), None);
    }

    #[test]
    fn the_responses_revision_ignores_new_rows_and_notes() {
        let row = |id: u64| HistEntry {
            id,
            resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{id}").into_bytes().into()),
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.extend([row(1), row(2)]);
        h.push(row(3));
        h.update(2, |e| e.note = Some("n".into()));
        h.update_where(|_| true, |e| e.ip = "127.0.0.1".into());
        assert_eq!(h.responses_rev(), 0);
        let mut last = 0;
        let mut changed = |what: &str| {
            assert!(h.responses_rev() > last, "{what}");
            last = h.responses_rev();
        };
        h.update(2, |e| e.resp_raw = row(9).resp_raw);
        changed("a new response");
        let gone = h.remove_where(|e| e.id == 2);
        changed("a removal");
        h.restore(gone);
        changed("a restore");
        h.retain(|e| e.id != 1);
        changed("a retain");
        h.replace_all([row(1)]);
        changed("a load");
        h.clear();
        changed("a clear");
    }

    /// #1666: rows a tool's send added are counted apart, through every
    /// write, so readers of proxy traffic can leave them out cheaply.
    #[test]
    fn proxied_rows_are_counted_and_listed_apart_from_tool_rows() {
        use webprobe_support::hist::HistSource;
        let row = |id: u64, source: HistSource| HistEntry {
            id,
            source,
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.push(row(1, HistSource::Proxy));
        h.push(row(2, HistSource::Scanner));
        h.extend([row(3, HistSource::Crawler), row(4, HistSource::Proxy)]);
        assert_eq!((h.len(), h.proxied_len()), (4, 2));
        let ids = |rows: Vec<HistEntry>| rows.iter().map(|e| e.id).collect::<Vec<_>>();
        assert_eq!(ids(h.proxied_snapshot()), [1, 4]);
        assert_eq!(ids(h.snapshot()), [1, 2, 3, 4]);

        let removed = h.remove_where(|e| e.id == 2);
        assert_eq!((h.len(), h.proxied_len()), (3, 2));
        assert_eq!(h.restore(removed), 1);
        assert_eq!((h.len(), h.proxied_len()), (4, 2));
        assert_eq!(h.retain(|e| e.id != 3), 1);
        assert_eq!((h.len(), h.proxied_len()), (3, 2));

        h.replace_all([row(9, HistSource::Scanner)]);
        assert_eq!((h.len(), h.proxied_len()), (1, 0));
        h.clear();
        assert_eq!((h.len(), h.proxied_len()), (0, 0));
    }

    #[test]
    fn in_place_edits_are_counted() {
        let h = ProxyHistory::default();
        h.push(HistEntry {
            id: 1,
            ..Default::default()
        });
        let before = h.edits();
        assert!(h.update(1, |e| e.note = Some("n".into())));
        assert!(h.edits() > before, "a note edit changes the edit count");
        assert!(!h.update(9, |_| {}));
    }

    #[test]
    fn writes_spill_and_reads_are_scoped() {
        let h = ProxyHistory::default();
        let big = vec![b'x'; 4096];
        h.push(HistEntry {
            id: 1,
            resp_raw: Some(big.clone().into()),
            ..Default::default()
        });
        h.extend([
            HistEntry {
                id: 2,
                ..Default::default()
            },
            HistEntry {
                id: 3,
                ..Default::default()
            },
        ]);
        assert_eq!(h.stamp(), (3, 3));
        if cfg!(unix) {
            assert!(
                h.get(1).unwrap().resp_raw.unwrap().is_stored(),
                "pushed bodies are spilled"
            );
        }
        assert!(h.update(2, |e| e.note = Some("n".into())));
        assert!(!h.update(9, |_| {}));
        assert_eq!(h.get(2).unwrap().note.as_deref(), Some("n"));
        assert_eq!(h.update_where(|e| e.id >= 2, |e| e.highlight = Some(1)), 2);
        assert_eq!(h.retain(|e| e.id != 3), 1);
        assert_eq!(
            h.with_rows(|r| r.iter().map(|e| e.id).collect::<Vec<_>>()),
            [1, 2]
        );
        h.replace_all([HistEntry {
            id: 7,
            ..Default::default()
        }]);
        assert_eq!((h.len(), h.last().map(|e| e.id)), (1, Some(7)));
        h.clear();
        assert!(h.is_empty());
    }

    #[test]
    fn removed_rows_are_restored_in_place_with_their_ids() {
        let h = ProxyHistory::default();
        for id in 1..=6 {
            h.push(HistEntry {
                id,
                ..Default::default()
            });
        }
        let ids = |h: &ProxyHistory| h.with_rows(|r| r.iter().map(|e| e.id).collect::<Vec<_>>());
        let removed = h.remove_where(|e| matches!(e.id, 2 | 3 | 6));
        assert_eq!(ids(&h), [1, 4, 5]);
        assert_eq!(h.max_id(), 5);
        // Traffic recorded after the delete stays after the restored rows.
        h.push(HistEntry {
            id: 7,
            ..Default::default()
        });
        assert_eq!(h.restore(removed), 3);
        assert_eq!(ids(&h), [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(h.max_id(), 7);
        // An id taken again since the delete is not restored over.
        let removed = h.remove_where(|e| e.id == 7);
        h.push(HistEntry {
            id: 7,
            ..Default::default()
        });
        assert_eq!(h.restore(removed), 0);
        assert_eq!(ids(&h), [1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn max_id_tracks_writes() {
        let h = ProxyHistory::default();
        assert_eq!(h.max_id(), 0);
        h.push(HistEntry {
            id: 3,
            ..Default::default()
        });
        h.extend([
            HistEntry {
                id: 7,
                ..Default::default()
            },
            HistEntry {
                id: 5,
                ..Default::default()
            },
        ]);
        assert_eq!(h.max_id(), 7);
        h.retain(|e| e.id != 7);
        assert_eq!(h.max_id(), 5);
        h.replace_all([HistEntry {
            id: 42,
            ..Default::default()
        }]);
        assert_eq!(h.max_id(), 42);
        h.clear();
        assert_eq!(h.max_id(), 0);
    }

    #[test]
    fn rows_since_returns_only_new_rows_while_the_cursor_lines_up() {
        let h = ProxyHistory::default();
        for id in 1..=5 {
            h.push(HistEntry {
                id,
                ..Default::default()
            });
        }
        let (rows, cursor, cursor_id, resynced) = h.rows_since(0, 0);
        assert!(!resynced);
        assert_eq!(rows.len(), 5);
        assert_eq!(cursor, 5);
        assert_eq!(cursor_id, 5);
        // A pass with no new rows returns nothing and does not resync.
        let (rows, cursor, cursor_id, resynced) = h.rows_since(cursor, cursor_id);
        assert!(!resynced);
        assert!(rows.is_empty());
        // Two new rows: only those come back.
        h.push(HistEntry {
            id: 6,
            ..Default::default()
        });
        h.push(HistEntry {
            id: 7,
            ..Default::default()
        });
        let (rows, cursor, cursor_id, resynced) = h.rows_since(cursor, cursor_id);
        assert!(!resynced);
        assert_eq!(rows.iter().map(|e| e.id).collect::<Vec<_>>(), [6, 7]);
        assert_eq!((cursor, cursor_id), (7, 7));
        // A deletion before the cursor invalidates it: full resync.
        h.retain(|e| e.id != 3);
        let (rows, cursor, _, resynced) = h.rows_since(cursor, cursor_id);
        assert!(resynced);
        assert_eq!(rows.len(), 6);
        assert_eq!(cursor, 6);
        // A project load (replace_all) invalidates it the same way.
        h.replace_all([HistEntry {
            id: 1,
            ..Default::default()
        }]);
        let (rows, cursor, cursor_id, resynced) = h.rows_since(cursor, 7);
        assert!(resynced);
        assert_eq!(rows.len(), 1);
        assert_eq!((cursor, cursor_id), (1, 1));
        // A cursor past the end (history shrunk under it) also resyncs.
        let (_, _, _, resynced) = h.rows_since(99, 1);
        assert!(resynced);
    }

    /// Diagnostic timing for the Logger mirror's history access: the old
    /// per-frame whole-history scan vs one `rows_since` pass at the same
    /// history size. Run with
    /// `cargo test -p webprobe-core benchmark_mirror_history_access -- --ignored --nocapture`.
    #[test]
    #[ignore = "diagnostic timing, not a CI threshold"]
    fn benchmark_mirror_history_access() {
        let h = ProxyHistory::default();
        for id in 1..=100_000u64 {
            h.push(HistEntry {
                id,
                ..Default::default()
            });
        }
        let t0 = std::time::Instant::now();
        let mut newest = 0u64;
        let mut copied = 0usize;
        h.with_rows(|rows| {
            for e in rows.iter() {
                newest = newest.max(e.id);
            }
            for e in rows.iter().filter(|e| e.id > newest.saturating_sub(1)) {
                copied += e.method.len();
            }
        });
        let scan = t0.elapsed();
        let t0 = std::time::Instant::now();
        let (rows, _, _, _) = h.rows_since(99_999, 99_999);
        let incremental = t0.elapsed();
        copied += rows.len();
        eprintln!("100k rows: old two-pass scan {scan:?}, rows_since {incremental:?} ({copied})");
    }

    /// #1696: a large table grows an eighth at a time, not by doubling.
    #[test]
    fn a_large_table_does_not_double_its_capacity() {
        let h = ProxyHistory::default();
        for id in 1..=10_000u64 {
            h.push(HistEntry {
                id,
                ..Default::default()
            });
        }
        let (len, cap) = {
            let rows = h.rows.lock();
            (rows.len(), rows.capacity())
        };
        assert_eq!(len, 10_000);
        assert!(cap < len + len / 7, "{cap} slots for {len} rows");
        assert_eq!(h.get(10_000).map(|e| e.id), Some(10_000));
    }

    /// A lookup finds its row without walking the table when ids rise, and
    /// still finds it when rows finished out of order or were restored.
    #[test]
    fn a_lookup_finds_rows_in_and_out_of_order() {
        let row = |id: u64| HistEntry {
            id,
            ..Default::default()
        };
        let h = ProxyHistory::default();
        // 1..=2000 with neighbours swapped, then a restored low id at the end.
        let mut ids: Vec<u64> = (1..=2000).collect();
        ids.swap(10, 11);
        ids.swap(1500, 1503);
        ids.push(3000);
        ids.push(7);
        ids.retain(|id| *id != 8);
        ids.insert(1990, 8);
        h.extend(ids.iter().copied().map(row));
        for id in [1, 11, 12, 7, 8, 1501, 1504, 2000, 3000] {
            assert_eq!(h.get(id).map(|e| e.id), Some(id), "row {id}");
        }
        assert!(h.get(2500).is_none() && h.get(0).is_none());
        assert!(h.update(8, |e| e.note = Some("n".into())));
        assert_eq!(h.get(8).and_then(|e| e.note), Some("n".to_string()));
        assert!(!h.update(9999, |_| ()));
    }
}
