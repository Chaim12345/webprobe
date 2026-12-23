//! Proxy history (and the crawl's site map items) as an owned type (N-07).
//!
//! The entries are private: every write goes through a method that moves the
//! bodies into the on-disk store (`HistEntry::spilled`), so a path that
//! forgets to spill no longer compiles. Readers get short, scoped access
//! (`with_rows`, `get`, `snapshot`) and never hold the lock while doing UI or
//! network work.

use crate::follow::{Change, Followed, Follower};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::{Mutex, MutexGuard};

mod walk;

pub use walk::Which;

/// One entry as the history holds it. A reader keeps the handle, not a copy:
/// an entry has a dozen strings, and copying them for every row was most of
/// the time a table took to open. An edit makes a new entry when a reader
/// still holds the old one, so what a reader holds never changes under it.
pub type Row = Arc<HistEntry>;

#[derive(Default)]
pub struct ProxyHistory {
    rows: Mutex<Vec<Row>>,
    /// Largest id ever held (0 when empty), maintained on writes so readers
    /// answer "was anything added?" in O(1) instead of scanning every row.
    max_id: AtomicU64,
    /// Bumped by every in-place change (notes, highlight, replace, clear),
    /// so a cache keyed on the history also sees edits that keep its
    /// length and newest id (#952 review).
    edits: AtomicU64,
    /// The same but for a late IP address, which the tables and the site map
    /// do not show: with it, traffic to a new host made them start over.
    shown: AtomicU64,
    /// Bumped when the entries were replaced as a whole or cleared: what
    /// comes next is another history, whose ids start anew.
    loads: AtomicU64,
    /// Bumped when a stored response may have gone, come back or changed
    /// (not by a note, a highlight or a late IP address), for an index over
    /// the responses that otherwise only follows new rows.
    responses: AtomicU64,
    /// How many rows are not proxy traffic (a tool's send listed in
    /// history, #1666), so [`Self::proxied_len`] is O(1). A row's source
    /// never changes once it is stored.
    tool_rows: AtomicUsize,
    follower: Followed<HistEntry>,
    /// How often the rows' lock was taken, counted in debug builds only:
    /// the frame guard shows a frame takes it a fixed number of times.
    #[cfg(debug_assertions)]
    locks: AtomicU64,
}

/// How far a reader has followed the history: see
/// [`ProxyHistory::read_new`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    rows: usize,
    last_id: u64,
}

impl Cursor {
    /// The place after the first `n` of `rows`.
    fn after(rows: &[Row], n: usize) -> Self {
        Cursor {
            rows: n,
            last_id: rows[..n].last().map_or(0, |e| e.id),
        }
    }

    fn lines_up(&self, rows: &[Row]) -> bool {
        self.rows <= rows.len() && (self.rows == 0 || rows[self.rows - 1].id == self.last_id)
    }
}

fn tool_rows_in(rows: &[Row]) -> usize {
    rows.iter().filter(|e| !e.source.is_proxy()).count()
}

/// Where the entry with `id` is. Proxy threads wait for the lock this runs
/// under, and the detail panes ask on every frame, so it must not walk the
/// table: the newest row first (live tasks and the crawl queue ask for the
/// row just recorded), then a binary search, since ids rise with position
/// but for a few neighbours (a row is numbered when its exchange starts and
/// appended when it ends) and restored rows. Only when that misses is the
/// table walked, newest first.
pub fn index_of(rows: &[Row], id: u64) -> Option<usize> {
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
    /// The rows under their lock: every access goes through here.
    fn locked(&self) -> MutexGuard<'_, Vec<Row>> {
        #[cfg(debug_assertions)]
        self.locks.fetch_add(1, Ordering::Relaxed);
        self.rows.lock()
    }

    /// How often the rows' lock was taken so far.
    #[cfg(debug_assertions)]
    pub fn lock_count(&self) -> u64 {
        self.locks.load(Ordering::Relaxed)
    }

    /// Tell `follower` of every change from now on, and first of the rows
    /// after the first `known`; `None` ends that. A late IP address is not
    /// told: it comes for every row of a host at once.
    pub fn follow(&self, known: usize, follower: Option<Follower<HistEntry>>) {
        let rows = self.locked();
        self.follower
            .set(follower, rows.get(known..).unwrap_or_default());
    }

    /// Take `added` into the largest id and the count of tool rows. Both are
    /// changed only with the rows' lock held: a recount by a removal running
    /// at the same time would otherwise lose a row that is counted but not
    /// yet in the list.
    fn count_added(&self, added: &[Row]) {
        for e in added {
            self.max_id.fetch_max(e.id, Ordering::SeqCst);
        }
        self.tool_rows
            .fetch_add(tool_rows_in(added), Ordering::SeqCst);
    }

    /// Work the largest id and the count of tool rows out again from `rows`,
    /// the list under its lock.
    fn recount(&self, rows: &[Row]) {
        let max = rows.iter().map(|e| e.id).max().unwrap_or(0);
        self.max_id.store(max, Ordering::SeqCst);
        self.tool_rows.store(tool_rows_in(rows), Ordering::SeqCst);
    }

    /// Append one entry (bodies spilled).
    pub fn push(&self, e: HistEntry) {
        let e = Arc::new(e.spilled());
        let mut rows = self.locked();
        self.count_added(std::slice::from_ref(&e));
        self.follower.tell(|| Change::Put(e.clone()));
        rows.push(e);
    }

    /// Append several entries (bodies spilled), in order.
    pub fn extend(&self, entries: impl IntoIterator<Item = HistEntry>) {
        let entries: Vec<Row> = entries.into_iter().map(|e| Arc::new(e.spilled())).collect();
        let mut rows = self.locked();
        self.count_added(&entries);
        for e in &entries {
            self.follower.tell(|| Change::Put(e.clone()));
        }
        rows.extend(entries);
    }

    /// Replace every entry (project load), bodies spilled.
    pub fn replace_all(&self, entries: impl IntoIterator<Item = HistEntry>) {
        let entries: Vec<Row> = entries.into_iter().map(|e| Arc::new(e.spilled())).collect();
        let mut rows = self.locked();
        *rows = entries;
        self.recount(&rows);
        self.follower.tell(|| Change::Replaced(rows.clone()));
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.responses.fetch_add(1, Ordering::SeqCst);
        drop(rows);
        self.edited();
    }

    pub fn clear(&self) {
        let mut rows = self.locked();
        rows.clear();
        self.recount(&rows);
        self.follower.tell(|| Change::Replaced(Vec::new()));
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.responses.fetch_add(1, Ordering::SeqCst);
        drop(rows);
        self.edited();
    }

    /// The largest id in the history (0 when empty), maintained on writes.
    pub fn max_id(&self) -> u64 {
        self.max_id.load(Ordering::SeqCst)
    }

    /// What `pick` takes from the rows added since `at`, which moves to the
    /// end. `None` when the rows before `at` changed (a removal, a project
    /// load): `at` is back at the start, and the reader drops what it has
    /// and reads again. A fresh cursor reads every row.
    pub fn read_new<T>(
        &self,
        at: &mut Cursor,
        pick: impl FnMut(&Row) -> Option<T>,
    ) -> Option<Vec<T>> {
        self.read_some(at, usize::MAX, pick)
    }

    /// [`Self::read_new`] for at most `limit` rows, for a reader that must
    /// not be held up by a long history; [`Self::unread`] says what is left.
    ///
    /// `pick` runs without the lock. When the rows before `at` change while
    /// it does, what was read so far is returned, and the next call says
    /// `None`.
    pub fn read_some<T>(
        &self,
        at: &mut Cursor,
        limit: usize,
        mut pick: impl FnMut(&Row) -> Option<T>,
    ) -> Option<Vec<T>> {
        let mut new = Vec::new();
        // Where this call ends, and which history it reads.
        let mut started: Option<(usize, u64)> = None;
        loop {
            let (batch, end) = {
                let rows = self.locked();
                let (end, loads) = match started {
                    Some((_, loads)) if loads != self.loads() => return Some(new),
                    Some(_) if !at.lines_up(&rows) => return Some(new),
                    Some(started) => started,
                    None if at.lines_up(&rows) => {
                        let end = rows.len().min(at.rows.saturating_add(limit));
                        (end, self.loads())
                    }
                    None => {
                        *at = Cursor::default();
                        return None;
                    }
                };
                started = Some((end, loads));
                let from = at.rows;
                // Rows after `at` may have been removed since.
                let end = end.min(rows.len());
                *at = Cursor::after(&rows, end.min(from + walk::BATCH));
                (rows[from..at.rows].to_vec(), end)
            };
            new.extend(batch.iter().filter_map(&mut pick));
            if at.rows >= end {
                return Some(new);
            }
        }
    }

    /// How many rows [`Self::read_new`] has yet to read from `at`; `None`
    /// when the rows before it changed.
    pub fn unread(&self, at: &Cursor) -> Option<usize> {
        let rows = self.locked();
        at.lines_up(&rows).then(|| rows.len() - at.rows)
    }

    pub fn len(&self) -> usize {
        self.locked().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many entries are proxy traffic (see [`Self::proxied_snapshot`]).
    pub fn proxied_len(&self) -> usize {
        let rows = self.locked();
        rows.len()
            .saturating_sub(self.tool_rows.load(Ordering::SeqCst))
    }

    /// Changes whenever entries already there were changed in place.
    pub fn edits(&self) -> u64 {
        self.edits.load(Ordering::SeqCst)
    }

    /// Changes when the history became another one: a project load, a clear.
    pub fn loads(&self) -> u64 {
        self.loads.load(Ordering::SeqCst)
    }

    /// [`Self::edits`] without the late IP addresses.
    pub fn shown_edits(&self) -> u64 {
        self.shown.load(Ordering::SeqCst)
    }

    fn edited(&self) {
        self.edits.fetch_add(1, Ordering::SeqCst);
        self.shown.fetch_add(1, Ordering::SeqCst);
    }

    /// (number of entries, id of the newest): changes whenever entries are
    /// added or removed, for caches keyed on the history. In-place edits
    /// are counted by [`Self::edits`].
    pub fn stamp(&self) -> (usize, u64) {
        let rows = self.locked();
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
        self.row(id).map(Arc::unwrap_or_clone)
    }

    /// The entry with `id`, as a handle: for a reader that only looks.
    pub fn row(&self, id: u64) -> Option<Row> {
        let rows = self.locked();
        index_of(&rows, id).map(|i| rows[i].clone())
    }

    /// Every entry, oldest first, as handles.
    pub fn rows(&self) -> Vec<Row> {
        self.every_row()
    }

    /// The newest entry.
    pub fn last(&self) -> Option<HistEntry> {
        self.locked().last().map(|e| HistEntry::clone(e))
    }

    /// A copy of every entry, oldest first, for a caller that takes them
    /// over or changes them; [`Self::rows`] is for one that reads.
    pub fn snapshot(&self) -> Vec<HistEntry> {
        self.rows().into_iter().map(Arc::unwrap_or_clone).collect()
    }

    /// The entries the proxy recorded, oldest first: every row whose
    /// source is the proxy. Rows a tool's send added (#1666) are left
    /// out, for readers that mean "what was browsed".
    pub fn proxied_snapshot(&self) -> Vec<HistEntry> {
        let rows = self.proxied_rows().into_iter();
        rows.map(Arc::unwrap_or_clone).collect()
    }

    /// [`Self::proxied_snapshot`] as handles.
    pub fn proxied_rows(&self) -> Vec<Row> {
        let mut rows = self.rows();
        rows.retain(|e| e.source.is_proxy());
        rows
    }

    /// Read access for the length of `f`. Keep `f` short: proxy threads
    /// wait for this lock to record traffic.
    pub fn with_rows<R>(&self, f: impl FnOnce(&[Row]) -> R) -> R {
        f(&self.locked())
    }

    /// Keep the entries `keep` accepts; returns how many were removed.
    pub fn retain(&self, mut keep: impl FnMut(&HistEntry) -> bool) -> usize {
        let mut rows = self.locked();
        let before = rows.len();
        let mut gone = Vec::new();
        rows.retain(|e| {
            let kept = keep(e);
            if !kept {
                gone.push(e.id);
            }
            kept
        });
        let removed = before - rows.len();
        if removed > 0 {
            self.follower.tell(|| Change::Removed(gone));
            self.recount(&rows);
            self.responses.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// Remove the entries `pick` selects and hand them back with the index
    /// each one had, oldest first, so [`Self::restore`] can undo the removal.
    pub fn remove_where(&self, mut pick: impl FnMut(&HistEntry) -> bool) -> Vec<(usize, Row)> {
        let mut rows = self.locked();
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
            self.follower
                .tell(|| Change::Removed(removed.iter().map(|(_, e)| e.id).collect()));
            self.recount(&rows);
            self.responses.fetch_add(1, Ordering::SeqCst);
            self.edited();
        }
        removed
    }

    /// Put back what [`Self::remove_where`] returned: each entry returns to
    /// the index it had, with its id, so the rows are in their old order;
    /// rows recorded since stay after them. An entry whose id is in use
    /// again (traffic recorded since took it) is left out. Returns how many
    /// were put back.
    pub fn restore(&self, removed: Vec<(usize, Row)>) -> usize {
        let mut rows = self.locked();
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
                self.follower.tell(|| Change::Put(e.clone()));
                out.push(e);
                restored += 1;
            } else if let Some(e) = current.next() {
                out.push(e);
            }
        }
        *rows = out;
        if restored > 0 {
            self.recount(&rows);
            self.responses.fetch_add(1, Ordering::SeqCst);
            self.edited();
        }
        restored
    }

    fn edit(&self, e: &mut Row, f: impl FnOnce(&mut HistEntry)) {
        let e = Arc::make_mut(e);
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

    fn tell_of(&self, e: &Row) {
        self.follower.tell(|| Change::Put(e.clone()));
    }

    /// Change the entry with `id` in place (notes, highlight); false when
    /// there is none. Bodies set by `f` are spilled.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut HistEntry)) -> bool {
        let mut rows = self.locked();
        let Some(i) = index_of(&rows, id) else {
            return false;
        };
        self.edit(&mut rows[i], f);
        self.tell_of(&rows[i]);
        self.edited();
        true
    }

    /// Give the entries of `host` that have no IP address `ip`, which was
    /// resolved after they were recorded.
    pub fn fill_ip(&self, host: &str, ip: &str) {
        let mut rows = self.locked();
        let mut n = 0;
        let late = |e: &&mut Row| e.host == host && e.ip.is_empty();
        for e in rows.iter_mut().filter(late) {
            Arc::make_mut(e).ip = ip.to_string();
            n += 1;
        }
        if n > 0 {
            self.edits.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Change every entry `pick` selects; returns how many.
    pub fn update_where(
        &self,
        mut pick: impl FnMut(&HistEntry) -> bool,
        mut f: impl FnMut(&mut HistEntry),
    ) -> usize {
        let mut rows = self.locked();
        let mut n = 0;
        for e in rows.iter_mut().filter(|e| pick(e)) {
            self.edit(e, &mut f);
            self.tell_of(e);
            n += 1;
        }
        if n > 0 {
            self.edited();
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy kept by a follower is the history after every kind of change.
    #[test]
    fn a_follower_can_keep_a_copy() {
        let row = |id: u64| HistEntry {
            id,
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.extend([row(1), row(2)]);
        let copy = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let kept = copy.clone();
        h.follow(
            1,
            Some(Arc::new(move |change| {
                let mut kept = kept.lock();
                match change {
                    Change::Put(e) => {
                        kept.insert(e.id, e.note.clone());
                    }
                    Change::Removed(ids) => kept.retain(|id, _| !ids.contains(id)),
                    Change::Replaced(rows) => {
                        *kept = rows.iter().map(|e| (e.id, e.note.clone())).collect();
                    }
                }
            })),
        );
        assert_eq!(copy.lock().keys().copied().collect::<Vec<_>>(), [2]);
        let same = |step: &str| {
            let rows = h.rows();
            let want: std::collections::BTreeMap<_, _> =
                rows.iter().map(|e| (e.id, e.note.clone())).collect();
            assert_eq!(*copy.lock(), want, "{step}");
        };
        h.replace_all([row(1), row(2), row(3)]);
        same("replace_all");
        h.push(row(4));
        h.extend([row(5), row(6)]);
        same("push, extend");
        h.update(4, |e| e.note = Some("a".into()));
        h.update_where(|e| e.id > 4, |e| e.note = Some("b".into()));
        same("update");
        let removed = h.remove_where(|e| e.id == 2 || e.id == 5);
        same("remove_where");
        h.restore(removed);
        same("restore");
        h.retain(|e| e.id != 3);
        same("retain");
        h.clear();
        same("clear");
        h.follow(0, None);
        h.push(row(1));
        assert!(copy.lock().is_empty(), "no longer told");
    }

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
        h.replace_all([row(9)]);
        assert_eq!(read(&mut at), None);
        assert_eq!(read(&mut at), Some(vec![9]));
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

    /// A row recorded while others are being removed is counted: the counts
    /// change together with the list, not before the row is in it.
    #[test]
    fn a_row_recorded_during_a_removal_is_counted() {
        use webprobe_support::hist::HistSource;
        let row = |id: u64| HistEntry {
            id,
            source: HistSource::Scanner,
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.extend([row(1), row(2)]);
        std::thread::scope(|threads| {
            let mut recording = false;
            h.retain(|e| {
                // The removal holds the lock here, so the other thread can
                // get as far as the lock and no further. It is given time to
                // count its row too early, which must not happen.
                if !std::mem::replace(&mut recording, true) {
                    threads.spawn(|| h.push(row(9)));
                    let end = std::time::Instant::now() + std::time::Duration::from_millis(300);
                    while h.max_id() != 9 && std::time::Instant::now() < end {
                        std::thread::yield_now();
                    }
                }
                e.id != 1
            });
        });
        assert_eq!(h.max_id(), 9);
        assert_eq!((h.len(), h.proxied_len()), (2, 0));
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

    /// What a reader holds is the entry as it was: an edit does not reach it.
    #[test]
    fn an_edit_leaves_the_handles_readers_hold_alone() {
        let h = ProxyHistory::default();
        h.push(HistEntry {
            id: 1,
            ..Default::default()
        });
        let held = h.row(1).unwrap();
        assert!(h.update(1, |e| e.note = Some("n".into())));
        assert_eq!(held.note, None);
        assert_eq!(h.row(1).unwrap().note.as_deref(), Some("n"));
        assert!(Arc::ptr_eq(&h.rows()[0], &h.row(1).unwrap()));
    }

    #[test]
    fn a_late_ip_address_is_an_edit_that_no_table_shows() {
        let row = |id: u64, host: &str| HistEntry {
            id,
            host: host.into(),
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.extend([row(1, "a.test"), row(2, "b.test")]);
        let shown = h.shown_edits();
        h.fill_ip("a.test", "127.0.0.1");
        assert_eq!((h.edits(), h.shown_edits()), (1, shown));
        assert_eq!(h.row(1).unwrap().ip, "127.0.0.1");
        assert_eq!(h.row(2).unwrap().ip, "");
        // Nothing left to fill in: not an edit.
        h.fill_ip("a.test", "127.0.0.2");
        assert_eq!(h.edits(), 1);
        h.update(2, |e| e.highlight = Some(1));
        assert_eq!((h.edits(), h.shown_edits()), (2, shown + 1));
    }

    #[test]
    fn a_reader_can_take_a_few_rows_at_a_time() {
        let h = ProxyHistory::default();
        h.extend((1..=5).map(|id| HistEntry {
            id,
            ..Default::default()
        }));
        let mut at = Cursor::default();
        let mut read = |h: &ProxyHistory| h.read_some(&mut at, 2, |e| Some(e.id));
        assert_eq!(read(&h), Some(vec![1, 2]));
        assert_eq!(read(&h), Some(vec![3, 4]));
        assert_eq!(read(&h), Some(vec![5]));
        assert_eq!(read(&h), Some(vec![]));
        assert_eq!(h.unread(&at), Some(0));
        h.push(HistEntry {
            id: 6,
            ..Default::default()
        });
        assert_eq!(h.unread(&at), Some(1));
        h.retain(|e| e.id != 5);
        assert_eq!(h.unread(&at), None);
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
