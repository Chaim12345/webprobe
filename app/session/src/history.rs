//! Proxy history (and the crawl's site map items) as an owned type (N-07).
//!
//! In memory are an index row for each item and a handle to the rest of it in
//! the on-disk store ([`blocks`], DL-6). Every write goes through a method that
//! moves the item there, so a path that forgets to no longer compiles. Readers
//! get short, scoped access (a row by id, or the questions in `walk`): none of
//! them can run code of its own while the lock is held, or keep it.

use crate::follow::{Change, Followed, Follower};
use crate::rows::{self, List as _};
use blocks::{Blocks, Ready};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use webprobe_support::body::Bodies;
#[cfg(test)]
use webprobe_support::body::Body;
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::{Mutex, MutexGuard, RwLock};

mod blocks;
pub mod index;
mod record;
mod walk;

pub use blocks::{Row, Shot};
pub use record::{Stored, are_records, encode_records, messages_in};
pub use walk::Which;

/// A whole item read from the history ([`Row::entry`]), shared by whoever
/// looks at it. An edit does not reach it.
pub type Entry = Arc<HistEntry>;

/// The items of a project made ready for a history, which takes long for
/// many; [`ProxyHistory::replace_with`] puts them in at once.
#[derive(Default)]
pub struct Prepared(Blocks);

impl Prepared {
    pub fn of(entries: impl IntoIterator<Item = HistEntry>) -> Self {
        let mut ready = Prepared::default();
        entries.into_iter().for_each(|e| ready.push(e));
        ready
    }

    /// Add an item after the others. This writes its messages to the store,
    /// so they need not be there yet.
    pub fn push(&mut self, e: HistEntry) {
        self.0.push(&Ready::of(e));
    }

    /// The items of a project as its index lists them: `chunks`, whose records
    /// and messages are in `bodies` and are not read. `None` when the chunks
    /// do not have the same strings.
    pub fn of_index(chunks: Vec<index::Chunk>, bodies: Arc<dyn Bodies>) -> Option<Self> {
        Blocks::of_index(chunks, &bodies).map(Prepared)
    }

    /// Rows that are ready already.
    pub fn of_shot(rows: Shot) -> Self {
        Prepared(rows.0)
    }

    /// The rows as the history will have them.
    pub fn shot(&self) -> Shot {
        Shot(self.0.clone())
    }
}

/// Rows on their way out of a history, as they were: for whoever keeps the
/// ids of items and shows them after they are gone (the Logger, #1696).
pub enum Leaving<'a> {
    /// These rows were removed.
    Rows(&'a [(usize, Row)]),
    /// Every row of this history is replaced or cleared.
    All(&'a Shot),
}

/// Called with the history's lock held, before any reader can see the
/// history without the rows: it takes what it needs of them and returns.
pub type Leaver = Arc<dyn Fn(Leaving<'_>) + Send + Sync>;

#[derive(Default)]
pub struct ProxyHistory {
    rows: Mutex<Blocks>,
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
    leaver: RwLock<Option<Leaver>>,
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
    fn after(rows: &Blocks, n: usize) -> Self {
        Cursor {
            rows: n,
            last_id: n.checked_sub(1).map_or(0, |at| rows.number_at(at)),
        }
    }

    fn lines_up(&self, rows: &Blocks) -> bool {
        self.rows <= rows.count()
            && (self.rows == 0 || rows.number_at(self.rows - 1) == self.last_id)
    }
}

/// Where `id` is among `ids`, which rise with their place but for a few
/// neighbours (a row is numbered when its exchange starts and appended when
/// it ends): for a view that keeps the ids of what it shows. Not a walk
/// through the list unless the id is far from where it belongs.
pub fn index_of(ids: &[u64], id: u64) -> Option<usize> {
    rows::index_of(&rows::Ids(ids), id)
}

impl ProxyHistory {
    /// The rows under their lock: every access goes through here.
    fn locked(&self) -> MutexGuard<'_, Blocks> {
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
        let missed = (known..rows.count()).map(|at| rows.row(at).entry());
        self.follower.set(follower, missed);
    }

    /// Tell `leaver` of the rows that leave from now on, as [`Leaving`] says;
    /// `None` ends that.
    pub fn on_leave(&self, leaver: Option<Leaver>) {
        *self.leaver.write() = leaver;
    }

    /// Take `added` into the largest id and the count of tool rows. Both are
    /// changed only with the rows' lock held: a recount by a removal running
    /// at the same time would otherwise lose a row that is counted but not
    /// yet in the list.
    fn count_added(&self, added: &HistEntry) {
        self.max_id.fetch_max(added.id, Ordering::SeqCst);
        self.tool_rows
            .fetch_add((!added.source.is_proxy()).into(), Ordering::SeqCst);
    }

    /// Work the largest id and the count of tool rows out again from `rows`,
    /// the list under its lock.
    fn recount(&self, rows: &Blocks) {
        self.max_id.store(rows.max_id(), Ordering::SeqCst);
        self.tool_rows.store(rows.tool_rows(), Ordering::SeqCst);
    }

    /// Append one entry.
    pub fn push(&self, e: HistEntry) {
        self.extend([e]);
    }

    /// Append several entries, in order.
    pub fn extend(&self, entries: impl IntoIterator<Item = HistEntry>) {
        // Written to the store first: the lock is for putting them in.
        let entries: Vec<Ready> = entries.into_iter().map(Ready::of).collect();
        let mut rows = self.locked();
        for item in &entries {
            self.count_added(item.entry());
            rows.push(item);
            self.tell_of(&rows, rows.count() - 1);
        }
    }

    /// Replace every entry (project load).
    pub fn replace_all(&self, entries: impl IntoIterator<Item = HistEntry>) {
        self.replace_with(Prepared::of(entries));
    }

    /// [`Self::replace_all`] with items made ready before, which costs the
    /// same however many they are.
    pub fn replace_with(&self, Prepared(entries): Prepared) {
        let mut rows = self.locked();
        let old = Shot(std::mem::replace(&mut *rows, entries));
        if let Some(leaver) = &*self.leaver.read()
            && !old.is_empty()
        {
            leaver(Leaving::All(&old));
        }
        self.recount(&rows);
        self.follower
            .tell(|| Change::Replaced(rows.iter().map(|row| row.entry()).collect()));
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.responses.fetch_add(1, Ordering::SeqCst);
        drop(rows);
        drop(old);
        self.edited();
    }

    pub fn clear(&self) {
        self.replace_with(Prepared(Blocks::default()));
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
                        let end = rows.count().min(at.rows.saturating_add(limit));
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
                let end = end.min(rows.count());
                *at = Cursor::after(&rows, end.min(from + crate::rows::BATCH));
                (rows.take(from..at.rows), end)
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
        at.lines_up(&rows).then(|| rows.count() - at.rows)
    }

    pub fn len(&self) -> usize {
        self.locked().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many entries are proxy traffic: [`Which::Proxied`].
    pub fn proxied_len(&self) -> usize {
        let rows = self.locked();
        rows.count()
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
        let newest = rows.count().checked_sub(1);
        (rows.count(), newest.map_or(0, |at| rows.number_at(at)))
    }

    /// Changes whenever a stored response was removed, restored or
    /// replaced; new rows and other edits leave it alone. Read it before the
    /// rows: a change in between is then seen the next time.
    pub fn responses_rev(&self) -> u64 {
        self.responses.load(Ordering::SeqCst)
    }

    /// A copy of the entry with `id`.
    pub fn get(&self, id: u64) -> Option<HistEntry> {
        self.entry(id).map(Arc::unwrap_or_clone)
    }

    /// The whole item with `id`.
    pub fn entry(&self, id: u64) -> Option<Entry> {
        self.row(id).map(|row| row.entry())
    }

    /// The row with `id`: what tables show of it, and its messages when asked
    /// for them.
    pub fn row(&self, id: u64) -> Option<Row> {
        let rows = self.locked();
        rows.index_of(id).map(|at| rows.row(at))
    }

    /// The newest entry.
    pub fn last(&self) -> Option<HistEntry> {
        let rows = self.locked();
        let newest = rows.count().checked_sub(1).map(|at| rows.row(at));
        drop(rows);
        newest.map(|row| Arc::unwrap_or_clone(row.entry()))
    }

    /// The history as it is at this moment: for a frame that looks up many
    /// rows, and for a save or an export, which must be of one state. The
    /// lock is held for a handle to every thousand rows. Not to be kept: what
    /// changes while it is held is copied.
    pub fn shot(&self) -> Shot {
        Shot(self.locked().clone())
    }

    /// A copy of every entry, oldest first. For tests: a reader asks for the
    /// rows it needs, and a save takes [`Self::shot`].
    pub fn snapshot(&self) -> Vec<HistEntry> {
        self.shot().entries().map(Arc::unwrap_or_clone).collect()
    }

    /// [`Self::snapshot`] of the entries the proxy recorded, without the rows
    /// a tool's send added (#1666).
    pub fn proxied_snapshot(&self) -> Vec<HistEntry> {
        let rows = self.select(Which::Proxied, |_| true).into_iter();
        rows.map(Arc::unwrap_or_clone).collect()
    }

    /// Keep the rows `keep` accepts; returns how many were removed.
    pub fn retain(&self, mut keep: impl FnMut(&Row) -> bool) -> usize {
        self.take_out(|row| !keep(row)).len()
    }

    /// Remove the rows `pick` selects and hand them back with the index
    /// each one had, oldest first, so [`Self::restore`] can undo the removal.
    pub fn remove_where(&self, pick: impl FnMut(&Row) -> bool) -> Vec<(usize, Row)> {
        let removed = self.take_out(pick);
        if !removed.is_empty() {
            self.edited();
        }
        removed
    }

    fn take_out(&self, pick: impl FnMut(&Row) -> bool) -> Vec<(usize, Row)> {
        let mut rows = self.locked();
        let removed = rows.remove(pick);
        if !removed.is_empty() {
            if let Some(leaver) = &*self.leaver.read() {
                leaver(Leaving::Rows(&removed));
            }
            self.follower
                .tell(|| Change::Removed(removed.iter().map(|(_, e)| e.id).collect()));
            self.recount(&rows);
            self.responses.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// Put back what [`Self::remove_where`] returned: each row returns to
    /// the index it had, with its id, so the rows are in their old order;
    /// rows recorded since stay after them. A row whose id is in use
    /// again (traffic recorded since took it) is left out. Returns how many
    /// were put back.
    pub fn restore(&self, mut removed: Vec<(usize, Row)>) -> usize {
        let mut rows = self.locked();
        let taken: std::collections::HashSet<u64> = rows.ids().collect();
        removed.retain(|(_, e)| !taken.contains(&e.id));
        let restored = removed.len();
        if restored > 0 {
            for (_, row) in &removed {
                self.follower.tell(|| Change::Put(row.entry()));
            }
            rows.restore(removed);
            self.recount(&rows);
            self.responses.fetch_add(1, Ordering::SeqCst);
            self.edited();
        }
        restored
    }

    /// Change the entry of row `at`. An edit is rare and small: its record is
    /// written with the lock held. Messages that stay as they are and are in
    /// a project file are not read.
    fn edit(&self, rows: &mut Blocks, at: usize, f: impl FnOnce(&mut HistEntry)) {
        let (types, mut e) = {
            let row = rows.row(at);
            (row.types(), Arc::unwrap_or_clone(row.entry()))
        };
        let before = e.resp_raw.clone();
        f(&mut e);
        let same = match (&before, &e.resp_raw) {
            (Some(before), Some(now)) => before.same_place(now),
            (before, now) => before.is_none() && now.is_none(),
        };
        let item = if same {
            Ready::with(e, types)
        } else {
            self.responses.fetch_add(1, Ordering::SeqCst);
            Ready::of(e)
        };
        rows.set(at, item);
        self.tell_of(rows, at);
    }

    fn tell_of(&self, rows: &Blocks, at: usize) {
        self.follower.tell(|| Change::Put(rows.row(at).entry()));
    }

    /// Change the entry with `id` in place (notes, highlight); false when
    /// there is none.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut HistEntry)) -> bool {
        let mut rows = self.locked();
        let Some(at) = rows.index_of(id) else {
            return false;
        };
        self.edit(&mut rows, at, f);
        self.edited();
        true
    }

    /// Give the entries of `host` that have no IP address `ip`, which was
    /// resolved after they were recorded.
    pub fn fill_ip(&self, host: &str, ip: &str) {
        if self.locked().fill_ip(host, ip) {
            self.edits.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Change every entry `pick` selects; returns how many.
    pub fn update_where(
        &self,
        mut pick: impl FnMut(&Row) -> bool,
        mut f: impl FnMut(&mut HistEntry),
    ) -> usize {
        let mut rows = self.locked();
        let picked: Vec<usize> = (0..rows.count())
            .filter(|at| pick(&rows.row(*at)))
            .collect();
        for at in &picked {
            self.edit(&mut rows, *at, &mut f);
        }
        if !picked.is_empty() {
            self.edited();
        }
        picked.len()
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
            let rows = h.every_row();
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

    /// #1696: a leaver gets the rows that go while they can still be read,
    /// and is not called for a change that removes nothing.
    #[test]
    fn a_leaver_is_told_of_the_rows_that_go() {
        let row = |id: u64| HistEntry {
            id,
            path: format!("/{id}"),
            ..Default::default()
        };
        let h = ProxyHistory::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = seen.clone();
        h.on_leave(Some(Arc::new(move |leaving| {
            let paths: Vec<String> = match leaving {
                Leaving::Rows(rows) => rows.iter().map(|(_, r)| r.path().to_string()).collect(),
                Leaving::All(all) => all.rows().map(|r| r.path().to_string()).collect(),
            };
            told.lock().push(paths);
        })));
        h.clear();
        h.extend([row(1), row(2), row(3)]);
        h.retain(|e| e.id != 9);
        assert!(seen.lock().is_empty(), "nothing left yet");
        h.remove_where(|e| e.id == 2);
        h.retain(|e| e.id != 3);
        h.replace_all([row(7)]);
        h.clear();
        assert_eq!(
            *seen.lock(),
            [vec!["/2"], vec!["/3"], vec!["/1"], vec!["/7"]]
        );
        h.on_leave(None);
        h.push(row(1));
        h.clear();
        assert_eq!(seen.lock().len(), 4, "no longer told");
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
        assert_eq!(h.ids(Which::All, |_| true), [1, 2]);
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
        let ids = |h: &ProxyHistory| h.ids(Which::All, |_| true);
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
        let (held, row) = (h.entry(1).unwrap(), h.row(1).unwrap());
        assert!(h.update(1, |e| e.note = Some("n".into())));
        assert_eq!(held.note, None);
        assert!(!row.has_note && h.row(1).unwrap().has_note);
        assert_eq!(h.entry(1).unwrap().note.as_deref(), Some("n"));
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
        assert_eq!(h.row(1).unwrap().ip(), "127.0.0.1");
        assert_eq!(h.row(2).unwrap().ip(), "");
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

    /// An item with everything set, of a size that depends on its id.
    fn full(id: u64) -> HistEntry {
        let text = |len: usize| format!("{id}-").repeat(len).into_bytes();
        HistEntry {
            id,
            ts: 1_700_000_000 + id,
            method: "POST".into(),
            host: format!("h{}.test", id % 3),
            port: 8443,
            https: true,
            path: format!("/p/{id}?q=1"),
            status: "404".into(),
            resp_len: 77,
            req_raw: text(1).into(),
            resp_raw: Some(text(if id == 2 { 40_000 } else { 90 }).into()),
            note: Some(format!("note {id}")),
            highlight: Some(3),
            audited: true,
            params: true,
            edited: true,
            orig_req: (id != 1).then(|| text(2).into()),
            orig_resp: Some(Default::default()),
            extension: "php".into(),
            title: format!("title {id}"),
            cookies: "a=b".into(),
            listener_port: 7000,
            ip: "127.0.0.1".into(),
            diffs: Some(id as u32),
            item_uuid: Some(format!("uuid-{id}")),
            timing: Some(webprobe_support::hist::Timing {
                sent_ms: 5,
                start_nanos: Some(0),
                end_nanos: None,
                connection: 0,
            }),
            source: webprobe_support::hist::HistSource::Crawler,
            mime_memo: Default::default(),
        }
    }

    fn assert_same_entry(a: &HistEntry, b: &HistEntry) {
        let strings = |e: &HistEntry| {
            [
                &e.method,
                &e.host,
                &e.path,
                &e.status,
                &e.extension,
                &e.title,
                &e.cookies,
                &e.ip,
            ]
            .map(String::clone)
        };
        assert_eq!(strings(a), strings(b));
        assert_eq!((a.id, a.ts, a.port, a.https), (b.id, b.ts, b.port, b.https));
        assert_eq!((a.resp_len, a.diffs), (b.resp_len, b.diffs));
        assert_eq!(
            (&a.note, a.highlight, a.audited),
            (&b.note, b.highlight, b.audited)
        );
        assert_eq!(
            (a.params, a.edited, a.listener_port),
            (b.params, b.edited, b.listener_port)
        );
        assert_eq!(
            (&a.item_uuid, a.timing, a.source),
            (&b.item_uuid, b.timing, b.source)
        );
        assert_eq!((&a.req_raw, &a.resp_raw), (&b.req_raw, &b.resp_raw));
        assert_eq!((&a.orig_req, &a.orig_resp), (&b.orig_req, &b.orig_resp));
        assert_eq!(a.mime_code(), b.mime_code());
    }

    /// The table's row and the rest of the item, which is in the store, are
    /// the item that was put in, also after it was changed.
    #[test]
    fn an_item_comes_back_as_it_was_put_in() {
        use webprobe_support::hist::Listed;
        let h = ProxyHistory::default();
        h.extend((1..=3).map(full));
        // A large message that is in the store already is not copied.
        let mut stored = full(4);
        stored.resp_raw = Some(webprobe_support::body::spill(&vec![b'x'; 100_000].into()));
        let place = stored.resp_raw.as_ref().and_then(|b| b.stored_key());
        h.push(stored.clone());
        h.push(HistEntry::default());
        for id in 1..=3 {
            assert_same_entry(&h.entry(id).unwrap(), &full(id));
        }
        let back = h.entry(4).unwrap();
        assert_same_entry(&back, &stored);
        assert_eq!(back.resp_raw.as_ref().and_then(|b| b.stored_key()), place);
        assert_same_entry(&h.entry(0).unwrap(), &HistEntry::default());
        let row = h.row(2).unwrap();
        assert_eq!(
            (row.title(), row.cookies()),
            ("title 2".into(), "a=b".into())
        );
        assert_eq!(row.note().as_deref(), Some("note 2"));
        assert_eq!(row.request(), full(2).req_raw);
        assert_eq!(row.response(), full(2).resp_raw);

        let change = |e: &mut HistEntry| {
            e.note = None;
            e.path = "/another/path".into();
        };
        h.update(2, change);
        let mut changed = full(2);
        change(&mut changed);
        assert_same_entry(&h.entry(2).unwrap(), &changed);
        assert_same_entry(&h.entry(3).unwrap(), &full(3));
    }

    use webprobe_support::body::Unreadable;

    /// A project's messages, counted as they are read.
    #[derive(Default)]
    struct Kept {
        messages: std::collections::HashMap<[u8; 32], Body>,
        records: Vec<Body>,
        /// Their records are not in yet.
        late: std::sync::atomic::AtomicBool,
        reads: AtomicU64,
    }

    impl Bodies for Kept {
        fn read(&self, named: &webprobe_support::body::Named) -> Result<Body, Unreadable> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let found = self.messages.get(&named.hash).cloned();
            found.ok_or_else(|| Unreadable("not there".into()))
        }
        fn read_ahead(&self, named: &webprobe_support::body::Named) -> Result<Body, Unreadable> {
            self.read(named)
        }
        fn records(&self, n: usize) -> Result<&Body, Unreadable> {
            self.late.store(false, Ordering::SeqCst);
            self.records.get(n).ok_or(Unreadable("no records".into()))
        }
        fn has_records(&self, _: usize) -> bool {
            !self.late.load(Ordering::SeqCst)
        }
        fn packed(
            &self,
            _: &[u8; 32],
            _: &std::path::Path,
        ) -> Result<Option<webprobe_support::body::Packed>, Unreadable> {
            Ok(None)
        }
        fn at_hand(&self, _: &[u8; 32]) -> Option<Option<Body>> {
            None
        }
        fn matching(
            &self,
            _: &(dyn Fn(&[u8]) -> bool + Sync),
            _: &(dyn Fn() -> bool + Sync),
            _: &(dyn Fn(f64) + Sync),
        ) -> Option<std::collections::HashSet<[u8; 32]>> {
            None
        }
    }

    /// The items `ids` as a project gives them back: two blocks of the
    /// index, and the messages apart.
    fn opened(ids: std::ops::Range<u64>) -> (ProxyHistory, Arc<Kept>) {
        let mut kept = Kept::default();
        let strings = Arc::new(index::Strings::default());
        let entries: Vec<HistEntry> = ids.map(full).collect();
        let mut chunks = Vec::new();
        for part in entries.chunks(entries.len().div_ceil(2)) {
            let mut chunk = index::Chunk::new(strings.clone());
            let mut messages = Vec::new();
            for e in part {
                chunk.push(e);
                let mut name = |body: Option<&Body>, part: u8| {
                    let Some(body) = body else {
                        return Stored::Absent;
                    };
                    let mut hash = [part; 32];
                    hash[..8].copy_from_slice(&e.id.to_le_bytes());
                    kept.messages.insert(hash, body.clone());
                    Stored::As(hash)
                };
                messages.push([
                    name(Some(&e.req_raw), 0),
                    name(e.resp_raw.as_ref(), 1),
                    name(e.orig_req.as_ref(), 2),
                    name(e.orig_resp.as_ref(), 3),
                ]);
            }
            let bytes = encode_records(part.iter().zip(messages));
            assert!(are_records(&bytes, part.len()) && !are_records(&bytes, 1 + part.len()));
            kept.records.push(webprobe_support::body::store_all(&bytes));
            chunks.push(chunk);
        }
        let kept = Arc::new(kept);
        let ready = Prepared::of_index(chunks, kept.clone()).expect("they go together");
        let history = ProxyHistory::default();
        history.replace_with(ready);
        (history, kept)
    }

    /// What a table shows and what a person changes needs no message.
    #[test]
    fn the_messages_of_an_opened_project_are_read_only_when_asked_for() {
        use webprobe_support::hist::Listed;
        let (h, kept) = opened(1..8);
        let reads = || kept.reads.load(Ordering::SeqCst);
        let row = h.row(2).unwrap();
        assert_eq!(row.title(), full(2).title);
        assert_eq!(row.cookies(), full(2).cookies);
        assert_eq!(row.note().as_deref(), Some("note 2"));
        let mark = row.mark();
        assert_eq!(h.row(2).unwrap().mark(), mark, "the same until it changes");
        let entry = h.entry(2).unwrap();
        assert_eq!(entry.mime_code(), full(2).mime_code());
        assert_eq!(entry.timing, full(2).timing);
        let responses = h.responses_rev();
        h.update(2, |e| e.note = Some("seen".into()));
        assert_ne!(h.row(2).unwrap().mark(), mark);
        assert_eq!(h.responses_rev(), responses);
        h.remove_where(|e| e.id == 3);
        h.push(full(20));
        assert_eq!(reads(), 0);

        for id in [1, 2, 7, 20] {
            let mut expected = full(id);
            if id == 2 {
                expected.note = Some("seen".into());
            }
            assert_same_entry(&h.get(id).unwrap(), &expected);
        }
        assert!(reads() > 0);
        h.update(1, |e| e.resp_raw = Some("other".into()));
        assert_ne!(h.responses_rev(), responses);
        assert_eq!(h.get(1).unwrap().resp_raw.unwrap(), "other");
    }

    #[test]
    fn an_opened_project_is_brought_up_to_date_with_what_was_logged() {
        use webprobe_support::hist::Listed;
        let (h, _) = opened(1..8);
        let mut shot = h.shot();
        let noted = HistEntry {
            note: Some("late".into()),
            ..full(5)
        };
        let removed = [2, 6].into();
        assert_eq!(shot.catch_up(false, &removed, [full(9), noted, full(6)]), 2);
        let ids: Vec<u64> = shot.rows().map(|row| row.id).collect();
        assert_eq!(ids, [1, 3, 4, 5, 7, 9, 6]);
        assert_eq!(shot.row(5).unwrap().note().as_deref(), Some("late"));
        assert_eq!(h.len(), 7, "the history is left as it is");
        assert_eq!(shot.catch_up(true, &removed, [full(1)]), 1);
        assert_eq!(shot.len(), 1);
    }

    /// A table shows the rows of a project that is still being read, and a
    /// save of them asks for the rest.
    #[test]
    fn rows_can_be_listed_before_their_records_are_in() {
        let (h, kept) = opened(1..8);
        kept.late.store(true, Ordering::SeqCst);
        let row = h.row(2).unwrap();
        let mark = row.mark();
        let listed = row.listed();
        assert!(!row.is_in(), "not read for the table");
        assert_eq!((&listed.host, &listed.path), (&full(2).host, &full(2).path));
        assert_eq!(
            (listed.resp_len, listed.mime_code()),
            (77, full(2).mime_code())
        );
        assert!(listed.title.is_empty() && listed.note.is_none() && listed.req_raw.is_empty());
        assert!(listed.resp_raw.is_some(), "there is a response");
        assert_eq!(h.shot().read_in(), Ok(()));
        assert!(row.is_in());
        assert_same_entry(&row.listed(), &full(2));
        assert_eq!(row.mark(), mark, "the item did not change");

        let nothing = Arc::new(Kept::default());
        let mut chunk = index::Chunk::new(Default::default());
        chunk.push(&full(1));
        let ready = Prepared::of_index(vec![chunk], nothing).expect("one chunk");
        assert!(ready.shot().read_in().is_err());
    }

    /// Rows go and come back across the blocks they are kept in, and what was
    /// taken before a change does not see it.
    #[test]
    fn rows_come_and_go_in_a_history_of_several_blocks() {
        let n = 3 * index::ROWS as u64 + 10;
        let row = |id: u64| HistEntry {
            id,
            path: format!("/{id}"),
            ..Default::default()
        };
        let h = ProxyHistory::default();
        h.extend((1..=n).map(row));
        let before = h.shot();
        let gone = |id: u64| id.is_multiple_of(7) || (1500..2500).contains(&id) || id == n;
        let removed = h.remove_where(|e| gone(e.id));
        let left: Vec<u64> = (1..=n).filter(|id| !gone(*id)).collect();
        assert_eq!(h.ids(Which::All, |_| true), left);
        assert_eq!(h.stamp(), (left.len(), left[left.len() - 1]));
        for id in &left {
            assert_eq!(h.row(*id).unwrap().path(), format!("/{id}"));
        }
        assert!(h.row(7).is_none());
        h.push(row(n + 5));
        assert_eq!(before.len() as u64, n);
        assert!(before.rows().map(|e| e.id).eq(1..=n));
        assert_eq!(h.restore(removed), n as usize - left.len());
        let all: Vec<u64> = (1..=n).chain([n + 5]).collect();
        assert_eq!(h.ids(Which::All, |e| e.path() == format!("/{}", e.id)), all);
        // Nothing gone: nothing is made anew.
        assert_eq!(h.retain(|_| true), 0);
        assert_eq!(before.entry(1500).unwrap().path, "/1500");
    }
}
