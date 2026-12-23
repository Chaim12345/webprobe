//! Reading a long history without holding its lock while the reader works:
//! the questions the proxy history answers. How a walk goes over rows that
//! come and go is in [`crate::rows`].

use super::{Cursor, ProxyHistory, Row};
use crate::rows::{self, BATCH};
use std::ops::{ControlFlow, Deref};
use webprobe_support::hist::HistEntry;

impl rows::Numbered for HistEntry {
    fn number(&self) -> u64 {
        self.id
    }
}

impl rows::Batched for ProxyHistory {
    type Item = HistEntry;

    fn held(&self) -> impl Deref<Target = Vec<Row>> {
        self.locked()
    }

    fn generation(&self) -> u64 {
        self.loads()
    }
}

/// Which rows a reader means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// Every row.
    All,
    /// What was browsed: not the rows a tool's send added (#1666).
    Proxied,
}

impl Which {
    fn has(self, e: &HistEntry) -> bool {
        self == Which::All || e.source.is_proxy()
    }
}

/// How each question about the history is asked. In all of them `keep` and
/// `f` run with no lock held. `keep` should look only at what a table shows
/// (host, path, status, ...), not at the messages: those may have to be read
/// from disk.
impl ProxyHistory {
    /// Give `f` each row, oldest first, until it breaks or the rows there
    /// were at the start are done. The cursor returned stands after the last
    /// row given, for [`Self::read_new`] to go on from; it is a fresh one
    /// when another history was loaded meanwhile, which ends the walk.
    pub fn walk(&self, which: Which, f: impl FnMut(&Row) -> ControlFlow<()>) -> Cursor {
        self.walk_by(BATCH, which, f)
    }

    /// [`Self::walk`] with `batch_size` handles taken at a time: a small number
    /// for a reader that spends long on each row, so that it does not come
    /// to rows deleted since.
    pub fn walk_by(
        &self,
        batch_size: usize,
        which: Which,
        mut f: impl FnMut(&Row) -> ControlFlow<()>,
    ) -> Cursor {
        let end = rows::walk_up(self, batch_size, |e| {
            if which.has(e) {
                f(e)
            } else {
                ControlFlow::Continue(())
            }
        });
        end.map_or_else(Cursor::default, |(rows, last_id)| Cursor { rows, last_id })
    }

    /// Give `f` each row, newest first, until it breaks. Rows recorded
    /// meanwhile are not given; another history loaded meanwhile ends it.
    pub fn walk_newest(&self, which: Which, mut f: impl FnMut(&Row) -> ControlFlow<()>) {
        rows::walk_down(self, |e| {
            if which.has(e) {
                f(e)
            } else {
                ControlFlow::Continue(())
            }
        });
    }

    /// The newest `limit` rows that `keep` accepts, newest first.
    pub fn newest(
        &self,
        which: Which,
        limit: usize,
        mut keep: impl FnMut(&HistEntry) -> bool,
    ) -> Vec<Row> {
        let mut out = Vec::new();
        if limit > 0 {
            self.walk_newest(which, |e| {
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

    /// The rows `keep` accepts, oldest first.
    pub fn select(&self, which: Which, mut keep: impl FnMut(&HistEntry) -> bool) -> Vec<Row> {
        let mut out = Vec::new();
        self.walk(which, |e| {
            if keep(e) {
                out.push(e.clone());
            }
            ControlFlow::Continue(())
        });
        out
    }

    /// The ids of the rows `keep` accepts, oldest first: what a list shown
    /// a page at a time keeps, with [`Self::row`] for the rows on the page.
    pub fn ids(&self, which: Which, mut keep: impl FnMut(&HistEntry) -> bool) -> Vec<u64> {
        let mut out = Vec::new();
        self.walk(which, |e| {
            if keep(e) {
                out.push(e.id);
            }
            ControlFlow::Continue(())
        });
        out
    }

    /// How many rows `keep` accepts.
    pub fn count(&self, which: Which, mut keep: impl FnMut(&HistEntry) -> bool) -> usize {
        let mut n = 0;
        self.walk(which, |e| {
            n += usize::from(keep(e));
            ControlFlow::Continue(())
        });
        n
    }

    /// Every row as it was at one moment, oldest first: for a save or an
    /// export, which must be of one state. It holds the lock for the whole
    /// list, so every other reader uses one of the above.
    pub fn every_row(&self) -> Vec<Row> {
        self.locked().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_support::hist::HistSource;

    const N: u64 = BATCH as u64;

    fn row(id: u64) -> HistEntry {
        HistEntry {
            id,
            ..Default::default()
        }
    }

    fn history(ids: impl IntoIterator<Item = u64>) -> ProxyHistory {
        let h = ProxyHistory::default();
        h.extend(ids.into_iter().map(row));
        h
    }

    /// The ids a walk gives while `meanwhile` runs at row `at`. It changes
    /// the history from inside the walk, which would hang if the walk held
    /// the lock there.
    fn walked(h: &ProxyHistory, at: u64, meanwhile: impl Fn()) -> (Vec<u64>, Cursor) {
        let mut ids = Vec::new();
        let end = h.walk(Which::All, |e| {
            if e.id == at {
                meanwhile();
            }
            ids.push(e.id);
            ControlFlow::Continue(())
        });
        (ids, end)
    }

    fn walked_down(h: &ProxyHistory, at: u64, meanwhile: impl Fn()) -> Vec<u64> {
        let mut ids = Vec::new();
        h.walk_newest(Which::All, |e| {
            if e.id == at {
                meanwhile();
            }
            ids.push(e.id);
            ControlFlow::Continue(())
        });
        ids
    }

    #[test]
    fn a_walk_gives_every_row_once_in_either_direction() {
        for n in [0, 1, N - 1, N, N + 1, 3 * N] {
            let h = history(1..=n);
            let (ids, mut end) = walked(&h, 0, || ());
            assert_eq!(ids, (1..=n).collect::<Vec<_>>(), "{n} rows");
            assert_eq!(h.unread(&end), Some(0));
            h.push(row(n + 1));
            assert_eq!(h.read_new(&mut end, |e| Some(e.id)), Some(vec![n + 1]));
            let down: Vec<u64> = (1..=n + 1).rev().collect();
            assert_eq!(walked_down(&h, 0, || ()), down, "{n} rows");
        }
    }

    #[test]
    fn rows_removed_during_a_walk_make_it_neither_skip_nor_repeat() {
        let all: Vec<u64> = (1..=3 * N).collect();
        // Rows already given, the last of the batch among them.
        let gone = |id: u64| id < 10 || id == N;
        let h = history(all.clone());
        let (ids, end) = walked(&h, N, || {
            h.remove_where(|e| gone(e.id));
        });
        assert_eq!(ids, all);
        assert_eq!(h.unread(&end), Some(0));
        // The whole batch.
        let h = history(all.clone());
        let (ids, _) = walked(&h, N, || {
            h.remove_where(|e| e.id <= N);
        });
        assert_eq!(ids, all);
        // Rows still to come are not given.
        let h = history(all.clone());
        let (ids, _) = walked(&h, 1, || {
            h.remove_where(|e| e.id == 2 * N);
        });
        assert_eq!(ids.len(), all.len() - 1);

        let down: Vec<u64> = all.iter().rev().copied().collect();
        for gone in [2 * N + 1..2 * N + 2, 2 * N + 1..3 * N + 1] {
            let h = history(all.clone());
            let ids = walked_down(&h, 2 * N + 1, || {
                h.remove_where(|e| gone.contains(&e.id));
            });
            assert_eq!(ids, down, "{gone:?}");
        }
    }

    #[test]
    fn rows_recorded_or_put_back_during_a_walk_do_not_disturb_it() {
        let all: Vec<u64> = (1..=2 * N).collect();
        let h = history(all.clone());
        let (ids, mut end) = walked(&h, 5, || h.push(row(9 * N)));
        assert_eq!(ids, all);
        assert_eq!(h.read_new(&mut end, |e| Some(e.id)), Some(vec![9 * N]));
        let removed = h.remove_where(|e| e.id == 9 * N || e.id == 3);
        let removed = std::cell::RefCell::new(removed);
        let (ids, _) = walked(&h, 5, || {
            h.restore(removed.take());
        });
        let without: Vec<u64> = all.iter().copied().filter(|id| *id != 3).collect();
        assert_eq!(ids, without);
        let ids = walked_down(&h, 9 * N, || h.push(row(9 * N + 1)));
        assert_eq!(ids.len() as u64, 2 * N + 1);
    }

    #[test]
    fn another_history_ends_a_walk_of_the_one_before() {
        let h = history(1..=2 * N);
        let (ids, end) = walked(&h, 2, || h.replace_all((1..=5 * N).map(row)));
        assert_eq!(ids.len(), BATCH);
        assert_eq!(end, Cursor::default());
        let ids = walked_down(&h, 5 * N, || h.clear());
        assert_eq!(ids.len(), BATCH);
    }

    #[test]
    fn a_walk_that_stops_can_be_gone_on_with() {
        let h = history(1..=10);
        let mut at = h.walk(Which::All, |e| {
            if e.id == 4 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(h.unread(&at), Some(6));
        assert_eq!(h.read_some(&mut at, 1, |e| Some(e.id)), Some(vec![5]));
    }

    #[test]
    fn questions_are_answered_in_the_order_they_say() {
        let h = ProxyHistory::default();
        h.extend((1..=6).map(|id| HistEntry {
            source: if id == 5 {
                HistSource::Scanner
            } else {
                HistSource::Proxy
            },
            ..row(id)
        }));
        let ids = |rows: Vec<Row>| rows.iter().map(|e| e.id).collect::<Vec<_>>();
        assert_eq!(ids(h.newest(Which::All, 2, |_| true)), [6, 5]);
        assert_eq!(ids(h.newest(Which::Proxied, 2, |_| true)), [6, 4]);
        assert_eq!(ids(h.newest(Which::All, 1, |e| e.id < 4)), [3]);
        assert!(h.newest(Which::All, 0, |_| true).is_empty());
        assert_eq!(ids(h.select(Which::Proxied, |e| e.id > 2)), [3, 4, 6]);
        assert_eq!(h.ids(Which::All, |e| e.id > 4), [5, 6]);
        assert_eq!(h.count(Which::Proxied, |_| true), 5);
        assert_eq!(ids(h.every_row()), [1, 2, 3, 4, 5, 6]);
    }

    /// The reader keeps what it took: it is told of the change next time,
    /// and does not lose rows it was already given.
    #[test]
    fn a_reader_disturbed_between_batches_keeps_what_it_read() {
        let h = history(1..=2 * N);
        let mut at = Cursor::default();
        let read = h.read_new(&mut at, |e| {
            if e.id == N {
                h.remove_where(|e| e.id == 1);
            }
            Some(e.id)
        });
        assert_eq!(read, Some((1..=N).collect()));
        assert_eq!(h.read_new(&mut at, |e| Some(e.id)), None);
        assert_eq!(at, Cursor::default());
    }
}
