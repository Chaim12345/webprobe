//! Walking a long list of rows without holding its lock while the reader
//! works, for the proxy history and the WebSocket history.
//!
//! A walk takes handles to a few rows under the lock, lets go of it, and only
//! then gives the rows to the reader. So the proxy threads that record
//! traffic never wait for a filter, a parser or a slow disk, and a reader may
//! take any other lock. Rows may come and go between two batches: a walk goes
//! on after the last row it gave that is still there.

use std::collections::HashMap;
use std::ops::{ControlFlow, Deref, Range};
use std::sync::Arc;

/// How many handles are taken each time the lock is held.
pub(crate) const BATCH: usize = 1024;

/// A row with an id that rises, but for a few neighbours, with its place.
pub(crate) trait Numbered {
    fn number(&self) -> u64;
}

impl<E: Numbered> Numbered for Arc<E> {
    fn number(&self) -> u64 {
        E::number(self)
    }
}

/// The numbers of rows, in the order of the rows.
pub(crate) struct Ids<'a>(pub(crate) &'a [u64]);

impl Numbered for u64 {
    fn number(&self) -> u64 {
        *self
    }
}

/// Rows in their order, each found by its place.
pub(crate) trait List {
    /// A handle to a row.
    type Row: Clone + Numbered;
    fn count(&self) -> usize;
    /// The number of the row at `at`, which must be there.
    fn number_at(&self, at: usize) -> u64;
    /// The rows of a range, which must be there.
    fn take(&self, range: Range<usize>) -> Vec<Self::Row>;
}

impl<T: Clone + Numbered> List for Vec<T> {
    type Row = T;

    fn count(&self) -> usize {
        self.len()
    }

    fn number_at(&self, at: usize) -> u64 {
        self[at].number()
    }

    fn take(&self, range: Range<usize>) -> Vec<T> {
        self[range].to_vec()
    }
}

impl List for Ids<'_> {
    type Row = u64;

    fn count(&self) -> usize {
        self.0.len()
    }

    fn number_at(&self, at: usize) -> u64 {
        self.0[at]
    }

    fn take(&self, range: Range<usize>) -> Vec<u64> {
        self.0[range].to_vec()
    }
}

/// A list of shared rows under a lock, read a batch at a time.
pub(crate) trait Batched {
    type List: List;
    /// The rows under their lock.
    fn held(&self) -> impl Deref<Target = Self::List>;
    /// Changes when the rows were replaced as a whole. It only changes with
    /// the lock held.
    fn generation(&self) -> u64;
}

/// Where the row with `id` is, without going through the list when it can be
/// helped: the newest row first, then a binary search and the places around
/// where it lands (rows that finished out of order). Only when that misses is
/// the list walked, newest first.
pub(crate) fn index_of<L: List>(rows: &L, id: u64) -> Option<usize> {
    let last = rows.count().checked_sub(1)?;
    if rows.number_at(last) == id {
        return Some(last);
    }
    let (mut low, mut high) = (0, rows.count());
    while low < high {
        let middle = low + (high - low) / 2;
        if rows.number_at(middle) < id {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    let mut near = low.saturating_sub(16)..(low + 16).min(rows.count());
    if let Some(i) = near.find(|&i| rows.number_at(i) == id) {
        return Some(i);
    }
    (0..rows.count()).rev().find(|&i| rows.number_at(i) == id)
}

/// Where the first of `batch` that is still in `rows` is now.
fn survivor<L: List>(rows: &L, batch: impl Iterator<Item = u64>) -> Option<usize> {
    let rank: HashMap<u64, usize> = batch.enumerate().map(|(n, id)| (id, n)).collect();
    (0..rows.count())
        .filter_map(|at| rank.get(&rows.number_at(at)).map(|n| (*n, at)))
        .min()
        .map(|(_, at)| at)
}

/// Where a walk to the newest row goes on: `next`, unless the rows before it
/// changed since `batch`, which ended there, was taken.
fn resume_up<L: List>(rows: &L, next: usize, batch: &[L::Row]) -> usize {
    let Some(last) = batch.last().map(L::Row::number) else {
        return next.min(rows.count());
    };
    if next > 0 && next <= rows.count() && rows.number_at(next - 1) == last {
        return next;
    }
    match survivor(rows, batch.iter().rev().map(L::Row::number)) {
        Some(at) => at + 1,
        // The whole batch is gone. Ids grow as rows are recorded, so go on
        // at the first newer one.
        None => (0..rows.count())
            .find(|&at| rows.number_at(at) > last)
            .unwrap_or(rows.count()),
    }
}

/// The same for a walk to the oldest row, which goes on below `next`, where
/// `batch` began.
fn resume_down<L: List>(rows: &L, next: usize, batch: &[L::Row]) -> usize {
    let Some(first) = batch.first().map(L::Row::number) else {
        return next.min(rows.count());
    };
    if next < rows.count() && rows.number_at(next) == first {
        return next;
    }
    match survivor(rows, batch.iter().map(L::Row::number)) {
        Some(at) => at,
        None => (0..rows.count())
            .rev()
            .find(|&at| rows.number_at(at) < first)
            .map_or(0, |at| at + 1),
    }
}

/// A handle to a row of the list `L` holds.
type RowOf<L> = <<L as Batched>::List as List>::Row;

/// Give `f` each row, oldest first, until it breaks or the rows there were at
/// the start are done, taking `batch_size` handles at a time. Returns how many
/// rows stand up to the last one given, and its id (0 when none); `None` when
/// the rows were replaced as a whole meanwhile, which ends the walk.
pub(crate) fn walk_up<L: Batched>(
    list: &L,
    batch_size: usize,
    mut f: impl FnMut(&RowOf<L>) -> ControlFlow<()>,
) -> Option<(usize, u64)> {
    let batch_size = batch_size.max(1);
    let mut batch: Vec<RowOf<L>> = Vec::new();
    let mut next = 0;
    // Where the walk ends, and which list it is of.
    let mut started = None;
    loop {
        let (fresh, upto, last_id, end) = {
            let rows = list.held();
            let (end, generation) = started.unwrap_or((rows.count(), list.generation()));
            if generation != list.generation() {
                return None;
            }
            let from = resume_up(&*rows, next, &batch);
            // Rows removed before this place move the end down too.
            let end = (end + from).saturating_sub(next).clamp(from, rows.count());
            started = Some((end, generation));
            next = from;
            let upto = end.min(from + batch_size);
            let last_id = upto.checked_sub(1).map_or(0, |at| rows.number_at(at));
            (rows.take(from..upto), upto, last_id, end)
        };
        batch = fresh;
        for (n, e) in batch.iter().enumerate() {
            if f(e).is_break() {
                return Some((next + n + 1, e.number()));
            }
        }
        if upto >= end {
            return Some((upto, last_id));
        }
        next = upto;
    }
}

/// Give `f` each row, newest first, until it breaks. Rows recorded meanwhile
/// are not given; the rows replaced as a whole end it.
pub(crate) fn walk_down<L: Batched>(list: &L, mut f: impl FnMut(&RowOf<L>) -> ControlFlow<()>) {
    let mut batch: Vec<RowOf<L>> = Vec::new();
    let mut next = usize::MAX;
    let mut started = None;
    while next > 0 {
        let fresh = {
            let rows = list.held();
            if *started.get_or_insert(list.generation()) != list.generation() {
                return;
            }
            let end = resume_down(&*rows, next, &batch);
            next = end.saturating_sub(BATCH);
            rows.take(next..end)
        };
        batch = fresh;
        for e in batch.iter().rev() {
            if f(e).is_break() {
                return;
            }
        }
    }
}
