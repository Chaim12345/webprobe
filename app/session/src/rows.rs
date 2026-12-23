//! Walking a long list of rows without holding its lock while the reader
//! works, for the proxy history and the WebSocket history.
//!
//! A walk takes handles to a few rows under the lock, lets go of it, and only
//! then gives the rows to the reader. So the proxy threads that record
//! traffic never wait for a filter, a parser or a slow disk, and a reader may
//! take any other lock. Rows may come and go between two batches: a walk goes
//! on after the last row it gave that is still there.

use std::collections::HashMap;
use std::ops::{ControlFlow, Deref};
use std::sync::Arc;

/// How many handles are taken each time the lock is held.
pub(crate) const BATCH: usize = 1024;

/// A row with an id that rises, but for a few neighbours, with its place.
pub(crate) trait Numbered {
    fn number(&self) -> u64;
}

/// A list of shared rows under a lock, read a batch at a time.
pub(crate) trait Batched {
    type Item: Numbered;
    /// The rows under their lock.
    fn held(&self) -> impl Deref<Target = Vec<Arc<Self::Item>>>;
    /// Changes when the rows were replaced as a whole. It only changes with
    /// the lock held.
    fn generation(&self) -> u64;
}

/// Where the row with `id` is, without going through the list when it can be
/// helped: the newest row first, then a binary search and the places around
/// where it lands (rows that finished out of order). Only when that misses is
/// the list walked, newest first.
pub(crate) fn index_of<E: Numbered>(rows: &[Arc<E>], id: u64) -> Option<usize> {
    let last = rows.len().checked_sub(1)?;
    if rows[last].number() == id {
        return Some(last);
    }
    let at = rows.partition_point(|e| e.number() < id);
    let near = at.saturating_sub(16)..(at + 16).min(rows.len());
    if let Some(i) = near.clone().find(|&i| rows[i].number() == id) {
        return Some(i);
    }
    rows.iter().rposition(|e| e.number() == id)
}

/// Where the first of `batch` that is still in `rows` is now.
fn survivor<'a, E: Numbered + 'a>(
    rows: &[Arc<E>],
    batch: impl Iterator<Item = &'a Arc<E>>,
) -> Option<usize> {
    let rank: HashMap<u64, usize> = batch.enumerate().map(|(n, e)| (e.number(), n)).collect();
    rows.iter()
        .enumerate()
        .filter_map(|(at, e)| rank.get(&e.number()).map(|n| (*n, at)))
        .min()
        .map(|(_, at)| at)
}

/// Where a walk to the newest row goes on: `next`, unless the rows before it
/// changed since `batch`, which ended there, was taken.
fn resume_up<E: Numbered>(rows: &[Arc<E>], next: usize, batch: &[Arc<E>]) -> usize {
    let Some(last) = batch.last() else {
        return next.min(rows.len());
    };
    if next > 0
        && rows
            .get(next - 1)
            .is_some_and(|e| e.number() == last.number())
    {
        return next;
    }
    match survivor(rows, batch.iter().rev()) {
        Some(at) => at + 1,
        // The whole batch is gone. Ids grow as rows are recorded, so go on
        // at the first newer one.
        None => (rows.iter().position(|e| e.number() > last.number())).unwrap_or(rows.len()),
    }
}

/// The same for a walk to the oldest row, which goes on below `next`, where
/// `batch` began.
fn resume_down<E: Numbered>(rows: &[Arc<E>], next: usize, batch: &[Arc<E>]) -> usize {
    let Some(first) = batch.first() else {
        return next.min(rows.len());
    };
    if rows.get(next).is_some_and(|e| e.number() == first.number()) {
        return next;
    }
    match survivor(rows, batch.iter()) {
        Some(at) => at,
        None => {
            (rows.iter().rposition(|e| e.number() < first.number())).map_or(0, |at| at + 1)
        }
    }
}

/// Give `f` each row, oldest first, until it breaks or the rows there were at
/// the start are done, taking `batch_size` handles at a time. Returns how many
/// rows stand up to the last one given, and its id (0 when none); `None` when
/// the rows were replaced as a whole meanwhile, which ends the walk.
pub(crate) fn walk_up<L: Batched>(
    list: &L,
    batch_size: usize,
    mut f: impl FnMut(&Arc<L::Item>) -> ControlFlow<()>,
) -> Option<(usize, u64)> {
    let batch_size = batch_size.max(1);
    let mut batch: Vec<Arc<L::Item>> = Vec::new();
    let mut next = 0;
    // Where the walk ends, and which list it is of.
    let mut started = None;
    loop {
        let (fresh, upto, last_id, end) = {
            let rows = list.held();
            let (end, generation) = started.unwrap_or((rows.len(), list.generation()));
            if generation != list.generation() {
                return None;
            }
            let from = resume_up(&rows, next, &batch);
            // Rows removed before this place move the end down too.
            let end = (end + from).saturating_sub(next).clamp(from, rows.len());
            started = Some((end, generation));
            next = from;
            let upto = end.min(from + batch_size);
            let last_id = rows[..upto].last().map_or(0, |e| e.number());
            (rows[from..upto].to_vec(), upto, last_id, end)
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
pub(crate) fn walk_down<L: Batched>(
    list: &L,
    mut f: impl FnMut(&Arc<L::Item>) -> ControlFlow<()>,
) {
    let mut batch: Vec<Arc<L::Item>> = Vec::new();
    let mut next = usize::MAX;
    let mut started = None;
    while next > 0 {
        let fresh = {
            let rows = list.held();
            if *started.get_or_insert(list.generation()) != list.generation() {
                return;
            }
            let end = resume_down(&rows, next, &batch);
            next = end.saturating_sub(BATCH);
            rows[next..end].to_vec()
        };
        batch = fresh;
        for e in batch.iter().rev() {
            if f(e).is_break() {
                return;
            }
        }
    }
}
