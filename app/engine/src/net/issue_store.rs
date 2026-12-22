//! The scan issues of `Shared`: the list behind a lock, with a revision
//! that changes whenever the list may have been written.
//!
//! The UI reads the issues on every frame (Dashboard, Scanner, site map).
//! It used to clone the list, or hash every issue, each time; with the
//! revision it asks for [`IssueStore::snapshot`], which is the same shared
//! list until a writer has had the lock.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use webprobe_support::issues::ScanIssue;
use webprobe_support::sync::{Mutex, MutexGuard};

#[derive(Default)]
pub struct IssueStore {
    rows: Mutex<Vec<ScanIssue>>,
    rev: AtomicU64,
    /// The list as of a revision, shared with readers.
    snap: Mutex<Option<(u64, Arc<Vec<ScanIssue>>)>>,
}

/// The lock on the issue list. Reading through it is free; taking it
/// mutably counts as a change, whether or not anything was written.
pub struct IssueGuard<'a> {
    rows: MutexGuard<'a, Vec<ScanIssue>>,
    rev: &'a AtomicU64,
}

impl IssueGuard<'_> {
    /// The revision of the list as this lock holds it.
    pub fn rev(&self) -> u64 {
        self.rev.load(Ordering::SeqCst)
    }
}

impl Deref for IssueGuard<'_> {
    type Target = Vec<ScanIssue>;
    fn deref(&self) -> &Vec<ScanIssue> {
        &self.rows
    }
}

impl DerefMut for IssueGuard<'_> {
    fn deref_mut(&mut self) -> &mut Vec<ScanIssue> {
        // Under the lock, so a snapshot never pairs an old revision with
        // newer rows.
        self.rev.fetch_add(1, Ordering::SeqCst);
        &mut self.rows
    }
}

impl IssueStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The list, as a `Mutex<Vec<ScanIssue>>` gives it.
    pub fn lock(&self) -> IssueGuard<'_> {
        IssueGuard {
            rows: self.rows.lock(),
            rev: &self.rev,
        }
    }

    /// Changes whenever the list may have changed.
    pub fn rev(&self) -> u64 {
        self.rev.load(Ordering::SeqCst)
    }

    /// The list as it is now, shared: a clone only after a change.
    pub fn snapshot(&self) -> Arc<Vec<ScanIssue>> {
        self.snapshot_rev().1
    }

    /// `snapshot` with the revision it belongs to, for caches keyed on it.
    pub fn snapshot_rev(&self) -> (u64, Arc<Vec<ScanIssue>>) {
        let rows = self.rows.lock();
        let rev = self.rev.load(Ordering::SeqCst);
        let mut snap = self.snap.lock();
        match &*snap {
            Some((at, list)) if *at == rev => (rev, list.clone()),
            _ => {
                let list = Arc::new(rows.clone());
                *snap = Some((rev, list.clone()));
                (rev, list)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_is_shared_until_a_writer_had_the_lock() {
        let store = IssueStore::new();
        store.lock().push(ScanIssue {
            id: 1,
            ..Default::default()
        });
        let (rev, a) = store.snapshot_rev();
        // Readers do not change the revision.
        assert_eq!(store.lock().len(), 1);
        assert!(store.lock().iter().any(|i| i.id == 1));
        let (same, b) = store.snapshot_rev();
        assert_eq!(rev, same);
        assert!(Arc::ptr_eq(&a, &b));
        // A writer does, and the next snapshot has its change.
        store.lock().retain(|i| i.id != 1);
        let (later, c) = store.snapshot_rev();
        assert_ne!(rev, later);
        assert!(c.is_empty() && a.len() == 1);
    }
}
