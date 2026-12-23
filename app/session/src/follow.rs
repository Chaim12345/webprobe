//! A follower is told of every change to a history as it is made, so a copy
//! of it can be kept elsewhere (the recovery log of a project, #1771).

use std::sync::Arc;
use webprobe_support::sync::RwLock;

/// One change to a history. Rows are handles: telling costs no copy.
pub enum Change<T> {
    /// A row was added, or the row with its id was changed.
    Put(Arc<T>),
    /// The rows with these ids are gone.
    Removed(Vec<u64>),
    /// These are all the rows there are now.
    Replaced(Vec<Arc<T>>),
}

/// Called with the history's lock held: it hands the change on and returns.
pub type Follower<T> = Arc<dyn Fn(Change<T>) + Send + Sync>;

/// Where a history keeps its follower.
pub(crate) struct Followed<T>(RwLock<Option<Follower<T>>>);

impl<T> Default for Followed<T> {
    fn default() -> Self {
        Followed(RwLock::new(None))
    }
}

impl<T> Followed<T> {
    /// Tell the follower, if there is one, what `change` gives.
    pub(crate) fn tell(&self, change: impl FnOnce() -> Change<T>) {
        if let Some(follower) = &*self.0.read() {
            follower(change());
        }
    }

    /// `follower` from now on, first told of `missed`.
    pub(crate) fn set(&self, follower: Option<Follower<T>>, missed: &[Arc<T>]) {
        if let Some(follower) = &follower {
            missed
                .iter()
                .for_each(|row| follower(Change::Put(row.clone())));
        }
        *self.0.write() = follower;
    }
}
