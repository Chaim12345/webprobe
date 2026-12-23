//! The Organizer of `Shared`: the items behind a lock, with a revision that
//! changes whenever they may have been written, as `issue_store` does for the
//! issues. The UI keys its table rows on it instead of copying and sorting
//! every item on every frame.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};

use webprobe_support::organizer::Organizer;
use webprobe_support::sync::{Mutex, MutexGuard};

#[derive(Default)]
pub struct OrganizerStore {
    organizer: Mutex<Organizer>,
    rev: AtomicU64,
}

/// The lock on the Organizer. Reading through it is free; taking it mutably
/// counts as a change, whether or not anything was written.
pub struct OrganizerGuard<'a> {
    organizer: MutexGuard<'a, Organizer>,
    rev: &'a AtomicU64,
}

impl OrganizerGuard<'_> {
    /// The revision of the Organizer as this lock holds it.
    pub fn rev(&self) -> u64 {
        self.rev.load(Ordering::SeqCst)
    }
}

impl Deref for OrganizerGuard<'_> {
    type Target = Organizer;
    fn deref(&self) -> &Organizer {
        &self.organizer
    }
}

impl DerefMut for OrganizerGuard<'_> {
    fn deref_mut(&mut self) -> &mut Organizer {
        // Under the lock, so a reader never pairs an old revision with newer
        // items.
        self.rev.fetch_add(1, Ordering::SeqCst);
        &mut self.organizer
    }
}

impl OrganizerStore {
    pub fn lock(&self) -> OrganizerGuard<'_> {
        OrganizerGuard {
            organizer: self.organizer.lock(),
            rev: &self.rev,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OrganizerStore;

    #[test]
    fn only_a_write_changes_the_organizer_revision() {
        let store = OrganizerStore::default();
        let before = store.lock().rev();
        assert!(store.lock().list().is_empty());
        assert_eq!(store.lock().inbox_new, 0);
        assert_eq!(store.lock().rev(), before);
        store.lock().add_collection("to share");
        assert!(store.lock().rev() > before);
    }
}
