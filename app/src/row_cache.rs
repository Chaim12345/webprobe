//! The rows a table shows, kept with what they were built from.
//!
//! The UI is immediate mode: a frame that filters, sorts, copies or parses
//! rows does it sixty times a second while nothing changes. Each table used to
//! keep its own copy with its own rule for when to make it again, keyed by a
//! formatted string or a hash. [`RowCache`] is that rule written once: a typed
//! key, made of the revision counters the engine keeps and the view's own
//! settings, and a rebuild only when it differs (ADR 0005, section 3).

use std::sync::Arc;

/// Rows shared by a handle, as a key: two are equal when they are the same
/// ones, not when they have the same in them.
#[derive(Clone, Debug)]
pub struct Same<T>(pub Arc<T>);

impl<T> PartialEq for Same<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// The rows built for a key of type `K`. `V` is what the screen draws from,
/// a `Vec` of rows as a rule; it is shared, so handing it to a frame or a
/// worker never copies it. Dereferences to `V`.
#[derive(Clone, Debug)]
pub struct RowCache<K, V> {
    /// `None` until the first build, and after [`Self::invalidate`].
    key: Option<K>,
    rows: Arc<V>,
    /// How often the rows were built, for the tests and the frame guard: a
    /// screen left alone must not add to it.
    #[cfg(test)]
    rebuilds: u64,
}

impl<K, V: Default> Default for RowCache<K, V> {
    fn default() -> Self {
        Self::holding(V::default())
    }
}

impl<K, V> std::ops::Deref for RowCache<K, V> {
    type Target = V;
    fn deref(&self) -> &V {
        &self.rows
    }
}

impl<K, V> RowCache<K, V> {
    /// Rows that belong to no key: the next look makes them anew.
    pub(crate) fn holding(rows: V) -> Self {
        RowCache {
            key: None,
            rows: Arc::new(rows),
            #[cfg(test)]
            rebuilds: 0,
        }
    }

    /// The rows as a handle, for a caller that needs them while it changes
    /// the rest of the screen.
    pub(crate) fn rows(&self) -> &Arc<V> {
        &self.rows
    }

    /// Forget what the rows were built for. They stay on screen until the new
    /// ones are there.
    pub(crate) fn invalidate(&mut self) {
        self.key = None;
    }

    /// Change the rows in place; copied first only while someone else still
    /// holds them.
    pub(crate) fn rows_mut(&mut self) -> &mut V
    where
        V: Clone,
    {
        Arc::make_mut(&mut self.rows)
    }

    /// The rows to change in place, when nobody else holds them.
    pub(crate) fn exclusive(&mut self) -> Option<&mut V> {
        Arc::get_mut(&mut self.rows)
    }

    #[cfg(test)]
    pub(crate) fn rebuilds(&self) -> u64 {
        self.rebuilds
    }
}

impl<K: PartialEq + Clone, V> RowCache<K, V> {
    /// True when the rows were built for `key`.
    pub(crate) fn is_current(&self, key: &K) -> bool {
        self.key.as_ref() == Some(key)
    }

    /// Take rows built elsewhere (a worker thread) for `key`; the old ones
    /// are handed back so that a long list can be freed off the UI thread.
    pub(crate) fn put(&mut self, key: &K, rows: V) -> Arc<V> {
        self.key = Some(key.clone());
        #[cfg(test)]
        {
            self.rebuilds += 1;
        }
        std::mem::replace(&mut self.rows, Arc::new(rows))
    }

    /// The rows for `key`, building them only when it changed.
    pub(crate) fn rows_for(&mut self, key: K, build: impl FnOnce() -> V) -> Arc<V> {
        if !self.is_current(&key) {
            let rows = build();
            self.put(&key, rows);
        }
        Arc::clone(&self.rows)
    }
}

#[cfg(test)]
mod tests {
    use super::RowCache;

    #[test]
    fn rows_are_built_once_per_key_and_shared_without_a_copy() {
        let mut cache: RowCache<(u64, String), Vec<u32>> = RowCache::default();
        assert!(cache.is_empty());
        let first = cache.rows_for((1, "a".into()), || vec![1, 2]);
        let again = cache.rows_for((1, "a".into()), || panic!("same key"));
        assert!(std::sync::Arc::ptr_eq(&first, &again));
        assert_eq!(cache.rebuilds(), 1);
        assert_eq!(*cache.rows_for((2, "a".into()), || vec![3]), [3]);
        assert_eq!(cache.rebuilds(), 2);
    }

    #[test]
    fn an_invalidated_cache_keeps_its_rows_until_they_are_built_again() {
        let mut cache: RowCache<u64, Vec<u32>> = RowCache::default();
        cache.rows_for(1, || vec![7]);
        cache.invalidate();
        assert!(!cache.is_current(&1));
        assert_eq!(**cache.rows(), [7]);
        cache.rows_for(1, || vec![8]);
        assert_eq!((cache[0], cache.rebuilds()), (8, 2));
    }
}
