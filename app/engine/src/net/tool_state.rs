//! Type-erased per-Shared state for tools net does not know. A tool stores
//! its own state value under its Rust type, so `Shared` hosts the slot
//! without naming the tool's types (keeps net free of tool-module edges).

use std::any::{Any, TypeId};
use std::collections::HashMap;

use webprobe_support::sync::RwLock;

/// Declare a tool-state slot: a type that holds `$ty` behind an `Arc`, so
/// `Shared::tool_state.get_or_insert::<Name>()` hands out a shared handle that
/// derefs to the value (made with `Default`). One type per piece of state,
/// declared next to the code that owns it.
#[macro_export]
macro_rules! tool_slot {
    ($(#[$meta:meta])* $vis:vis $name:ident($ty:ty)) => {
        $(#[$meta])*
        #[derive(Clone, Default)]
        $vis struct $name(::std::sync::Arc<$ty>);

        impl ::std::ops::Deref for $name {
            type Target = $ty;
            fn deref(&self) -> &$ty {
                &self.0
            }
        }
    };
}
pub use tool_slot;

/// A bag of tool-owned states, one value per tool state type.
///
/// Proxy and scanner threads look slots up several times per exchange, and a
/// slot is made once, so looking up takes the lock shared.
pub struct ToolState {
    map: RwLock<HashMap<TypeId, Box<dyn Any + Send + Sync>>>,
}

impl Default for ToolState {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolState {
    pub fn new() -> Self {
        ToolState {
            map: RwLock::new(HashMap::new()),
        }
    }

    /// A copy of the tool state of type `T`, when the tool stored one.
    pub fn get<T: Any + Send + Sync + Clone>(&self) -> Option<T> {
        self.map
            .read()
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
            .cloned()
    }

    /// The tool state of type `T`, storing `T::default()` on first use.
    pub fn get_or_insert<T: Any + Send + Sync + Clone + Default>(&self) -> T {
        if let Some(v) = self.get::<T>() {
            return v;
        }
        // `entry` looks again: another thread may have made it meanwhile.
        self.map
            .write()
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(T::default()))
            .downcast_ref::<T>()
            .expect("slot type is keyed by TypeId")
            .clone()
    }

    /// Store (or replace) the tool state of type `T`.
    pub fn insert<T: Any + Send + Sync>(&self, v: T) {
        self.map.write().insert(TypeId::of::<T>(), Box::new(v));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[derive(Clone, Default)]
    struct Slot(Arc<u8>);
    #[derive(Clone, Default)]
    struct Other(Arc<u8>);

    #[test]
    fn a_slot_is_made_once_also_when_threads_race_for_it() {
        for _ in 0..50 {
            let (state, start) = (ToolState::new(), Barrier::new(4));
            let slots: Vec<Slot> = std::thread::scope(|s| {
                let asks: Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            start.wait();
                            state.get_or_insert::<Slot>()
                        })
                    })
                    .collect();
                asks.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(slots.iter().all(|x| Arc::ptr_eq(&x.0, &slots[0].0)));
            state.insert(Other(Arc::new(7)));
            assert_eq!(*state.get_or_insert::<Other>().0, 7);
            assert!(Arc::ptr_eq(&state.get::<Slot>().unwrap().0, &slots[0].0));
        }
    }

    /// A reader holding the lock does not keep another one out.
    #[test]
    fn looking_up_a_slot_takes_the_lock_shared() {
        let state = ToolState::new();
        let made = state.get_or_insert::<Slot>();
        let _reader = state.map.read();
        assert!(Arc::ptr_eq(&state.get_or_insert::<Slot>().0, &made.0));
    }
}
