//! Type-erased per-Shared state for tools net does not know. A tool stores
//! its own state value under its Rust type, so `Shared` hosts the slot
//! without naming the tool's types (keeps net free of tool-module edges).

use std::any::{Any, TypeId};
use std::collections::HashMap;

use webprobe_support::sync::Mutex;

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
pub struct ToolState {
    map: Mutex<HashMap<TypeId, Box<dyn Any + Send + Sync>>>,
}

impl Default for ToolState {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolState {
    pub fn new() -> Self {
        ToolState {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// A copy of the tool state of type `T`, when the tool stored one.
    pub fn get<T: Any + Send + Sync + Clone>(&self) -> Option<T> {
        self.map
            .lock()
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
            .cloned()
    }

    /// The tool state of type `T`, storing `T::default()` on first use.
    pub fn get_or_insert<T: Any + Send + Sync + Clone + Default>(&self) -> T {
        self.map
            .lock()
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(T::default()))
            .downcast_ref::<T>()
            .expect("slot type is keyed by TypeId")
            .clone()
    }

    /// Store (or replace) the tool state of type `T`.
    pub fn insert<T: Any + Send + Sync>(&self, v: T) {
        self.map.lock().insert(TypeId::of::<T>(), Box::new(v));
    }
}
