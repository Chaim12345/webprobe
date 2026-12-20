//! S-04: the bodies of script responses seen so far, by URL, so a page's
//! external scripts can be analysed with its inline ones (research §1.2:
//! Burp's `Zs10` cache of fetched `<script src>` bodies).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Most scripts kept, the largest one kept, and the most text kept in all.
const MAX_SCRIPTS: usize = 256;
pub const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// Script text by absolute URL; the oldest go first when it is full.
#[derive(Default)]
pub struct ScriptStore {
    by_url: HashMap<String, Arc<str>>,
    order: VecDeque<String>,
    bytes: usize,
}

impl ScriptStore {
    /// Remember `text` as the script at `url` (replacing an older body).
    /// One over [`MAX_SCRIPT_BYTES`] is not kept.
    pub fn put(&mut self, url: &str, text: &str) {
        if text.len() > MAX_SCRIPT_BYTES {
            return;
        }
        self.forget(url);
        self.bytes += text.len();
        self.by_url.insert(url.to_string(), Arc::from(text));
        self.order.push_back(url.to_string());
        while self.order.len() > MAX_SCRIPTS || self.bytes > MAX_TOTAL_BYTES {
            let Some(oldest) = self.order.front().cloned() else {
                break;
            };
            self.forget(&oldest);
        }
    }

    pub fn get(&self, url: &str) -> Option<Arc<str>> {
        self.by_url.get(url).cloned()
    }

    pub fn clear(&mut self) {
        *self = ScriptStore::default();
    }

    fn forget(&mut self, url: &str) {
        if let Some(old) = self.by_url.remove(url) {
            self.bytes -= old.len();
            self.order.retain(|u| u != url);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_replaces_a_url_and_drops_the_oldest_when_full() {
        let mut store = ScriptStore::default();
        store.put("http://a.test/x.js", "one");
        store.put("http://a.test/x.js", "two!");
        assert_eq!(store.get("http://a.test/x.js").as_deref(), Some("two!"));
        assert_eq!((store.order.len(), store.bytes), (1, 4));
        for i in 0..MAX_SCRIPTS {
            store.put(&format!("http://a.test/{i}.js"), "x");
        }
        assert!(store.get("http://a.test/x.js").is_none(), "oldest dropped");
        assert_eq!(store.order.len(), MAX_SCRIPTS);
        assert_eq!(store.bytes, MAX_SCRIPTS);
        // Too large to keep; several large ones stay under the total.
        store.put("http://a.test/big.js", &"x".repeat(MAX_SCRIPT_BYTES + 1));
        assert!(store.get("http://a.test/big.js").is_none());
        for i in 0..10 {
            store.put(
                &format!("http://a.test/l{i}.js"),
                &"x".repeat(MAX_SCRIPT_BYTES),
            );
        }
        assert!(store.bytes <= MAX_TOTAL_BYTES);
        assert!(store.get("http://a.test/l9.js").is_some());
        assert!(store.get("http://a.test/l0.js").is_none());
        store.clear();
        assert_eq!((store.order.len(), store.bytes), (0, 0));
    }
}
