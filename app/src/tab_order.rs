//! The order of the top-level tool tabs. Burp lets the user drag them and
//! restores its own order with View > "Restore default tab layout". Like
//! hotkeys this is a user setting, kept in `~/.config/webprobe/tabs.json`.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    tabs: Vec<String>,
}

/// Where a dragged tool tab is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabDrop {
    /// Index in the full ordered list: a visible tab, or a row in the "»" menu.
    Slot(usize),
    /// The "»" button. The tab moves to the first overflow slot.
    OverflowButton,
}

/// Index for [`TabOrder::move_tab`] when a drag ends on `drop`.
///
/// `shown` is how many tabs fit in the visible row. The overflow button
/// uses that index, or the last index when `shown` is past the end.
/// The dragged tab's own slot returns [`None`].
pub fn tab_drop_index(from: usize, drop: TabDrop, shown: usize, len: usize) -> Option<usize> {
    if len == 0 || from >= len {
        return None;
    }
    let to = match drop {
        TabDrop::OverflowButton => {
            if shown >= len {
                len - 1
            } else {
                shown
            }
        }
        TabDrop::Slot(index) => index,
    };
    if to >= len || to == from {
        None
    } else {
        Some(to)
    }
}

/// Positions into the default tab list, in the order the user left them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabOrder {
    order: Vec<usize>,
    /// Position (in the shown order) of the tab being dragged.
    pub drag_from: Option<usize>,
}

impl TabOrder {
    /// The saved names resolved against today's tabs: an unknown or repeated
    /// name is dropped, and a tab the file does not name keeps its default
    /// place after the ones it does.
    pub fn from_names(saved: &[String], defaults: &[&str]) -> Self {
        let mut order = Vec::with_capacity(defaults.len());
        for name in saved {
            if let Some(i) = defaults.iter().position(|d| d == name)
                && !order.contains(&i)
            {
                order.push(i);
            }
        }
        for i in 0..defaults.len() {
            if !order.contains(&i) {
                order.push(i);
            }
        }
        TabOrder {
            order,
            drag_from: None,
        }
    }

    pub fn from_json(text: &str, defaults: &[&str]) -> Self {
        let saved: Saved = serde_json::from_str(text).unwrap_or_default();
        Self::from_names(&saved.tabs, defaults)
    }

    pub fn to_json(&self, defaults: &[&str]) -> String {
        let saved = Saved {
            tabs: self
                .order
                .iter()
                .filter_map(|i| defaults.get(*i).map(|n| n.to_string()))
                .collect(),
        };
        serde_json::to_string_pretty(&saved).unwrap_or_default()
    }

    /// Default-list indices in shown order, for `count` tabs.
    pub fn indices(&self, count: usize) -> Vec<usize> {
        if self.order.len() == count && (0..count).all(|i| self.order.contains(&i)) {
            self.order.clone()
        } else {
            (0..count).collect()
        }
    }

    pub fn is_default(&self) -> bool {
        self.order.iter().enumerate().all(|(at, i)| at == *i)
    }

    /// Move the tab shown at `from` to position `to`. False when nothing moved.
    pub fn move_tab(&mut self, from: usize, to: usize) -> bool {
        if from >= self.order.len() || to >= self.order.len() || from == to {
            return false;
        }
        let tab = self.order.remove(from);
        self.order.insert(to, tab);
        true
    }

    pub fn reset(&mut self) {
        self.order.sort_unstable();
        self.drag_from = None;
    }

    pub fn config_path() -> std::path::PathBuf {
        crate::shortcuts::Shortcuts::config_path().with_file_name("tabs.json")
    }

    pub fn load(defaults: &[&str]) -> Self {
        // Tests draw the default bar whatever this machine's user saved.
        if cfg!(test) {
            return Self::from_names(&[], defaults);
        }
        match std::fs::read_to_string(Self::config_path()) {
            Ok(text) => Self::from_json(&text, defaults),
            Err(_) => Self::from_names(&[], defaults),
        }
    }

    /// Best effort: a tab order that cannot be saved still applies now.
    pub fn save(&self, defaults: &[&str]) {
        // A test that drags a tab must not rewrite the user's own order.
        if cfg!(test) {
            return;
        }
        let path = Self::config_path();
        if self.is_default() {
            let _ = webprobe_core::files::remove(&path);
            return;
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&path, self.to_json(defaults));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [&str; 4] = ["Dashboard", "Target", "Proxy", "Repeater"];

    #[test]
    fn no_saved_order_is_the_default_order() {
        let o = TabOrder::from_names(&[], &D);
        assert_eq!(o.indices(4), [0, 1, 2, 3]);
        assert!(o.is_default());
    }

    #[test]
    fn a_dragged_tab_moves_and_the_others_keep_their_order() {
        let mut o = TabOrder::from_names(&[], &D);
        assert!(o.move_tab(3, 0));
        assert_eq!(o.indices(4), [3, 0, 1, 2]);
        assert!(o.move_tab(0, 2));
        assert_eq!(o.indices(4), [0, 1, 3, 2]);
        assert!(!o.move_tab(1, 1));
        assert!(!o.move_tab(9, 0));
    }

    /// The "»" button and its rows are drop targets. The button inserts at
    /// `shown` (the first overflow slot). A row uses its index in the full
    /// list. The dragged tab's own slot is not a move.
    #[test]
    fn dropping_on_the_overflow_lands_in_the_full_list() {
        const NAMES: [&str; 6] = ["A", "B", "C", "D", "E", "F"];
        let shown = 4;
        let len = NAMES.len();

        let mut order = TabOrder::from_names(&[], &NAMES);
        let from = shown - 1;
        let to = tab_drop_index(from, TabDrop::OverflowButton, shown, len).expect("button");
        assert_eq!(to, shown, "the overflow button inserts at shown");
        assert!(order.move_tab(from, to));
        assert_eq!(order.indices(len), [0, 1, 2, 4, 3, 5]);
        assert_eq!(order.indices(len)[shown], from);

        let mut order = TabOrder::from_names(&[], &NAMES);
        let row = shown + 1;
        let to = tab_drop_index(0, TabDrop::Slot(row), shown, len).expect("row");
        assert_eq!(to, row, "an overflow row uses its full-list index");
        assert!(order.move_tab(0, to));
        assert_eq!(order.indices(len), [1, 2, 3, 4, 5, 0]);
        assert_eq!(order.indices(len)[row], 0);

        let mut order = TabOrder::from_names(&[], &NAMES);
        assert!(tab_drop_index(2, TabDrop::Slot(2), shown, len).is_none());
        assert!(!order.move_tab(2, 2));
        assert_eq!(order.indices(len), [0, 1, 2, 3, 4, 5]);

        assert_eq!(
            tab_drop_index(1, TabDrop::OverflowButton, len, len),
            Some(len - 1),
            "shown past the end lands on the last index"
        );
        assert!(tab_drop_index(len - 1, TabDrop::OverflowButton, len + 3, len).is_none());
    }

    #[test]
    fn the_order_survives_a_save_and_load() {
        let mut o = TabOrder::from_names(&[], &D);
        o.move_tab(3, 1);
        let back = TabOrder::from_json(&o.to_json(&D), &D);
        assert_eq!(back.indices(4), [0, 3, 1, 2]);
    }

    #[test]
    fn a_file_from_another_version_still_shows_every_tab_once() {
        let saved = ["Repeater", "Gone", "Repeater", "Target"].map(String::from);
        let o = TabOrder::from_names(&saved, &D);
        assert_eq!(o.indices(4), [3, 1, 0, 2]);
        assert_eq!(TabOrder::from_json("not json", &D).indices(4), [0, 1, 2, 3]);
    }

    #[test]
    fn restore_default_puts_the_tabs_back() {
        let mut o = TabOrder::from_names(&[], &D);
        o.move_tab(0, 3);
        o.reset();
        assert!(o.is_default());
    }
}
