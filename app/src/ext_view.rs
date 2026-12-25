//! The Extensions tab: the list, details, the add dialog and BCheck loading.
//! Owned as one value of `App`.

use crate::*;

pub struct ExtView {
    /// Extensions (Burp layout).
    pub sub: usize,
    pub sel: Option<usize>,
    /// How many rows the Installed table had in the last frame.
    pub listed: usize,
    pub table: table::TableState,
    pub detail: usize,
    pub add_open: bool,
    pub add_path: String,
    /// Add dialog: Java (.jar) or WebProbe process extension.
    pub add_kind: webprobe_core::ext_store::Kind,
    /// An extension is being loaded in the background.
    pub loading: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set when a load from the Add dialog succeeded (closes the dialog).
    pub add_done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// #1753: the unanswered "may Java be downloaded?" question.
    pub java_ask: crate::extensions_ui::JavaAsk,
    /// Add dialog: where output and errors go, and auto-reload (#1002).
    pub add_routing: webprobe_core::ext_store::OutputRouting,
    pub add_auto_reload: bool,
    /// Add dialog: the result screen of the last load (#1002).
    pub add_result: std::sync::Arc<std::sync::Mutex<Option<crate::extensions_ui::AddResult>>>,
    /// Add dialog: a BApp file to ask about before it is installed (#2100).
    pub bapp_ask: crate::bapp_file_ui::Ask,
    /// A tab refresh is in flight / when the last one started (UI time).
    pub tab_busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// A stopped extension is being started again.
    pub restarting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// F-21: unanswered "may this extension use WebProbe AI?" questions.
    pub ai_consent: crate::extensions_ui::AiConsent,
    pub tab_at: f64,
    /// The extensions' message editors, beside the message shown (#1769).
    pub follow: crate::ext_follow::Follow,
    /// Extensions > Custom scan checks: path of the BCheck file to load.
    pub bcheck_load_path: String,
    /// Extensions > Custom scan checks: cached parse summaries (R-14).
    pub bcheck_ui_cache: crate::extensions_ui::BcheckUiCache,
    /// #1003: the Installed table's Search text (matches names).
    pub search: String,
    /// Extensions > BApp Store: the store's list and what is in flight.
    pub store: std::sync::Arc<std::sync::Mutex<crate::extensions_ui::StoreState>>,
    pub store_table: table::TableState,
    /// The selected BApp (its uuid).
    pub store_sel: Option<String>,
    /// The table's rows, keyed by what they were built from.
    pub store_rows: RowCache<crate::extensions_ui::StoreKey, Vec<webprobe_core::bapp_store::Bapp>>,
}

impl ExtView {
    /// Open the Add-extension dialog with an empty path field. The field kept
    /// the path of the last add, so after removing an extension and adding it
    /// again the new text was typed after the old one and made a doubled path
    /// that failed to load (#1033).
    pub fn open_add_dialog(&mut self) {
        // A click while the dialog is already open keeps what was typed.
        if !self.add_open {
            self.add_path.clear();
            if let Ok(mut r) = self.add_result.lock() {
                *r = None;
            }
            self.bapp_ask.clear();
        }
        self.add_open = true;
    }
}

impl Default for ExtView {
    fn default() -> Self {
        ExtView {
            sub: std::env::var("WEBPROBE_EXT_PAGE")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| *n < 6)
                .unwrap_or(0),
            sel: None,
            listed: 0,
            table: table::TableState::sorted(),
            detail: 0,
            add_open: false,
            add_path: String::new(),
            add_kind: webprobe_core::ext_store::Kind::Process,
            loading: Default::default(),
            add_done: Default::default(),
            java_ask: Default::default(),
            add_routing: Default::default(),
            add_auto_reload: false,
            add_result: Default::default(),
            bapp_ask: Default::default(),
            tab_busy: Default::default(),
            restarting: Default::default(),
            tab_at: 0.0,
            follow: Default::default(),
            bcheck_load_path: String::new(),
            bcheck_ui_cache: Default::default(),
            search: String::new(),
            ai_consent: crate::extensions_ui::AiConsent::default(),
            store: Default::default(),
            store_table: table::TableState::sorted(),
            store_sel: None,
            store_rows: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1033: opening the Add dialog after an earlier add starts with an
    /// empty path, so a re-add after Remove cannot become "old" + "new".
    #[test]
    fn the_add_dialog_opens_with_an_empty_path() {
        let mut ext = ExtView {
            add_path: "/tmp/demo/demo-ext.jar".into(),
            ..Default::default()
        };
        ext.open_add_dialog();
        assert!(ext.add_open);
        assert_eq!(ext.add_path, "");
        // Already open: the draft is not erased.
        ext.add_path = "/tmp/x.jar".into();
        ext.open_add_dialog();
        assert_eq!(ext.add_path, "/tmp/x.jar");
    }
}
