//! The Dashboard and scanner tab: tasks, search, new scan dialog, scan library and tables.
//! Owned as one value of `App`.

use crate::*;

pub struct DashView {
    /// Dashboard: selected task (0 crawl, 1 live audit, 2 active scan), task
    /// sub-tab, task search, New scan dialog, crawl capture switch.
    pub task: usize,
    pub sub: usize,
    pub search: String,
    pub items_table: table::TableState,
    pub new_scan_open: bool,
    pub new_scan_urls: String,
    /// New scan type: 0 Crawl and audit (Burp's default), 1 Audit selected items.
    pub new_scan_type: usize,
    /// R-11: the scan configuration library and the New scan selection.
    pub scan_lib: scan_library_ui::LibraryState,
    /// Shared table state for the scanner issue list.
    pub scan_table: table::TableState,
    pub scan_sel: Option<u64>,
}

impl Default for DashView {
    fn default() -> Self {
        DashView {
            task: 1,
            sub: 0,
            search: String::new(),
            items_table: table::TableState::sorted(),
            new_scan_open: false,
            new_scan_urls: String::new(),
            new_scan_type: 0,
            scan_lib: Default::default(),
            scan_table: table::TableState::sorted(),
            scan_sel: None,
        }
    }
}
