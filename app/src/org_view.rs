//! The Organizer tab: selection, collections, search, panes and the rename/delete/share dialogs.
//! Owned as one value of `App`.

use crate::*;

pub struct OrgView {
    /// Selected Organizer item.
    pub sel: Option<u64>,
    /// Selected Organizer collection; 0 is the Inbox.
    pub coll: u64,
    pub search: String,
    pub table: table::TableState,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    /// Organizer right-pane tab (Inbox: 0 = Contents; custom: 0 = About,
    /// 1 = Contents) and the collection it belongs to.
    pub tab: usize,
    pub tab_coll: u64,
    /// Collection being renamed inline in the rail, with the edit buffer.
    pub renaming: Option<u64>,
    pub rename_buf: String,
    /// Rename / delete-confirmation / share modal target collection.
    pub rename_modal: Option<u64>,
    pub delete_modal: Option<u64>,
    pub share_modal: Option<u64>,
    /// The JSON its dialog shows, for the collection and the Organizer's
    /// revision.
    pub shared: RowCache<(u64, u64), Option<String>>,
    /// Parsed Contents columns per item, kept between frames (#931).
    pub columns: crate::organizer::ColumnCache,
    /// The Contents table's rows, filtered and sorted.
    pub rows: RowCache<OrgKey, OrgRows>,
}

/// The Contents table's rows: each item with its parsed columns.
pub type OrgRows = Vec<(
    crate::organizer::OrganizerItem,
    crate::organizer::ItemColumns,
)>;

/// What the Contents table's rows were built from.
#[derive(Clone, PartialEq)]
pub struct OrgKey {
    /// The Organizer's revision.
    pub revision: u64,
    pub collection: u64,
    pub status: Option<crate::organizer::Status>,
    pub search: String,
    pub sort: (usize, bool),
}

impl Default for OrgView {
    fn default() -> Self {
        OrgView {
            sel: None,
            coll: 0,
            search: String::new(),
            table: table::TableState::sorted(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            tab: 0,
            tab_coll: u64::MAX,
            renaming: None,
            rename_buf: String::new(),
            rename_modal: None,
            delete_modal: None,
            share_modal: None,
            shared: Default::default(),
            columns: Default::default(),
            rows: Default::default(),
        }
    }
}
