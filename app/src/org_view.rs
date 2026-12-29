//! The Organizer tab: selection, collections, search, panes and the rename/delete/share dialogs.
//! Owned as one value of `App`.

use crate::*;

pub struct OrgView {
    /// Selected Organizer item.
    pub sel: Option<u64>,
    /// Ctrl and Shift click: the items the row menu and Delete act on.
    pub multi: table::MultiSelect,
    /// Selected Organizer collection; 0 is the Inbox.
    pub coll: u64,
    pub search: String,
    /// The "Filter by method" ticks (#2104).
    pub by_method: webprobe_core::method_filter::MethodFilter,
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
    pub by_method: webprobe_core::method_filter::MethodFilter,
    pub sort: (usize, bool),
}

impl OrgKey {
    /// Whether the Contents table shows `item`: the CSV export asks the same.
    pub fn keeps(&self, item: &crate::organizer::OrganizerItem) -> bool {
        item.collection == self.collection
            && self.status.is_none_or(|s| item.status == s)
            && (self.search.is_empty()
                || item.name.to_ascii_lowercase().contains(&self.search)
                || item.note.to_ascii_lowercase().contains(&self.search)
                || item
                    .service_host
                    .to_ascii_lowercase()
                    .contains(&self.search)
                || item.request.to_ascii_lowercase().contains(&self.search))
            && (self.by_method.is_all()
                || self
                    .by_method
                    .shows(&crate::util::parse_http(item.request.as_bytes()).method))
    }
}

impl OrgView {
    /// The ids of the Contents table's rows, in its order.
    pub fn order(&self) -> Vec<u64> {
        self.rows.rows().iter().map(|(item, _)| item.id).collect()
    }

    /// A click on row `id` of the Contents table, whose rows are `order`.
    pub fn click(&mut self, order: &[u64], id: u64, ctrl: bool, shift: bool) {
        self.multi.click(order, id, ctrl, shift);
        self.sel = self.multi.after_click(order, id);
    }

    /// The items Delete takes: the selected ones among the rows, `order`,
    /// and none that a filter hides.
    pub fn to_delete(&self, order: &[u64]) -> Vec<u64> {
        let Some(sel) = self.sel.filter(|id| order.contains(id)) else {
            return Vec::new();
        };
        self.multi.targets(order, sel)
    }

    /// What the Contents table shows now, at the Organizer's `revision`.
    pub fn key(&self, revision: u64, status: Option<crate::organizer::Status>) -> OrgKey {
        OrgKey {
            revision,
            collection: self.coll,
            status,
            search: self.search.to_ascii_lowercase(),
            by_method: self.by_method,
            sort: (self.table.sort_col, self.table.sort_asc),
        }
    }
}

/// Where the status filter is in egui's memory (#271).
pub fn status_filter_id() -> egui::Id {
    egui::Id::unique("org_status_filter_value")
}

impl OrgView {
    /// Select `item` in its collection, and drop the filters if one of them
    /// hides it.
    pub fn show(&mut self, ctx: &egui::Context, item: &crate::organizer::OrganizerItem) {
        self.coll = item.collection;
        // Contents: the only tab of the Inbox, the second of a collection.
        self.tab = usize::from(item.collection != 0);
        self.tab_coll = item.collection;
        self.sel = Some(item.id);
        let id = status_filter_id();
        let status = ctx.data(|d| d.get_temp::<Option<crate::organizer::Status>>(id));
        if !self.key(0, status.flatten()).keeps(item) {
            self.search.clear();
            self.by_method = Default::default();
            ctx.data_mut(|d| d.insert_temp(id, None::<crate::organizer::Status>));
        }
    }
}

impl Default for OrgView {
    fn default() -> Self {
        OrgView {
            sel: None,
            multi: table::MultiSelect::default(),
            coll: 0,
            search: String::new(),
            by_method: Default::default(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::organizer::{Organizer, Status};

    /// Delete takes what is selected: not the row that a Ctrl+click has just
    /// taken out, and not one that a filter hides.
    #[test]
    fn delete_takes_only_the_selected_rows() {
        let order = [1, 2, 3, 4];
        let mut view = OrgView::default();
        assert!(view.to_delete(&order).is_empty());
        for id in [1, 3, 4] {
            view.click(&order, id, true, false);
        }
        assert_eq!(view.to_delete(&order), [1, 3, 4]);
        view.click(&order, 3, true, false);
        assert_eq!(view.to_delete(&order), [1, 4]);
        view.click(&order, 4, true, false);
        assert_eq!((view.sel, view.to_delete(&order)), (Some(1), vec![1]));
        assert!(view.to_delete(&[2, 3]).is_empty(), "its row is hidden");
        view.click(&order, 1, true, false);
        assert_eq!(view.sel, None);
        assert!(view.to_delete(&order).is_empty());
    }

    /// #2104: the table and the CSV export ask [`OrgKey::keeps`].
    #[test]
    fn methods_that_are_not_ticked_are_hidden() {
        let mut org = Organizer::default();
        for method in ["GET", "OPTIONS", "PROPFIND"] {
            let request = format!("{method} / HTTP/1.1\r\nHost: a.test\r\n\r\n");
            org.add(method, "", &request, "", 1);
        }
        let mut view = OrgView::default();
        let shown = |view: &OrgView, status| -> Vec<String> {
            let key = view.key(1, status);
            let items = org.items.iter().filter(|i| key.keeps(i));
            items.map(|i| i.name.clone()).collect()
        };
        assert_eq!(shown(&view, None), ["GET", "OPTIONS", "PROPFIND"]);
        let before = view.key(1, None);
        view.by_method.show_options = false;
        assert!(view.key(1, None) != before, "the rows are built again");
        assert_eq!(shown(&view, None), ["GET", "PROPFIND"]);
        view.by_method.show_other = false;
        assert_eq!(shown(&view, None), ["GET"]);
        view.search = "options".into();
        assert!(shown(&view, None).is_empty());
        view = OrgView::default();
        view.search = "OPTIONS".into();
        assert_eq!(shown(&view, None), ["OPTIONS"]);
        assert!(shown(&view, Some(Status::Done)).is_empty());
        view.coll = 7;
        assert!(shown(&view, None).is_empty());
    }
}
