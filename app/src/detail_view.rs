//! The message detail area shared by Proxy, Dashboard and Target: request/response panes, issue panes and filter, inspector and dock.
//! Owned as one value of `App`.

use crate::*;

pub struct DetailView {
    pub sub: usize,
    pub view: usize,
    /// Burp message panes and Inspector under the Proxy history.
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    /// Selected tab of the issue detail view (Advisory, Request, Response, ...)
    /// and the state of its message pane.
    pub issue_tab: usize,
    pub issue_pane: msgpane::PaneState,
    pub issue_filter: issue_view::IssueFilter,
    pub insp: msgpane::InspectorState,
    /// Right dock: 0 Inspector, 1 Notes, 2 collapsed.
    pub dock_sel: usize,
    /// Height of the Proxy message pane, dragged by the splitter (B-05).
    pub split: f32,
    /// #942: show the original request / response instead of the
    /// auto-modified one, for an item the proxy's rules changed.
    pub req_original: bool,
    pub resp_original: bool,
    /// The history item those two switches belong to.
    pub original_for: Option<u64>,
    /// The history item the panes show, kept between frames.
    pub shown: Option<ShownEntry>,
}

/// The selected history item as the detail panes show it, fetched when the
/// selection or the history's in-place edits change. Before, every frame
/// looked the row up under the history lock and copied its request into
/// origin form.
pub struct ShownEntry {
    /// (item id, `ProxyHistory::edits`).
    pub key: (u64, u64),
    pub entry: net::HistEntry,
    /// The request in origin form, as Burp shows it.
    pub req: std::sync::Arc<[u8]>,
    pub orig_req: Option<std::sync::Arc<[u8]>>,
}

impl DetailView {
    /// The history item `sel`, from the kept copy when it is current.
    pub fn shown_entry(&mut self, shared: &net::Shared, sel: Option<u64>) -> Option<&ShownEntry> {
        let Some(id) = sel else {
            self.shown = None;
            return None;
        };
        let key = (id, shared.history.edits());
        if self.shown.as_ref().is_none_or(|s| s.key != key) {
            self.shown = shared.history.get(id).map(|entry| ShownEntry {
                key,
                req: util::origin_form(&entry.req_raw).into_owned().into(),
                orig_req: entry
                    .orig_req
                    .as_ref()
                    .map(|r| util::origin_form(r).into_owned().into()),
                entry,
            });
        }
        self.shown.as_ref()
    }
}

impl DetailView {
    /// #942 review: the Original / Auto-modified switches start where
    /// "Default Proxy history message display" says (Auto-modified unless
    /// changed) for each history item; picking another item resets them.
    pub fn follow_original_selection(&mut self, sel: Option<u64>) {
        if self.original_for != sel {
            self.original_for = sel;
            let (request, response) = crate::ui_prefs::with(|p| {
                (p.tools.original_requests, p.tools.original_responses)
            });
            self.req_original = request;
            self.resp_original = response;
        }
    }
}

impl Default for DetailView {
    fn default() -> Self {
        DetailView {
            sub: 0,
            view: 0,
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            issue_tab: 0,
            issue_pane: msgpane::PaneState::default(),
            issue_filter: issue_view::IssueFilter::default(),
            insp: msgpane::InspectorState::default(),
            // 2 is the collapsed panel.
            dock_sel: if crate::ui_prefs::with(|p| p.side_panel.always_collapsed) {
                2
            } else {
                0
            },
            split: 260.0,
            req_original: false,
            resp_original: false,
            original_for: None,
            shown: None,
        }
    }
}
