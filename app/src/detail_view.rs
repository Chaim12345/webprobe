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
}

impl DetailView {
    /// #942 review: the Original / Auto-modified switches start at
    /// Auto-modified for each history item; picking another item resets them.
    pub fn follow_original_selection(&mut self, sel: Option<u64>) {
        if self.original_for != sel {
            self.original_for = sel;
            self.req_original = false;
            self.resp_original = false;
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
            dock_sel: 0,
            split: 260.0,
            req_original: false,
            resp_original: false,
            original_for: None,
        }
    }
}
