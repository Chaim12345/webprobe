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
    /// Picked in the menu of a Request or Response view.
    pub asked: Option<crate::view_menu::Asked>,
    pub issue_pane: msgpane::PaneState,
    pub issue_filter: issue_view::IssueFilter,
    /// The origins the issue views show.
    pub issue_origins: std::cell::RefCell<crate::issue_origin::IssueOrigins>,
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
    /// (item id, `ProxyHistory::edits`), or the version of an open request.
    pub key: (u64, u64),
    pub entry: net::HistEntry,
    /// The request in origin form, as Burp shows it.
    pub req: std::sync::Arc<[u8]>,
    pub orig_req: Option<std::sync::Arc<[u8]>>,
}

/// How long a frame waits for a message that is being read from the project
/// file. Most are there sooner, and the panes are then not empty for a frame.
const WAIT_FOR_MESSAGE: std::time::Duration = std::time::Duration::from_millis(8);

/// Whether the messages of `e` can be shown in this frame. The UI thread never
/// reads the project file (DL-6): messages that are still there are read by
/// a worker, and a frame that comes when they are in is told so here.
pub(crate) fn at_hand(shared: &std::sync::Arc<net::Shared>, e: &net::HistEntry) -> bool {
    use std::collections::HashSet;
    use webprobe_core::body::{Body, BodyHash};
    use webprobe_core::sync::Mutex;
    static READING: Mutex<Option<HashSet<BodyHash>>> = Mutex::new(None);

    let bodies = [
        Some(&e.req_raw),
        e.resp_raw.as_ref(),
        e.orig_req.as_ref(),
        e.orig_resp.as_ref(),
    ];
    let missing: Vec<Body> = (bodies.into_iter().flatten())
        .filter(|body| !body.is_at_hand())
        .cloned()
        .collect();
    let hashes: Vec<BodyHash> = (missing.iter())
        .filter_map(|body| Some(body.filed_as()?.0.hash))
        .collect();
    if hashes.is_empty() {
        return true;
    }
    // Asked for by an earlier frame, and still on its way.
    let mut reading = READING.lock();
    let reading_now = reading.get_or_insert_default();
    if hashes.iter().all(|hash| reading_now.contains(hash)) {
        return false;
    }
    reading_now.extend(&hashes);
    drop(reading);
    let (done, wait) = std::sync::mpsc::channel();
    let (shared, bodies) = (shared.clone(), missing.clone());
    let asked = hashes.clone();
    let end = move || {
        if let Some(reading) = &mut *READING.lock() {
            reading.retain(|hash| !asked.contains(hash));
        }
    };
    let read = move || {
        bodies.iter().for_each(Body::read_ahead);
        end();
        let _ = done.send(());
        shared.wake();
    };
    if webprobe_core::util::try_spawn_named("history-message", read).is_err() {
        // No thread now: the next frame asks again.
        if let Some(reading) = &mut *READING.lock() {
            reading.retain(|hash| !hashes.contains(hash));
        }
        return false;
    }
    let _ = wait.recv_timeout(WAIT_FOR_MESSAGE);
    missing.iter().all(Body::is_at_hand)
}

/// The history item `id` with its messages, or `None` in the frames before
/// they are at hand.
pub(crate) fn item_at_hand(
    shared: &std::sync::Arc<net::Shared>,
    id: u64,
) -> Option<net::HistEntry> {
    let row = shared.history.row(id).filter(|row| row.is_in())?;
    let entry = std::sync::Arc::unwrap_or_clone(row.entry());
    at_hand(shared, &entry).then_some(entry)
}

impl DetailView {
    /// The history item `sel`, from the kept copy when it is current; `None`
    /// while its messages are being read.
    pub fn shown_entry(
        &mut self,
        shared: &std::sync::Arc<net::Shared>,
        sel: Option<u64>,
    ) -> Option<&ShownEntry> {
        let Some(id) = sel else {
            self.shown = None;
            return None;
        };
        let open = net::is_open_row(id).then(|| shared.open_rows());
        let version = match &open {
            Some(open) => open.version(id),
            None => shared.history.edits(),
        };
        let key = (id, version);
        if self.shown.as_ref().is_none_or(|s| s.key != key) {
            let entry = match &open {
                Some(open) => open.get(id),
                None => item_at_hand(shared, id),
            };
            self.shown = entry.map(|entry| ShownEntry {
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
            let (request, response) =
                crate::ui_prefs::with(|p| (p.tools.original_requests, p.tools.original_responses));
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
            asked: None,
            issue_tab: 0,
            issue_pane: msgpane::PaneState::default(),
            issue_filter: issue_view::IssueFilter::default(),
            issue_origins: Default::default(),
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
