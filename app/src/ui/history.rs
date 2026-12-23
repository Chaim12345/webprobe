// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;
use crate::hist_view::HistoryKey;
use std::ops::ControlFlow;
use webprobe_core::history::{Cursor, ProxyHistory, Which};

/// The history view cache key: the filter, sort and Bambda versions, plus the
/// scope only while "in scope only" is on (#914). The scope snapshot is the
/// same one the rows are filtered with, so a key cannot pair with rows from a
/// different scope (#912).
pub(crate) fn history_cache_key(
    filter: &crate::history_filter::HistoryFilter,
    sort_col: usize,
    sort_asc: bool,
    filter_version: u64,
    column_version: u64,
    scope: Option<&net::ScopeRules>,
) -> HistoryKey {
    HistoryKey {
        filter: filter.key(),
        sort_col,
        sort_asc,
        filter_version,
        column_version,
        scope: scope
            .filter(|_| filter.in_scope_only)
            .map(net::ScopeRules::cache_key)
            .unwrap_or_default(),
    }
}

/// Change one row of the cached history view in place (a note, a
/// highlight), without rebuilding the view. The row keeps its place: a
/// filter or sort that reads the changed field catches up at the next
/// rebuild.
pub(crate) fn history_patch_row(app: &mut App, id: u64, f: impl FnOnce(&mut net::HistEntry)) {
    if !app.hist.cache_ids.contains(&id) {
        return;
    }
    if app.hist.build.is_running() {
        app.hist.patched.push(id);
    }
    let rows = app.hist.cache.rows_mut();
    if let Some(row) = rows.iter_mut().find(|e| e.id == id) {
        f(std::sync::Arc::make_mut(row));
    }
}

/// Drop rows the cached view already holds, so a row that arrived while a
/// rebuild was scanning the history is not listed twice (#913).
///
/// `cached_ids` holds the ids of the cached rows, so the test costs the size
/// of `fresh`, not of the history (#1063). Ids are not a watermark: a row is
/// numbered when its exchange starts and appended when it ends, so a row with
/// a lower id can be appended after a higher one and must still be kept.
pub(crate) fn history_drop_cached(
    cached_ids: &std::collections::HashSet<u64>,
    fresh: Vec<net::HistRow>,
) -> Vec<net::HistRow> {
    if cached_ids.is_empty() {
        return fresh;
    }
    fresh
        .into_iter()
        .filter(|e| !cached_ids.contains(&e.id))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HistoryEmptyState {
    /// The view of a long history is being built.
    Loading,
    NoTraffic,
    NoMatches,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HistoryRowBackground {
    Selected,
    Highlight(u8),
    Hover,
    Zebra,
    Plain,
}

fn history_row_background(
    id: u64,
    selected: bool,
    highlight: Option<u8>,
    hovered: bool,
) -> HistoryRowBackground {
    if selected {
        HistoryRowBackground::Selected
    } else if let Some(highlight) = highlight {
        HistoryRowBackground::Highlight(highlight)
    } else if hovered {
        HistoryRowBackground::Hover
    } else if id.is_multiple_of(2) {
        HistoryRowBackground::Zebra
    } else {
        HistoryRowBackground::Plain
    }
}

fn history_empty_state(total_captured: usize, loading: bool) -> HistoryEmptyState {
    if loading {
        HistoryEmptyState::Loading
    } else if total_captured == 0 {
        HistoryEmptyState::NoTraffic
    } else {
        HistoryEmptyState::NoMatches
    }
}

/// Rows appended to the history since the cached view was built, filtered and
/// newest first: what goes on top of the view while the default newest-first
/// order is in force, so streaming traffic never rebuilds the whole view.
///
/// `at` is where the view has read to, and moves on. `None` when rows before
/// it were removed: the view has to be built again.
pub(crate) fn history_new_rows(
    history: &ProxyHistory,
    at: &mut Cursor,
    keep: impl Fn(&net::HistEntry) -> bool,
) -> Option<Vec<net::HistRow>> {
    let mut fresh = history.read_new(at, |e| keep(e).then(|| e.clone()))?;
    fresh.reverse();
    Some(fresh)
}

/// Engagement tools > Generate CSRF PoC: an auto-submitting HTML form that
/// replays the request's parameters (URL-encoded body, or query for GET).
pub(crate) fn csrf_poc_html(e: &net::HistEntry) -> String {
    let url = history_url(e);
    let parts = util::parse_http(&e.req_raw);
    let body =
        String::from_utf8_lossy(&e.req_raw[parts.head_len.min(e.req_raw.len())..]).into_owned();
    let (action, params) = if e.method.eq_ignore_ascii_case("GET") {
        let (u, q) = url.split_once('?').unwrap_or((url.as_str(), ""));
        (u.to_string(), q.to_string())
    } else {
        (url.clone(), body)
    };
    let esc = |v: &str| {
        v.replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut inputs = String::new();
    for kv in params.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        inputs.push_str(&format!(
            "      <input type=\"hidden\" name=\"{}\" value=\"{}\" />\n",
            esc(&util::url_decode(k)),
            esc(&util::url_decode(v))
        ));
    }
    format!(
        "<html>\n  <!-- CSRF PoC - generated by WebProbe -->\n  <body>\n    <form action=\"{}\" method=\"{}\">\n{inputs}      <input type=\"submit\" value=\"Submit request\" />\n    </form>\n    <script>\n      history.pushState('', '', '/');\n      document.forms[0].submit();\n    </script>\n  </body>\n</html>\n",
        esc(&action),
        if e.method.eq_ignore_ascii_case("GET") {
            "GET"
        } else {
            "POST"
        }
    )
}

/// The dialogs the history context menu opens.
pub(crate) fn history_menu_windows(app: &mut App, ctx: &egui::Context) {
    if let Some((title, url)) = app.hist.browser_url.clone() {
        let mut open = true;
        crate::dialog::window(title).default_pos(crate::theme::window_pos(ctx)).resizable(false).show_dialog(ctx, &mut open, |ui| {
            ui.label("To show this item in your browser, copy the URL below and paste it into a browser that is configured to use WebProbe as its proxy.");
            if webprobe_core::net::incoming_request_edits(&app.shared).disable_web_interface {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "The proxy's web interface is switched off (Proxy settings > Miscellaneous), so this URL will not be answered until it is switched back on.",
                );
            }
            ui.add_space(6.0);
            let mut u = url.clone();
            ui.add(egui::TextEdit::singleline(&mut u).desired_width(420.0));
            ui.horizontal(|ui| {
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(url.clone());
                }
                if ui.button("Close").clicked() {
                    app.hist.browser_url = None;
                }
            });
        });
        if !open {
            app.hist.browser_url = None;
        }
    }
    if let Some(html) = app.hist.csrf_poc.clone() {
        let mut open = true;
        crate::dialog::window("CSRF PoC generator")
            .default_pos(crate::theme::window_pos(ctx))
            .default_size(egui::vec2(640.0, 420.0))
            .show_dialog(ctx, &mut open, |ui| {
                ui.label(RichText::new("CSRF HTML:").strong());
                let mut h = html.clone();
                ui.add(
                    egui::TextEdit::multiline(&mut h)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(16),
                );
                ui.horizontal(|ui| {
                    if ui.button("Copy HTML").clicked() {
                        ui.ctx().copy_text(html.clone());
                    }
                    if ui.button("Close").clicked() {
                        app.hist.csrf_poc = None;
                    }
                });
            });
        if !open {
            app.hist.csrf_poc = None;
        }
    }
    if app.hist.window_open {
        let mut open = true;
        // The history in its own window, kept open beside the work: a
        // floating panel.
        crate::dialog::panel("HTTP history")
            .default_pos(crate::theme::window_pos(ctx))
            .default_size(egui::vec2(900.0, 420.0))
            .show_panel(ctx, &mut open, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut app.hist.window_filter)
                        .hint_text("Search")
                        .desired_width(260.0),
                );
                let q = app.hist.window_filter.to_ascii_lowercase();
                // Rebuilt only when the history or the filter changes: filtering
                // and copying every entry under the history lock on every frame
                // held up the proxy threads that record traffic.
                let stamp = {
                    let (len, last) = app.shared.history.stamp();
                    (len, last, q.clone())
                };
                let history = &app.shared.history;
                let rows = app.hist.window_rows.rows_for(stamp, || {
                    history.newest(Which::All, usize::MAX, |e| {
                        q.is_empty() || history_url(e).to_ascii_lowercase().contains(&q)
                    })
                });
                let cols = [
                    table::Column::new("#", 50.0),
                    table::Column::new("Host", 180.0),
                    table::Column::new("Method", 60.0),
                    table::Column::new("URL", 300.0),
                    table::Column::new("Status code", 80.0),
                    table::Column::new("Length", 70.0),
                ];
                let mut st = app.hist.window_table.clone();
                let mut pick = None;
                let h = ui.available_height();
                let view = st.view();
                table::table_body(
                    ui,
                    "hist_window",
                    &cols,
                    &rows[..],
                    &mut st,
                    19.0,
                    h,
                    &mut |e, ui| {
                        let row = ui
                            .horizontal(|ui| {
                                table::cells(
                                    ui,
                                    &cols,
                                    &view,
                                    19.0,
                                    &[
                                        (0, e.id.to_string(), None),
                                        (1, history_host(e), None),
                                        (2, e.method.clone(), None),
                                        (3, e.path.clone(), None),
                                        (4, e.status.clone(), None),
                                        (5, e.resp_len.to_string(), None),
                                    ],
                                );
                            })
                            .response
                            .interact(egui::Sense::click());
                        if row.clicked() {
                            pick = Some(e.id);
                        }
                        row.context_menu(table::copy_menu);
                    },
                );
                app.hist.window_table = st;
                if pick.is_some() {
                    app.hist.sel = pick;
                }
            });
        if !open {
            app.hist.window_open = false;
        }
    }
}

/// The highlight colour names live in team_ui (the module-cycle rule, ADR
/// 0002); re-exported so the view code here keeps its short path.
pub(crate) use crate::team_ui::HIGHLIGHT_NAMES;

pub(crate) const HIGHLIGHT_CMDS: [&str; 9] = [
    "hl_0", "hl_1", "hl_2", "hl_3", "hl_4", "hl_5", "hl_6", "hl_7", "hl_8",
];

/// A selected row is painted in the selection colour, which hides its
/// highlight; this strip at the row's left edge keeps the colour visible.
pub(crate) fn highlight_strip(ui: &egui::Ui, row: egui::Rect, highlight: Option<u8>) {
    if let Some(k) = highlight {
        let strip = egui::Rect::from_min_size(row.min, egui::vec2(5.0, row.height()));
        ui.painter().rect_filled(strip, 0.0, highlight_colours(k).0);
    }
}

pub(crate) fn highlight_colours(k: u8) -> (egui::Color32, egui::Color32) {
    let (bg, fg) = match k {
        0 => (0xFF6464, 0xFFFFFF),
        1 => (0xFFC864, 0x000000),
        2 => (0xFFFF64, 0x000000),
        3 => (0x64FF64, 0x000000),
        4 => (0x64FFFF, 0x000000),
        5 => (0x6464FF, 0xFFFFFF),
        6 => (0xFFC8C8, 0x000000),
        7 => (0xFF64FF, 0x000000),
        _ => (0xB4B4B4, 0x000000),
    };
    (c(bg), c(fg))
}

/// The text a history row sorts by in column `col`. `custom` gives the text
/// of the Bambda custom column, which is the last one.
pub(crate) fn history_sort_key(
    e: &net::HistEntry,
    col: usize,
    custom: Option<&dyn Fn(&net::HistEntry) -> String>,
) -> String {
    match col {
        0 => format!("{:020}", e.id),
        1 => history_host(e),
        2 => e.method.clone(),
        3 => e.path.clone(),
        4 => {
            if e.params {
                "1".to_string()
            } else {
                String::new()
            }
        }
        5 => {
            if e.edited {
                "1".to_string()
            } else {
                String::new()
            }
        }
        6 => e.status.clone(),
        7 => format!("{:010}", e.resp_len),
        8 => crate::history_filter::HistoryFilter::burp_mime_of(e).to_string(),
        9 => e.extension.clone(),
        10 => e.title.clone(),
        11 => e.note.clone().unwrap_or_default(),
        12 => {
            if e.https {
                "1".to_string()
            } else {
                String::new()
            }
        }
        13 => e.ip.clone(),
        14 => e.cookies.clone(),
        15 => format!("{:020}", e.ts),
        16 => format!("{:05}", e.listener_port),
        17 => e.diffs.map_or_else(String::new, |n| format!("{n:010}")),
        18 => e.source.label().to_string(),
        _ => custom.map_or_else(String::new, |text| text(e)),
    }
}

/// The rows `keep` accepts in the order of the table, and where the history
/// was read to: a row recorded meanwhile is not in the view and comes after
/// that place, so [`history_new_rows`] adds it once (#913). It ends early,
/// for nothing, when `stopped`.
///
/// Every matching row is kept: the table body is virtualised, so only the
/// visible rows are laid out (Burp shows the whole history too).
pub(crate) fn history_view(
    history: &ProxyHistory,
    stopped: impl Fn() -> bool,
    keep: impl Fn(&net::HistEntry) -> bool,
    sort: &table::TableState,
    // R-16: text of the Bambda custom column, when one is shown. It is the
    // sort key for a click on that last column; without it the column sorts
    // as an empty string and the row order is left alone.
    custom: Option<&dyn Fn(&net::HistEntry) -> String>,
) -> (Vec<net::HistRow>, Cursor) {
    let mut rows = Vec::new();
    let at = history.walk(Which::All, |e| {
        if stopped() {
            return ControlFlow::Break(());
        }
        if keep(e) {
            rows.push(e.clone());
        }
        ControlFlow::Continue(())
    });
    rows.reverse();
    table::sort_rows(&mut rows, sort, |e, col| history_sort_key(e, col, custom));
    (rows, at)
}

/// #1333: the rows a multi-row "Record an issue" / "Add to issue" acts on,
/// in table order, and each row's messages for the dialog: the request as
/// the panes show it, and the response when the row has one.
/// #1333: one selected row's messages for the issue dialog: the request
/// as the panes show it, and the response when the row has one.
type DialogMessages = Vec<(Vec<u8>, Option<Vec<u8>>)>;

pub(crate) fn issue_dialog_entries(
    rows: &[net::HistRow],
    ids: &[u64],
) -> (Vec<net::HistEntry>, DialogMessages) {
    let entries: Vec<net::HistEntry> = rows
        .iter()
        .filter(|r| ids.contains(&r.id))
        .map(|r| net::HistEntry::clone(r))
        .collect();
    let messages: Vec<(Vec<u8>, Option<Vec<u8>>)> = entries
        .iter()
        .map(|e| {
            (
                util::restore_binary_body(request_for_tools(&e.req_raw).as_bytes()),
                e.resp_raw.as_ref().map(|b| b.to_vec()),
            )
        })
        .collect();
    (entries, messages)
}

/// Names the toast action that undoes a history delete.
const UNDO_HISTORY_DELETE: &str = "undo_history_delete";

/// The rows a history delete removed, each with the index it had. The
/// delete's toast holds them while it offers Undo (#1700).
struct DeletedHistory {
    history: Vec<(usize, net::HistRow)>,
    /// The site map's crawler items, which have their own store.
    crawl: Vec<(usize, net::HistRow)>,
}

/// Delete the history rows with these ids and offer Undo in the toast.
/// Returns how many rows went.
pub(crate) fn delete_history_rows(app: &mut App, ids: &[u64]) -> usize {
    delete_site_rows(app, ids, &[])
}

/// [`delete_history_rows`] for site map rows: `crawl_ids` are the crawler's
/// items among them.
pub(crate) fn delete_site_rows(app: &mut App, ids: &[u64], crawl_ids: &[u64]) -> usize {
    let take = |store: &webprobe_core::history::ProxyHistory, ids: &[u64]| {
        let ids: std::collections::HashSet<u64> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Vec::new();
        }
        store.remove_where(|h| ids.contains(&h.id))
    };
    let history = take(&app.shared.history, ids);
    let crawl = take(&app.shared.crawl.items, crawl_ids);
    let n = history.len() + crawl.len();
    if n == 0 {
        return 0;
    }
    app.hist.cache.invalidate();
    app.shell.toasts.push_action(
        feedback::Level::Success,
        webprobe_core::util::plurals(format!("Deleted {n} item(s)")),
        "Undo",
        UNDO_HISTORY_DELETE,
        DeletedHistory { history, crawl },
    );
    n
}

/// Put back the rows of a history delete whose toast's Undo was pressed:
/// same ids, same places. Called every frame, whichever tab is shown.
pub(crate) fn poll_history_undo(app: &mut App) {
    while let Some(DeletedHistory { history, crawl }) =
        app.shell.toasts.take_action(UNDO_HISTORY_DELETE)
    {
        let n = history.len() + crawl.len();
        let mut restored = app.shared.history.restore(history);
        if !crawl.is_empty() {
            restored += app.shared.crawl.items.restore(crawl);
        }
        app.hist.cache.invalidate();
        if restored == n {
            feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!("Restored {restored} item(s)")),
            );
        } else {
            // An id is taken again when traffic was recorded under it since.
            feedback::toast(
                feedback::Level::Warn,
                webprobe_core::util::plurals(format!(
                    "Restored {restored} of {n} item(s): the other ids are in use again"
                )),
            );
        }
    }
}

fn clear_history_id() -> egui::Id {
    egui::Id::unique("confirm_clear_history")
}

/// The Clear history confirmation (#1700): draws the dialog while it is
/// open and clears on confirm. True when the history was cleared.
pub(crate) fn confirm_clear_history(app: &mut App, ctx: &egui::Context) -> bool {
    let n = app.shared.history.len();
    let confirmed = crate::confirm::show(ctx, clear_history_id(), || {
        crate::confirm::Confirm::remove("Clear history", n, "history item", "history items")
    });
    if confirmed {
        app.shared.history.clear();
        // #1329 r3: the crawl's record holds history ids; a cleared
        // history reuses them.
        app.shared.crawl.clear_captured();
        app.hist.cache.invalidate();
    }
    confirmed
}

/// A history menu command applied to several selected rows at once.
/// "Save item": the default file name and the bytes (request, blank line,
/// response).
pub(crate) fn saved_item(e: &net::HistEntry) -> (String, Vec<u8>) {
    (format!("item-{}.http", e.id), crate::save_as::item_bytes(e))
}

pub(crate) fn bulk_history_command(app: &mut App, entries: &[net::HistEntry], cmd: &str) {
    let n = entries.len();
    let ids: Vec<u64> = entries.iter().map(|e| e.id).collect();
    match cmd {
        "scope" => {
            let mut scope = app.shared.scope.lock();
            let before = scope.cache_key();
            let mut added = std::collections::BTreeSet::new();
            for e in entries {
                if added.insert((e.https, e.host.clone(), e.port)) {
                    scope.add_origin(e.https, &e.host, e.port);
                }
            }
            // Hosts already in scope add no rule: extensions hear only a
            // real change.
            let changed = scope.cache_key() != before;
            drop(scope);
            if changed {
                webprobe_core::ext_host::scope_changed(&app.shared);
            }
            feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!(
                    "Added {} host(s) to target scope",
                    added.len()
                )),
            );
        }
        "scan" => {
            crate::scan::audit_entries(app.shared.clone(), entries.to_vec());
            feedback::toast(
                feedback::Level::Info,
                webprobe_core::util::plurals(format!("Active scan of {n} item(s) started")),
            );
        }
        "passive" => {
            for e in entries {
                crate::scan::add_passive_issues(
                    &app.shared,
                    crate::scan::passive_check_for(&app.shared, e),
                );
            }
            feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!("Passive scan of {n} item(s) done")),
            );
        }
        "repeater" => {
            for e in entries {
                app.hist.sel = Some(e.id);
                send_history_to_repeater(app);
            }
            app.tab = Tab::Repeater;
        }
        "organizer" => {
            for e in entries {
                let req_text = String::from_utf8_lossy(&e.req_raw).into_owned();
                let resp_text = e
                    .resp_raw
                    .as_ref()
                    .map(|r| String::from_utf8_lossy(r).into_owned())
                    .unwrap_or_default();
                let organizer_slot = app.shared.organizer();
                let mut org = organizer_slot.lock();
                let id = org.add_with_service(
                    &format!("{} {}", e.method, e.path),
                    "",
                    &req_text,
                    &resp_text,
                    util::now_secs(),
                    &e.host,
                    e.port,
                    e.https,
                );
                org.set_tool(id, "Proxy");
            }
            feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!("Sent {n} item(s) to Organizer")),
            );
        }
        "cmp_req" | "cmp_resp" => {
            for e in entries {
                if cmd == "cmp_req" {
                    let text = request_for_tools(&e.req_raw);
                    app.comparer
                        .push_bytes(&util::restore_binary_body(text.as_bytes()));
                } else {
                    app.comparer
                        .push_bytes(e.resp_raw.as_deref().unwrap_or_default());
                }
            }
            app.tab = Tab::Comparer;
        }
        "delete" => {
            delete_history_rows(app, &ids);
        }
        "authz" => authz_run_items(app, entries.to_vec()),
        "save_item" => {
            // #1702: ask where; nothing is written until a path is chosen.
            crate::save_as::ask(entries.iter().map(saved_item).collect());
        }
        hl if hl.starts_with("hl_") => {
            let k = HIGHLIGHT_CMDS
                .iter()
                .position(|c| *c == hl)
                .map(|k| k as u8);
            if app.proj.team.is_some() {
                let uuids: Vec<&str> = entries
                    .iter()
                    .filter_map(|e| e.item_uuid.as_deref())
                    .collect();
                crate::team_ui::set_highlight(app, &uuids, k);
            } else {
                app.shared
                    .history
                    .update_where(|h| ids.contains(&h.id), |h| h.highlight = k);
                for id in &ids {
                    history_patch_row(app, *id, |h| h.highlight = k);
                }
                app.hist.cache.invalidate();
            }
        }
        _ => {}
    }
}

/// Proxy > HTTP history (B-01).
///
/// The filter bar is text/regex plus method, status code, MIME type and "in scope
/// only"; every column is sortable and resizable, and the view is virtualized.
pub(crate) fn proxy_history(app: &mut App, ui: &mut Ui) {
    proxy_history_with_browser_launcher(
        app,
        ui,
        crate::browser_launch_task::launch_preconfigured_browser,
    );
}

fn proxy_history_with_browser_launcher(
    app: &mut App,
    ui: &mut Ui,
    mut launch_browser: impl FnMut(&std::sync::Arc<net::Shared>),
) {
    let total = app.shared.history.len();
    app.bambdas.ensure_loaded();
    // Publish a finished run before the cache key is taken, so the table shows
    // its result in this frame instead of waiting for another repaint.
    app.bambdas.tables.history.poll();

    // N-02: the filtered view is rebuilt only when a filter or sort input
    // changed. New traffic is merged into the cached view instead (on top
    // in the default newest-first order, at its sorted place otherwise),
    // and frames share the view (an Arc), so a frame never copies the
    // history. The Bambda verdict is a filter input too
    // (R-16), so its run version is part of the key. So is the scope: the
    // "in-scope only" filter is evaluated against it, and without its key
    // a scope change left already-cached rows standing under the filter
    // (scope-control evidence, qa/scope-control-evidence-r1). The site
    // map's cache key already includes it the same way.
    // The scope is read once per frame (only when the filter uses it) and the
    // same snapshot is used for the key and the rows, so the two cannot
    // disagree if an extension changes the scope between them (#912). With
    // "in scope only" off the scope is not an input at all: editing it must
    // not rebuild the view (#914).
    let scope = app
        .hist
        .filter
        .in_scope_only
        .then(|| app.shared.scope.lock().clone());
    let key = history_cache_key(
        &app.hist.filter,
        app.hist.table.sort_col,
        app.hist.table.sort_asc,
        app.bambdas.tables.history.filter_version(),
        // Sorting by the custom column depends on its values, so a new run of
        // it is a change too.
        app.bambdas.tables.history.column_version(),
        scope.as_ref(),
    );
    // A long history is gone through on a worker thread, and the view on
    // screen stays until the new one is there.
    // `None`: rows the view was made from are gone.
    let unread = app.shared.history.unread(&app.hist.cache_at);
    let behind = unread.is_none_or(|n| n > crate::background_view::FRAME_ROWS);
    let loading = if !app.hist.cache.is_current(&key) || behind {
        let tables = &app.bambdas.tables.history;
        let (bambda_filter, bambda_column) =
            (tables.filter.applied().cloned(), tables.column_run());
        let (shared, filter) = (app.shared.clone(), app.hist.filter.clone());
        let (scope, sort) = (scope.clone(), app.hist.table.clone());
        let make = move |stop: &crate::background_view::Stop| {
            let filter = filter.compile(scope.as_ref());
            let custom_column = |e: &net::HistEntry| {
                crate::bambda_tables::cell_text(bambda_column.as_deref().and_then(|a| a.cell(e.id)))
            };
            let (rows, read_to) = history_view(
                &shared.history,
                || stop.is_set(),
                |e| filter.matches(e) && bambda_filter.as_ref().is_none_or(|a| a.keeps(e.id)),
                &sort,
                Some(&custom_column),
            );
            let order: Vec<u64> = rows.iter().map(|e| e.id).collect();
            crate::hist_view::BuiltHistory {
                ids: order.iter().copied().collect(),
                order,
                rows,
                truncated: false,
                read_to,
            }
        };
        // Rows removed since a build began make it start again.
        let build_key = format!("{key:?}|{}", app.shared.history.responses_rev());
        let hist = &mut app.hist;
        if !hist.build.is_running() {
            hist.patched.clear();
        }
        let built = hist
            .build
            .get(ui.ctx(), "history-view", &build_key, total, make);
        let loading = built.is_none();
        if let Some(mut built) = built {
            let patched: std::collections::HashSet<u64> = hist.patched.drain(..).collect();
            if !patched.is_empty() {
                for row in built.rows.iter_mut().filter(|e| patched.contains(&e.id)) {
                    if let Some(now) = app.shared.history.row(row.id) {
                        *row = now;
                    }
                }
            }
            let old = hist.cache.put(&key, built.rows);
            let n = old.len();
            crate::background_view::free(old, n);
            hist.cache_order = std::sync::Arc::new(built.order);
            hist.cache_ids = built.ids;
            hist.cache_truncated = built.truncated;
            hist.cache_at = built.read_to;
            hist.multi.retain_visible(&hist.cache_order);
        }
        loading
    } else if unread != Some(0) {
        let filter = app.hist.filter.compile(scope.as_ref());
        let keep = |e: &net::HistEntry| filter.matches(e) && app.bambdas.tables.history.keeps(e.id);
        let fresh = history_new_rows(&app.shared.history, &mut app.hist.cache_at, keep);
        if fresh.is_none() {
            // Rows went since `unread` was asked: the next frame builds anew.
            app.hist.cache.invalidate();
            ui.ctx().request_repaint();
        }
        let old = std::mem::take(app.hist.cache.rows_mut());
        // A row the cached view already holds is never added again, wherever
        // the history was read to (#913).
        let fresh = history_drop_cached(&app.hist.cache_ids, fresh.unwrap_or_default());
        app.hist.cache_ids.extend(fresh.iter().map(|e| e.id));
        // Newest first: on top. A sorted table takes each new row at its
        // place instead of being rebuilt for it (AR-07).
        let bambda_column = app.bambdas.tables.history.column_run();
        let custom_column = |e: &net::HistEntry| {
            crate::bambda_tables::cell_text(bambda_column.as_deref().and_then(|a| a.cell(e.id)))
        };
        let rows = table::merge_sorted_rows(old, fresh, &app.hist.table, |e, col| {
            history_sort_key(e, col, Some(&custom_column))
        });
        app.hist.cache_order = std::sync::Arc::new(rows.iter().map(|e| e.id).collect());
        *app.hist.cache.rows_mut() = rows;
        false
    } else {
        false
    };
    let (rows, truncated) = (app.hist.cache.rows().clone(), app.hist.cache_truncated);

    // B-01 filter bar, between the sub-tabs and the table. An edit is picked up
    // by the cache key on the next frame (the app repaints continuously). The
    // empty-scope reason uses the same snapshot as the rows (#916).
    let empty_scope = app
        .hist
        .filter
        .explains_empty(scope.as_ref(), rows.len(), total);
    let regex_broken = app
        .hist
        .filter
        .ui(ui, &app.shared, rows.len(), total, empty_scope);
    if regex_broken {
        ui.label(
            RichText::new("That is not a valid regular expression.")
                .size(12.0)
                .color(crate::theme::bad()),
        );
    }
    // R-16: apply a Bambda filter or add a Bambda custom column to this table.
    {
        let shared = app.shared.clone();
        let stamp = webprobe_core::bambda_rows::Stamp {
            rows: total,
            last_id: app.shared.history.max_id(),
        };
        let crate::bambda_ui::State {
            scripts, tables, ..
        } = &mut app.bambdas;
        crate::bambda_tables::bar(
            ui,
            crate::bambda_tables::Table::History,
            &mut tables.history,
            scripts,
            stamp,
            || {
                webprobe_core::bambda_rows::history_snapshot(
                    &shared.history,
                    webprobe_core::bambda::MAX_TABLE_ROWS,
                )
            },
        );
    }
    ui.add_space(2.0);

    // Burp's HTTP history columns, in Burp's order (live 52685 window).
    let mut columns = vec![
        table::Column::new("#", 54.0),
        // #1704: Host and Length fit their usual content (a full host name,
        // an eight-digit length); the columns that are mostly empty give
        // the room.
        table::Column::new("Host", 200.0),
        table::Column::new("Method", 56.0),
        table::Column::new("URL", 190.0),
        table::Column::new("Params", 54.0),
        table::Column::new("Edited", 50.0),
        table::Column::new("Status code", 80.0),
        table::Column::new("Length", 76.0),
        table::Column::new("MIME type", 66.0),
        table::Column::new("Extension", 66.0),
        table::Column::new("Title", 96.0),
        table::Column::new("Notes", 60.0),
        table::Column::new("TLS", 38.0),
        table::Column::new("IP", 90.0),
        table::Column::new("Cookies", 64.0),
        table::Column::new("Time", 140.0),
        table::Column::new("Listener port", 84.0),
        // "Diff count", Proxy history (build 52685 burp.Zxwu.java:56); off by default.
        table::Column::new("Diff count", 64.0),
        // #1666: the tool the row came from (Proxy, Scanner, Crawler).
        table::Column::new("Source", 64.0),
    ];
    // The Bambda custom column is last, like a Burp "Add column" column, and
    // `history_view` sorts it by the text the script returned.
    let bambda_column = match app.bambdas.tables.history.column_label() {
        Some(label) => {
            columns.push(table::Column::new(label.to_string(), 160.0));
            Some(columns.len() - 1)
        }
        None => None,
    };
    if app.hist.table.hidden.len() < columns.len() {
        let mut v = vec![true; columns.len()];
        v[17] = false;
        for (i, x) in app.hist.table.hidden.iter().enumerate() {
            v[i] = *x;
        }
        app.hist.table.hidden = v;
    }
    if truncated {
        ui.label(
            RichText::new("(most recent 1000 matching entries)")
                .size(12.0)
                .color(theme::ink_faint()),
        );
    }

    // Burp: Up/Down move the selection when no text field has the keyboard,
    // Page Up/Down by a page, Home/End to either end; the table scrolls to
    // keep the selected row in view.
    if table::keyboard_select(
        ui.ctx(),
        &rows,
        &mut app.hist.sel,
        &mut app.hist.table,
        20,
        |r| r.id,
    ) {
        // A keyboard move is a click for the multi-row selection; with
        // Shift it extends the range from the anchor, as a Shift+click does.
        if let Some(id) = app.hist.sel {
            let shift = ui.input(|i| i.modifiers.shift);
            let order = app.hist.cache_order.clone();
            app.hist.multi.click(&order, id, false, shift);
        }
    }

    // A row the filter or search no longer shows cannot stay selected: its
    // messages would sit in the panes below with no row to account for them.
    if app
        .hist
        .sel
        .is_some_and(|id| !loading && !app.hist.cache_ids.contains(&id))
    {
        app.hist.sel = None;
    }
    let order = app.hist.cache_order.clone();
    // Ctrl+A selects every visible row while no text field has the keyboard.
    if !ui.ctx().egui_wants_keyboard_input()
        && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::A))
    {
        app.hist.multi.select_all(&order);
    }
    let multi = app.hist.multi.clone();
    let mut click: Option<(u64, bool, bool)> = None;
    let mut selected = app.hist.sel;
    // Burp's JTable rows are ~16 px; keep a little air for egui's text.
    let row_height = 19.0;
    // Leave room for the message pane underneath, like Burp's split view; the
    // divider between the two is draggable (B-05).
    let pane_h = ui.available_height();
    // The split detail is the message pane; keep at least 40% of the space for it.
    // Burp gives the message area a bit more than half of the tab.
    if app.detail.split < 0.0 || app.detail.split == 260.0 {
        app.detail.split = (pane_h * 0.58).max(260.0);
    }
    let table_h = (pane_h - app.detail.split.min(pane_h * 0.75)).max(120.0);
    // The column visibility is read inside the row closure, so it is snapshotted
    // here rather than borrowed from the table state the body mutably holds.
    let visible = app.hist.table.hidden.clone();
    let widths = app.hist.table.widths.clone();
    let col_state = table::TableState {
        hidden: visible,
        widths,
        ..Default::default()
    };
    // Context-menu commands captured during the frame, applied right after
    // table_body returns (the row closure cannot borrow `app` mutably).
    let mut pending_menu: Option<(net::HistRow, &'static str)> = None;
    let ext_shared = app.shared.clone();
    // R-16 custom column values; borrowed outside the closure, which must not
    // take `app` while `app.hist_table` is mutably borrowed.
    let bambda_cells = &app.bambdas.tables.history;
    let mut show_all_history = false;
    let mut open_proxy_browser = false;
    // F-26: server-sequenced annotations when attached to a team server.
    let team_rows = crate::team_ui::row_map(app);
    table::table_body_with_empty(
        ui,
        "proxy_history",
        &columns,
        &rows,
        &mut app.hist.table,
        row_height,
        table_h,
        &mut |e, ui| {
            let row_rect = egui::Rect::from_min_size(
                ui.cursor().min,
                egui::vec2(ui.available_width(), row_height),
            );
            // F-26: server-sequenced highlight when attached.
            let hl = if team_rows.is_active() {
                team_rows.highlight_of(e.item_uuid.as_deref())
            } else {
                e.highlight
            };
            match history_row_background(
                e.id,
                selected == Some(e.id) || multi.ids.contains(&e.id),
                hl,
                ui.rect_contains_pointer(row_rect),
            ) {
                HistoryRowBackground::Selected => {
                    // Burp's selectionBackground, so a selected row reads as selected
                    // and not as a warning.
                    ui.painter().rect_filled(
                        row_rect,
                        egui::CornerRadius::ZERO,
                        theme::selection_bg(),
                    );
                    ui.painter().rect_stroke(
                        row_rect.shrink(0.5),
                        egui::CornerRadius::ZERO,
                        egui::Stroke::new(1.0, c(0x5384B2)),
                        egui::StrokeKind::Outside,
                    );
                    highlight_strip(ui, row_rect, e.highlight);
                }
                HistoryRowBackground::Highlight(k) => {
                    ui.painter().rect_filled(
                        row_rect,
                        egui::CornerRadius::ZERO,
                        highlight_colours(k).0,
                    );
                }
                HistoryRowBackground::Hover => {
                    ui.painter().rect_filled(
                        row_rect,
                        egui::CornerRadius::ZERO,
                        theme::row_hover_bg(),
                    );
                }
                HistoryRowBackground::Zebra if crate::ui_prefs::striped() => {
                    ui.painter()
                        .rect_filled(row_rect, egui::CornerRadius::ZERO, theme::zebra());
                }
                HistoryRowBackground::Zebra | HistoryRowBackground::Plain => {}
            }
            let row = ui
                .horizontal(|ui| {
                    let tick = |b: bool| {
                        if b {
                            theme::icon::CHECK.to_string()
                        } else {
                            String::new()
                        }
                    };
                    let ink = Some(match e.highlight {
                        Some(k) if selected != Some(e.id) => highlight_colours(k).1,
                        _ => theme::ink_dim(),
                    });
                    let mut cells = vec![
                        (0, e.id.to_string(), ink),
                        (1, history_host(e), ink),
                        (2, e.method.clone(), ink),
                        (3, e.path.clone(), ink),
                        (4, tick(e.params), ink),
                        (5, tick(e.edited), ink),
                        (6, e.status.clone(), ink),
                        (7, e.resp_len.to_string(), ink),
                        (
                            8,
                            crate::history_filter::HistoryFilter::burp_mime_of(e).to_string(),
                            ink,
                        ),
                        (9, e.extension.clone(), ink),
                        (10, e.title.clone(), ink),
                        (
                            11,
                            if team_rows.is_active() {
                                team_rows
                                    .note_of(e.item_uuid.as_deref())
                                    .unwrap_or("")
                                    .to_string()
                            } else {
                                e.note.clone().unwrap_or_default()
                            },
                            ink,
                        ),
                        (12, tick(e.https), ink),
                        (13, e.ip.clone(), ink),
                        (14, e.cookies.clone(), ink),
                        (15, crate::timefmt::display_time(e.ts), ink),
                        (16, e.listener_port.to_string(), ink),
                        (17, e.diffs.map_or_else(String::new, |n| n.to_string()), ink),
                        (18, e.source.label().to_string(), ink),
                    ];
                    if let Some(index) = bambda_column {
                        cells.push((
                            index,
                            crate::bambda_tables::cell_text(bambda_cells.cell(e.id)),
                            ink,
                        ));
                    }
                    table::cells(ui, &columns, &col_state, row_height, &cells);
                })
                .response
                .interact(egui::Sense::click());
            if row.clicked() {
                selected = Some(e.id);
                let m = ui.input(|i| i.modifiers);
                click = Some((e.id, m.command, m.shift));
            } else if row.secondary_clicked() && !(multi.ids.len() > 1 && multi.ids.contains(&e.id))
            {
                // A right-click selects the row first, as in Burp, so its
                // messages show while the menu is open; inside a
                // multi-row selection it keeps the selection.
                selected = Some(e.id);
                click = Some((e.id, false, false));
            }
            // History context menu, items and order grounded in the live 52685
            // reference (right-click on a populated history row, 2026-11-15):
            // Add to scope / Scan / Passive scan selected message / Active scan
            // selected message / Send to Intruder / Send to Repeater / Send to
            // Sequencer / Send to Organizer / Send to Comparer (request|response)
            // / Open response in browser / Request in browser / Send to Burp AT /
            // Engagement tools / Show new history window / Add notes / Highlight
            // / Delete item / Clear history / Copy URL / Copy as curl command
            // (bash) / Copy links in response / Save item / Proxy history
            // documentation. Items without a WebProbe backend are disabled rather
            // than pretended away. App-touching commands are queued as
            // pending_menu and applied after table_body, because the row closure
            // must not capture `app` while `app.hist_table` is mutably borrowed.
            row.context_menu(|ui| {
                ui.set_min_width(260.0);
                // Swing menu density: ~22 px items.
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.spacing_mut().button_padding.y = 4.0;
                let n = multi.targets(&order, e.id).len();
                if n > 1 {
                    ui.label(
                        RichText::new(format!("{n} items selected"))
                            .strong()
                            .size(12.5),
                    );
                } else {
                    ui.label(RichText::new(history_url(e)).strong().size(12.5));
                }
                ui.separator();
                if menu_action(ui, "Add to scope") {
                    pending_menu = Some((e.clone(), "scope"));
                }
                if menu_action(ui, "Scan") {
                    pending_menu = Some((e.clone(), "scan"));
                }
                if menu_action(ui, "Passive scan selected message") {
                    pending_menu = Some((e.clone(), "passive"));
                }
                if menu_action(ui, "Active scan selected message") {
                    pending_menu = Some((e.clone(), "scan"));
                }
                ui.separator();
                if menu_action(ui, "Send to Intruder\tCtrl+I") {
                    pending_menu = Some((e.clone(), "intruder"));
                }
                if menu_action(ui, "Send to Repeater\tCtrl+R") {
                    pending_menu = Some((e.clone(), "repeater"));
                }
                if menu_action(ui, "Send to Sequencer") {
                    pending_menu = Some((e.clone(), "sequencer"));
                }
                if menu_action(ui, "Send to Organizer\tCtrl+O") {
                    pending_menu = Some((e.clone(), "organizer"));
                }
                crate::api_client::save_menu(ui, &ext_shared, e);
                if menu_action(ui, "Send to Authorization") {
                    pending_menu = Some((e.clone(), "authz"));
                }
                if menu_action(ui, "Send to Comparer (request)") {
                    pending_menu = Some((e.clone(), "cmp_req"));
                }
                if menu_action(ui, "Send to Comparer (response)") {
                    pending_menu = Some((e.clone(), "cmp_resp"));
                }
                if menu_action(ui, "Send to Decoder") {
                    pending_menu = Some((e.clone(), "decoder"));
                }
                if menu_action(ui, "Open response in browser") {
                    pending_menu = Some((e.clone(), "show_browser"));
                }
                // #1232: Burp's "Record an issue" submenu, after "Open
                // response in browser", for an item with a response.
                match crate::manual_issue_ui::record_menu(ui, true, e.resp_raw.is_some()) {
                    Some(crate::manual_issue_ui::Pick::Create) => {
                        pending_menu = Some((e.clone(), "issue_create"))
                    }
                    Some(crate::manual_issue_ui::Pick::AddTo) => {
                        pending_menu = Some((e.clone(), "issue_add"))
                    }
                    None => {}
                }
                // Burp's submenu: the browser's own cookies, or the cookies
                // the item was sent with.
                ui.menu_button(RichText::new("Request in browser").size(13.0), |ui| {
                    if menu_action(ui, "In original session") {
                        pending_menu = Some((e.clone(), "req_browser_original"));
                    }
                    if menu_action(ui, "In current session") {
                        pending_menu = Some((e.clone(), "req_browser"));
                    }
                });
                if menu_action(ui, "Send to WebProbe AI") {
                    pending_menu = Some((e.clone(), "ai"));
                }
                ui.menu_button(RichText::new("Engagement tools").size(13.0), |ui| {
                    if menu_action(ui, "Find references") {
                        pending_menu = Some((e.clone(), "find_refs"));
                    }
                    if menu_action(ui, "Generate CSRF PoC") {
                        pending_menu = Some((e.clone(), "csrf_poc"));
                    }
                    if menu_action(ui, "Guess parameters") {
                        pending_menu = Some((e.clone(), "guess_params"));
                    }
                    if menu_action(ui, crate::smuggling_probe_ui::LABEL) {
                        pending_menu = Some((e.clone(), "smuggling_probe"));
                    }
                    if menu_action(ui, "GraphQL operations") {
                        pending_menu = Some((e.clone(), "graphql"));
                    }
                });
                ui.separator();
                if menu_action(ui, "Show new history window") {
                    pending_menu = Some((e.clone(), "hist_window"));
                }
                if menu_action(ui, "Add notes") {
                    pending_menu = Some((e.clone(), "notes"));
                }
                ui.menu_button(RichText::new("Highlight").size(13.0), |ui| {
                    // ui.highlight.0..8 (LightTheme.json), Burp's menu order.
                    for (k, name) in HIGHLIGHT_NAMES.iter().enumerate() {
                        let (bg, _) = highlight_colours(k as u8);
                        if ui
                            .add(egui::Button::new(RichText::new(*name).size(13.0)).fill(bg))
                            .clicked()
                        {
                            pending_menu = Some((e.clone(), HIGHLIGHT_CMDS[k]));
                            ui.close();
                        }
                    }
                    if ui.button("None").clicked() {
                        pending_menu = Some((e.clone(), "hl_none"));
                        ui.close();
                    }
                });
                if menu_action(ui, "Delete item") {
                    pending_menu = Some((e.clone(), "delete"));
                }
                if menu_action(ui, "Clear history") {
                    pending_menu = Some((e.clone(), "clear"));
                }
                ui.separator();
                if menu_action(ui, "Copy URL") {
                    ui.ctx().copy_text(history_url(e));
                }
                if menu_action(ui, "Copy as curl command (bash)") {
                    ui.ctx().copy_text(curl_command_of(e));
                }
                if menu_action(ui, "Copy links in response") {
                    ui.ctx().copy_text(links_in_response(e));
                }
                if menu_action(ui, "Save item") {
                    pending_menu = Some((e.clone(), "save_item"));
                }
                ui.separator();
                if menu_action(ui, "Proxy history documentation") {
                    pending_menu = Some((e.clone(), "docs"));
                }
                // Montoya extensions' items (the history is read-only: a
                // message an action sets is not applied here).
                let ctx = webprobe_core::ext_host::MenuContext {
                    tool: "Proxy".into(),
                    invocation: "PROXY_HISTORY".into(),
                    messages: vec![crate::ext_menu::message_of(e)],
                    editor: None,
                };
                crate::ext_menu::submenu(ui, &ext_shared, &ctx, None);
                ui.separator();
                crate::table::copy_menu(ui);
            });
        },
        &mut |ui| {
            ui.add_space(8.0);
            match history_empty_state(total, loading) {
                HistoryEmptyState::Loading => {
                    ui.label(
                        RichText::new("Loading the HTTP history...")
                            .size(12.0)
                            .color(theme::ink_faint()),
                    );
                }
                HistoryEmptyState::NoTraffic => {
                    ui.label(
                        RichText::new("No HTTP traffic captured yet")
                            .strong()
                            .size(13.0)
                            .color(theme::ink()),
                    );
                    ui.label(
                        RichText::new(
                            "Configure a client to use WebProbe's proxy, or launch its pre-configured browser.",
                        )
                        .size(12.0)
                        .color(theme::ink_faint()),
                    );
                    if ui.button("Open browser").clicked() {
                        open_proxy_browser = true;
                    }
                }
                HistoryEmptyState::NoMatches => {
                    ui.label(
                        RichText::new("No HTTP history matches the current filters")
                            .strong()
                            .size(13.0)
                            .color(theme::ink()),
                    );
                    ui.label(
                        RichText::new("Clear the search or restore all visible history.")
                            .size(12.0)
                            .color(theme::ink_faint()),
                    );
                    if ui.button("Show all history").clicked() {
                        show_all_history = true;
                    }
                }
            }
        },
    );
    if show_all_history {
        // The empty state's way out (#700): restore visible history. The
        // cache key derives from the filter, so the view rebuilds next frame.
        app.hist.filter.show_all();
        app.hist.cache.invalidate();
        app.bambdas.tables.history.filter.reset();
    }
    if open_proxy_browser {
        launch_browser(&app.shared);
    }
    if let Some((id, ctrl, shift)) = click {
        app.hist.multi.click(&order, id, ctrl, shift);
    }
    // Commands that act on every selected row when the clicked row is part of
    // a multi-row selection (Burp applies them to the whole selection).
    if let Some((e, cmd)) = &pending_menu {
        let ids = app.hist.multi.targets(&order, e.id);
        // #1333: "Record an issue" applies to the whole multi-row selection
        // (Burp's docs: "One or more rows in Proxy > HTTP history"). Every
        // selected row's request becomes evidence, with its response when it
        // has one; the first row in table order prefills the dialog.
        if ids.len() > 1 && matches!(*cmd, "issue_create" | "issue_add") {
            let pick = if *cmd == "issue_create" {
                crate::manual_issue_ui::Pick::Create
            } else {
                crate::manual_issue_ui::Pick::AddTo
            };
            let (entries, messages) = issue_dialog_entries(&rows, &ids);
            let refs: Vec<(&[u8], Option<&[u8]>)> = messages
                .iter()
                .map(|(q, s)| (q.as_slice(), s.as_deref()))
                .collect();
            if let Some(first) = entries.first() {
                crate::manual_issue_ui::open_for_entries(app, pick, first, &refs);
            }
            pending_menu = None;
        } else if ids.len() > 1
            && matches!(
                *cmd,
                "scope"
                    | "scan"
                    | "passive"
                    | "repeater"
                    | "organizer"
                    | "delete"
                    | "save_item"
                    | "cmp_req"
                    | "cmp_resp"
                    | "authz"
            )
            || (ids.len() > 1 && cmd.starts_with("hl_"))
        {
            let entries: Vec<net::HistEntry> = rows
                .iter()
                .filter(|r| ids.contains(&r.id))
                .map(|r| net::HistEntry::clone(r))
                .collect();
            bulk_history_command(app, &entries, cmd);
            if *cmd == "delete" {
                selected = None;
                app.hist.multi = table::MultiSelect::default();
            }
            pending_menu = None;
        }
    }
    if let Some((e, cmd)) = pending_menu {
        match cmd {
            "authz" => authz_run_items(app, vec![net::HistEntry::clone(&e)]),
            "scope" => {
                app.shared.scope.lock().add_origin(e.https, &e.host, e.port);
                webprobe_core::ext_host::scope_changed(&app.shared);
                app.shared.log(&format!("Added {} to target scope", e.host));
            }
            "scan" => run_active_scan_on(app, &e),
            "intruder" => {
                app.hist.sel = Some(e.id);
                send_history_to_intruder(app);
                app.tab = Tab::Intruder;
            }
            "repeater" => {
                app.hist.sel = Some(e.id);
                send_history_to_repeater(app);
                app.tab = Tab::Repeater;
            }
            "organizer" => send_entry_to_organizer(app, &e, "Proxy"),
            "cmp_req" => {
                {
                    let text = request_for_tools(&e.req_raw);
                    app.comparer
                        .push_bytes(&util::restore_binary_body(text.as_bytes()));
                }
                app.tab = Tab::Comparer;
            }
            "cmp_resp" => {
                app.comparer
                    .push_bytes(e.resp_raw.as_deref().unwrap_or_default());
                app.tab = Tab::Comparer;
            }
            "ai" => {
                app.ai.input = crate::ai::explain_prompt(
                    &request_for_tools(&e.req_raw).into_bytes(),
                    e.resp_raw.as_deref(),
                );
                app.tab = Tab::BurpAi;
            }
            "passive" => {
                crate::scan::add_passive_issues(
                    &app.shared,
                    crate::scan::passive_check_for(&app.shared, &e),
                );
                feedback::toast(
                    feedback::Level::Info,
                    "Passive scan of the selected message done",
                );
            }
            "show_browser" => {
                app.hist.browser_url = Some((
                    "Show response in browser".into(),
                    format!("http://webprobe/show/{}", e.id),
                ))
            }
            "req_browser" => {
                app.hist.browser_url = Some((
                    "Request in browser".into(),
                    format!("http://webprobe/repeat/{}", e.id),
                ))
            }
            "req_browser_original" => {
                app.hist.browser_url = Some((
                    "Request in browser (original session)".into(),
                    format!("http://webprobe/repeat/{}?session=original", e.id),
                ))
            }
            "issue_create" | "issue_add" => {
                let pick = if cmd == "issue_create" {
                    crate::manual_issue_ui::Pick::Create
                } else {
                    crate::manual_issue_ui::Pick::AddTo
                };
                let request = util::restore_binary_body(request_for_tools(&e.req_raw).as_bytes());
                crate::manual_issue_ui::open_for_entry(
                    app,
                    pick,
                    &e,
                    &request,
                    e.resp_raw.as_deref(),
                );
            }
            "hist_window" => app.hist.window_open = true,
            "docs" => app.tab = Tab::Discover,
            "save_item" => {
                // #1702: ask where; nothing is written until a path is chosen.
                crate::save_as::ask(vec![saved_item(&e)]);
            }
            "find_refs" => {
                app.search.query = history_url(&e);
                app.search.open = true;
                app.search.start(&app.shared);
            }
            "csrf_poc" => app.hist.csrf_poc = Some(csrf_poc_html(&e)),
            "guess_params" => app.eng.guess.open_for(e.https, &e.host, e.port, &e.req_raw),
            "smuggling_probe" => {
                app.eng
                    .smuggling
                    .open_for(e.https, &e.host, e.port, &e.req_raw);
            }
            "graphql" => app.eng.graphql.open_for(Some(&e), ""),
            "decoder" => entry_command(app, &e, "decoder", "Proxy"),
            "sequencer" => {
                app.hist.sel = Some(e.id);
                app.sequencer.requests.push(net::HistEntry::clone(&e));
                app.sequencer.req_sel = Some(app.sequencer.requests.len() - 1);
                app.tab = Tab::Sequencer;
            }
            "notes" => {
                app.hist.sel = Some(e.id);
                app.detail.dock_sel = 1;
            }
            cmd if cmd.starts_with("hl_") => {
                let k = HIGHLIGHT_CMDS
                    .iter()
                    .position(|c| *c == cmd)
                    .map(|k| k as u8);
                let handled = e
                    .item_uuid
                    .as_deref()
                    .is_some_and(|uuid| crate::team_ui::set_highlight(app, &[uuid], k));
                if !handled {
                    app.shared.history.update(e.id, |h| h.highlight = k);
                    history_patch_row(app, e.id, |h| h.highlight = k);
                    app.hist.cache.invalidate();
                }
            }
            "delete" => {
                delete_history_rows(app, &[e.id]);
                selected = None;
                app.shared.log(&format!("Deleted history item {}", e.id));
            }
            // Clear history asks first (#1700).
            "clear" => crate::confirm::open(ui.ctx(), clear_history_id()),
            _ => {}
        }
    }
    if confirm_clear_history(app, ui.ctx()) {
        selected = None;
    }
    app.hist.sel = selected;
    // Extension hotkeys of the proxy history table: on the selected row,
    // while no text field has the keyboard.
    if let Some(id) = selected
        && !ui.ctx().egui_wants_keyboard_input()
    {
        crate::ext_menu::hotkeys(ui, &ext_shared, "PROXY_HTTP_HISTORY", None, || {
            let entry = ext_shared.history.get(id)?;
            Some(webprobe_core::ext_host::MenuContext {
                tool: "Proxy".into(),
                invocation: "PROXY_HISTORY".into(),
                messages: vec![crate::ext_menu::message_of(&entry)],
                editor: None,
            })
        });
    }
    ui.add_space(2.0);
    crate::widgets::hsplitter(ui, "message pane divider", &mut app.detail.split, pane_h);
    detail(app, ui);
}

#[cfg(test)]
mod microinteraction_tests {
    use super::*;

    #[test]
    fn empty_history_state_distinguishes_no_traffic_from_filtered_results() {
        assert_eq!(history_empty_state(0, false), HistoryEmptyState::NoTraffic);
        assert_eq!(history_empty_state(4, false), HistoryEmptyState::NoMatches);
        assert_eq!(history_empty_state(4, true), HistoryEmptyState::Loading);
    }

    fn proxy_history_frame(
        app: &mut App,
        ctx: &egui::Context,
        screen: egui::Rect,
        events: Vec<egui::Event>,
        browser_launch_requested: &std::cell::Cell<bool>,
    ) -> (
        Vec<String>,
        Vec<(egui::accesskit::Role, String, egui::Rect)>,
    ) {
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    proxy_history_with_browser_launcher(app, ui, |_| {
                        browser_launch_requested.set(true);
                    });
                });
            },
        );
        let painted = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.clone()),
                _ => None,
            })
            .collect();
        let accessible = out
            .platform_output
            .accesskit_update
            .as_ref()
            .map(|update| {
                update
                    .nodes
                    .iter()
                    .filter_map(|(_, node)| {
                        let bounds = node.bounds()?;
                        Some((
                            node.role(),
                            node.label().unwrap_or_default().to_owned(),
                            egui::Rect::from_min_max(
                                egui::pos2(bounds.x0 as f32, bounds.y0 as f32),
                                egui::pos2(bounds.x1 as f32, bounds.y1 as f32),
                            ),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.drop_without_applying_deltas();
        (painted, accessible)
    }

    fn click_proxy_history_action(
        app: &mut App,
        ctx: &egui::Context,
        screen: egui::Rect,
        center: egui::Pos2,
        browser_launch_requested: &std::cell::Cell<bool>,
    ) {
        let click = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        for events in [
            vec![egui::Event::PointerMoved(center)],
            vec![click(true)],
            vec![click(false)],
        ] {
            proxy_history_frame(app, ctx, screen, events, browser_launch_requested);
        }
    }

    #[test]
    fn no_traffic_empty_state_renders_and_dispatches_open_browser() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 800.0));
        let browser_launch_requested = std::cell::Cell::new(false);
        let mut painted = Vec::new();
        let mut accessible = Vec::new();
        for _ in 0..2 {
            (painted, accessible) =
                proxy_history_frame(&mut app, &ctx, screen, vec![], &browser_launch_requested);
        }

        assert!(
            painted
                .iter()
                .any(|text| text == "No HTTP traffic captured yet")
        );
        assert!(painted.iter().any(|text| {
            text == "Configure a client to use WebProbe's proxy, or launch its pre-configured browser."
        }));
        let open_browser = accessible
            .iter()
            .find(|(role, label, _)| {
                *role == egui::accesskit::Role::Button && label == "Open browser"
            })
            .map(|(_, _, bounds)| *bounds)
            .expect("the no-traffic state should render an accessible Open browser action");
        click_proxy_history_action(
            &mut app,
            &ctx,
            screen,
            open_browser.center(),
            &browser_launch_requested,
        );
        assert!(
            browser_launch_requested.get(),
            "Open browser dispatches its action"
        );
    }

    #[test]
    fn no_matches_empty_state_renders_and_applies_show_all_history() {
        let shared = net::Shared::in_memory();
        shared.history.push(net::HistEntry {
            id: 41,
            method: "GET".into(),
            host: "example.test".into(),
            path: "/visible".into(),
            ..Default::default()
        });
        let mut app = App::new(shared);
        app.hist.filter.text = "definitely-not-present".into();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 800.0));
        let browser_launch_requested = std::cell::Cell::new(false);
        let mut painted = Vec::new();
        let mut accessible = Vec::new();
        for _ in 0..2 {
            (painted, accessible) =
                proxy_history_frame(&mut app, &ctx, screen, vec![], &browser_launch_requested);
        }

        assert!(
            painted
                .iter()
                .any(|text| text == "No HTTP history matches the current filters")
        );
        assert!(
            painted
                .iter()
                .any(|text| text == "Clear the search or restore all visible history.")
        );
        let show_all = accessible
            .iter()
            .find(|(role, label, _)| {
                *role == egui::accesskit::Role::Button && label == "Show all history"
            })
            .map(|(_, _, bounds)| *bounds)
            .expect("the no-matches state should render an accessible Show all history action");
        click_proxy_history_action(
            &mut app,
            &ctx,
            screen,
            show_all.center(),
            &browser_launch_requested,
        );

        assert!(
            app.hist.filter.text.is_empty(),
            "Show all clears the active search"
        );
        assert_eq!(app.hist.filter.summary(), "Showing all items");
        assert!(
            !browser_launch_requested.get(),
            "Show all history must not dispatch a browser launch"
        );
    }

    #[test]
    fn history_row_hover_does_not_override_selection_or_highlights() {
        assert_eq!(
            history_row_background(7, false, None, true),
            HistoryRowBackground::Hover
        );
        assert_eq!(
            history_row_background(8, true, Some(2), true),
            HistoryRowBackground::Selected
        );
        assert_eq!(
            history_row_background(7, false, Some(2), true),
            HistoryRowBackground::Highlight(2)
        );
        assert_eq!(
            history_row_background(8, false, None, false),
            HistoryRowBackground::Zebra
        );
    }
}
