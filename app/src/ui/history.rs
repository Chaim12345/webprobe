// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;
use crate::hist_view::HistoryKey;
use std::ops::ControlFlow;
use webprobe_core::history::{Cursor, ProxyHistory, Row, Which};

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
        annotations: None,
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
    mut fresh: Vec<u64>,
) -> Vec<u64> {
    fresh.retain(|id| !cached_ids.contains(id));
    fresh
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

/// The row menu of a request that is not over yet.
const OPEN_ROW_COMMANDS: [(&str, &str); 5] = [
    ("Add to scope", "scope"),
    ("Send to Intruder", "intruder"),
    ("Send to Repeater", "repeater"),
    ("Copy URL", "copy_url"),
    ("Copy as curl command (bash)", "copy_curl"),
];

fn history_empty_state(total_captured: usize, loading: bool) -> HistoryEmptyState {
    if loading {
        HistoryEmptyState::Loading
    } else if total_captured == 0 {
        HistoryEmptyState::NoTraffic
    } else {
        HistoryEmptyState::NoMatches
    }
}

/// The ids of the rows appended to the history since the cached view was
/// built, filtered and newest first: what goes on top of the view while the
/// default newest-first order is in force, so streaming traffic never rebuilds the whole view.
///
/// `at` is where the view has read to, and moves on. `None` when rows before
/// it were removed: the view has to be built again.
pub(crate) fn history_new_rows(
    history: &ProxyHistory,
    at: &mut Cursor,
    keep: impl Fn(&Row) -> bool,
) -> Option<Vec<u64>> {
    let mut fresh = history.read_new(at, |e| keep(e).then_some(e.id))?;
    fresh.reverse();
    Some(fresh)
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
    let mut csrf_close = false;
    if let Some(poc) = app.hist.csrf_poc.as_mut() {
        let mut open = true;
        let mut again = false;
        let mut close = false;
        crate::dialog::window("CSRF PoC generator")
            .default_pos(crate::theme::window_pos(ctx))
            .default_size(egui::vec2(760.0, 640.0))
            .show_dialog(ctx, &mut open, |ui| {
                // What the page cannot reproduce, above it.
                for warning in &poc.warnings {
                    ui.colored_label(ui.visuals().warn_fg_color, warning);
                }
                if !poc.warnings.is_empty() {
                    ui.add_space(6.0);
                }
                ui.horizontal(|ui| {
                    ui.label("Technique:");
                    egui::ComboBox::from_id_salt("csrf-poc-technique")
                        .selected_text(poc.technique.label())
                        .show_ui(ui, |ui| {
                            for technique in webprobe_core::csrf_poc::Technique::ALL {
                                if ui
                                    .selectable_value(
                                        &mut poc.technique,
                                        technique,
                                        technique.label(),
                                    )
                                    .changed()
                                {
                                    again = true;
                                }
                            }
                        });
                    if ui
                        .checkbox(&mut poc.auto_submit, "Submit as soon as the page opens")
                        .changed()
                    {
                        again = true;
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new("Request:").strong());
                ui.add(
                    egui::TextEdit::multiline(&mut poc.request)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(8),
                );
                ui.horizontal(|ui| {
                    if ui.button("Generate again").clicked() {
                        again = true;
                    }
                    if ui.button("Copy HTML").clicked() {
                        ui.ctx().copy_text(poc.page.clone());
                    }
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new("CSRF HTML:").strong());
                let mut page = poc.page.clone();
                ui.add(
                    egui::TextEdit::multiline(&mut page)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(14),
                );
            });
        if close {
            open = false;
        } else if again {
            poc.generate();
        }
        csrf_close = !open;
    }
    if csrf_close {
        app.hist.csrf_poc = None;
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
                    let mut ids = history.ids(Which::All, |e| {
                        let url = webprobe_core::render_page::recorded::url_of(e);
                        q.is_empty() || url.to_ascii_lowercase().contains(&q)
                    });
                    ids.reverse();
                    ids
                });
                let shot = history.shot();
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
                    &mut |id, ui| {
                        let Some(e) = shot.row(*id) else {
                            return missing_row(ui, 19.0);
                        };
                        let row = ui
                            .horizontal(|ui| {
                                table::cells(
                                    ui,
                                    &cols,
                                    &view,
                                    19.0,
                                    &[
                                        (0, e.id.to_string(), None),
                                        (1, history_host(&e), None),
                                        (2, e.method().to_string(), None),
                                        (3, e.path().to_string(), None),
                                        (4, e.status().to_string(), None),
                                        (5, e.resp_len().to_string(), None),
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

pub(crate) use crate::theme::highlight_colours;

/// The place of a row that was deleted since the table's list was made: the
/// next frame has a new list.
pub(crate) fn missing_row(ui: &mut Ui, height: f32) {
    ui.allocate_space(egui::vec2(ui.available_width(), height));
}

use crate::hist_view::BURP_NUMBER_COLUMN;

/// The text a history row sorts by in column `col`. `custom` gives the text
/// of the Bambda custom column, which is the last one.
pub(crate) fn history_sort_key(
    e: &impl net::Listed,
    col: usize,
    custom: Option<&dyn Fn(u64) -> String>,
) -> String {
    match col {
        0 => format!("{:020}", e.id()),
        1 => history_host(e),
        2 => e.method().to_string(),
        3 => e.path().to_string(),
        4 => {
            if e.params() {
                "1".to_string()
            } else {
                String::new()
            }
        }
        5 => {
            if e.edited() {
                "1".to_string()
            } else {
                String::new()
            }
        }
        6 => e.status().to_string(),
        7 => format!("{:010}", e.resp_len()),
        8 => crate::history_filter::HistoryFilter::burp_mime_of(e).to_string(),
        9 => e.extension().to_string(),
        10 => e.title(),
        11 => e.note().unwrap_or_default(),
        12 => {
            if e.https() {
                "1".to_string()
            } else {
                String::new()
            }
        }
        13 => e.ip().to_string(),
        14 => e.cookies(),
        15 => format!("{:020}", e.ts()),
        16 => format!("{:05}", e.listener_port()),
        17 => e.diffs().map_or_else(String::new, |n| format!("{n:010}")),
        18 => e.source().label().to_string(),
        19 => (e.timing().and_then(|t| t.start_ms()))
            .map_or_else(String::new, |ms| format!("{ms:010}")),
        20 => {
            (e.timing().and_then(|t| t.end_ms())).map_or_else(String::new, |ms| format!("{ms:010}"))
        }
        // The rows of an import are in the order they have in Burp.
        BURP_NUMBER_COLUMN => format!("{:020}", e.id()),
        _ => custom.map_or_else(String::new, |text| text(e.id())),
    }
}

/// The ids of the rows `keep` accepts in the order of the table, and where the
/// history was read to: a row recorded meanwhile is not in the view and comes after
/// that place, so [`history_new_rows`] adds it once (#913). It ends early,
/// for nothing, when `stopped`.
///
/// Every matching row is kept: the table body is virtualised, so only the
/// visible rows are laid out (Burp shows the whole history too).
pub(crate) fn history_view(
    history: &ProxyHistory,
    stopped: impl Fn() -> bool,
    keep: impl Fn(&Row) -> bool,
    sort: &table::TableState,
    // R-16: text of the Bambda custom column, when one is shown. It is the
    // sort key for a click on that last column; without it the column sorts
    // as an empty string and the row order is left alone.
    custom: Option<&dyn Fn(u64) -> String>,
) -> (Vec<u64>, Cursor) {
    // In the order of their numbers no text is needed to sort by, which for a
    // long history is most of the memory this takes.
    let col = sort.sort_col;
    let by_text = col != usize::MAX && col != 0;
    let mut rows: Vec<(String, u64)> = Vec::new();
    let at = history.walk(Which::All, |e| {
        if stopped() {
            return ControlFlow::Break(());
        }
        if keep(e) {
            let text = if by_text {
                history_sort_key(e, col, custom)
            } else {
                String::new()
            };
            rows.push((text, e.id));
        }
        ControlFlow::Continue(())
    });
    // Newest first, which rows that sort alike keep.
    rows.reverse();
    if by_text && sort.sort_asc {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
    } else if by_text {
        rows.sort_by(|a, b| b.0.cmp(&a.0));
    } else if col == 0 && sort.sort_asc {
        rows.sort_by_key(|row| row.1);
    } else if col == 0 {
        rows.sort_by_key(|row| std::cmp::Reverse(row.1));
    }
    (rows.into_iter().map(|row| row.1).collect(), at)
}

/// The items with `ids`, in the order of the table `rows`.
fn selected_entries(
    shot: &webprobe_core::history::Shot,
    rows: &[u64],
    ids: &[u64],
) -> Vec<net::HistRow> {
    let ids: std::collections::HashSet<u64> = ids.iter().copied().collect();
    rows.iter()
        .filter(|id| ids.contains(id))
        .filter_map(|id| shot.entry(*id))
        .collect()
}

/// Each item's messages for the issue dialog (#1333): the request as the
/// panes show it, and the response when the item has one.
type DialogMessages = Vec<(Vec<u8>, Option<Vec<u8>>)>;

pub(crate) fn dialog_messages(entries: &[net::HistEntry]) -> DialogMessages {
    let messages = |e: &net::HistEntry| {
        (
            util::restore_binary_body(request_for_tools(&e.req_raw).as_bytes()),
            e.resp_raw.as_ref().map(|b| b.to_vec()),
        )
    };
    entries.iter().map(messages).collect()
}

/// "Record an issue" on several rows: every row's request is evidence, with
/// its response when it has one, and the first row prefills the dialog.
pub(crate) fn record_issue_on(
    app: &mut App,
    pick: crate::manual_issue_ui::Pick,
    entries: &[net::HistEntry],
) {
    let Some(first) = entries.first() else { return };
    let messages = dialog_messages(entries);
    let refs: Vec<(&[u8], Option<&[u8]>)> = messages
        .iter()
        .map(|(q, s)| (q.as_slice(), s.as_deref()))
        .collect();
    crate::manual_issue_ui::open_for_entries(app, pick, first, &refs);
}

/// Delete the history rows with these ids and offer Undo in the toast.
/// Returns how many rows went.
pub(crate) fn delete_history_rows(app: &mut App, ids: &[u64]) -> usize {
    crate::undo::delete_rows(app, ids, &[])
}

/// [`delete_history_rows`] for site map rows: `crawl_ids` are the crawler's
/// items among them.
pub(crate) fn delete_site_rows(app: &mut App, ids: &[u64], crawl_ids: &[u64]) -> usize {
    crate::undo::delete_rows(app, ids, crawl_ids)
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

/// "Save item": the default file name and the bytes (request, blank line,
/// response).
pub(crate) fn saved_item(e: &net::HistEntry) -> (String, Vec<u8>) {
    (format!("item-{}.http", e.id), crate::save_as::item_bytes(e))
}

/// A history menu command applied to several selected rows at once.
pub(crate) fn bulk_history_command(app: &mut App, entries: &[net::HistEntry], cmd: &str) {
    // The two scans read their items on threads of their own.
    if crate::item_commands::reads_messages(cmd) && !matches!(cmd, "scan" | "passive") {
        let cmd = cmd.to_string();
        crate::item_commands::with_messages(app, entries.to_vec(), move |app, entries| {
            bulk_command_now(app, entries, &cmd);
        });
    } else {
        bulk_command_now(app, entries, cmd);
    }
}

/// [`bulk_history_command`] on items whose messages are at hand, when `cmd`
/// needs them.
fn bulk_command_now(app: &mut App, entries: &[net::HistEntry], cmd: &str) {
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
            let rows = entries.iter().cloned().map(std::sync::Arc::new);
            crate::engagement::passive_scan(app.shared.clone(), rows.collect());
            feedback::toast(
                feedback::Level::Info,
                webprobe_core::util::plurals(format!("Passive scan of {n} item(s) started")),
            );
        }
        "repeater" => {
            for e in entries {
                send_entry_to_repeater(app, e);
            }
        }
        "organizer" => {
            for e in entries {
                add_to_organizer(app, e, "Proxy");
            }
            feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!("Sent {n} item(s) to Organizer")),
            );
        }
        "cmp_req" | "cmp_resp" => {
            for e in entries {
                if cmd == "cmp_req" {
                    send_to_comparer(app, e, false);
                } else {
                    send_to_comparer(app, e, true);
                }
            }
            app.sent_to_tool(Tab::Comparer);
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
                app.hist.cache.invalidate();
            }
        }
        _ => {}
    }
}

/// A row menu command on one history item whose messages are at hand.
fn history_item_command(app: &mut App, e: &net::HistEntry, cmd: &str) {
    match cmd {
        "authz" => authz_run_items(app, vec![e.clone()]),
        "scan" => run_active_scan_on(app, e),
        "intruder" => {
            send_entry_to_intruder(app, e);
        }
        "repeater" => {
            send_entry_to_repeater(app, e);
        }
        "organizer" => send_entry_to_organizer(app, e, "Proxy"),
        "cmp_req" => {
            {
                send_to_comparer(app, e, false);
            }
            app.sent_to_tool(Tab::Comparer);
        }
        "cmp_resp" => {
            send_to_comparer(app, e, true);
            app.sent_to_tool(Tab::Comparer);
        }
        "passive" => {
            crate::scan::add_passive_issues(
                &app.shared,
                crate::scan::passive_check_for(&app.shared, e),
            );
            feedback::toast(
                feedback::Level::Info,
                "Passive scan of the selected message done",
            );
        }
        "issue_create" | "issue_add" => {
            let pick = if cmd == "issue_create" {
                crate::manual_issue_ui::Pick::Create
            } else {
                crate::manual_issue_ui::Pick::AddTo
            };
            let request = util::restore_binary_body(request_for_tools(&e.req_raw).as_bytes());
            crate::manual_issue_ui::open_for_entry(app, pick, e, &request, e.resp_raw.as_deref());
        }
        "save_item" => {
            // #1702: ask where; nothing is written until a path is chosen.
            crate::save_as::ask(vec![saved_item(e)]);
        }
        "find_refs" => {
            crate::search_view::locate(app, SearchKind::References, history_url(e), String::new());
        }
        "csrf_poc" => open_csrf_poc(app, e),
        "guess_params" => app.eng.guess.open_for(e.https, &e.host, e.port, &e.req_raw),
        "smuggling_probe" => {
            app.eng
                .smuggling
                .open_for(e.https, &e.host, e.port, &e.req_raw);
        }
        "graphql" => app.eng.graphql.open_for(Some(e), ""),
        "ai" | "decoder" => entry_command(app, e, cmd, "Proxy"),
        "sequencer" => {
            app.sequencer.requests.push(e.clone());
            app.sequencer.req_sel = Some(app.sequencer.requests.len() - 1);
            app.sent_to_tool(Tab::Sequencer);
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
    // A request that was open and is over now has a row: it stays selected.
    // Asked for before the new rows are read, so that this row is with them.
    let open_rows = app.shared.open_rows();
    if let Some(row) = app.hist.sel.and_then(|id| open_rows.became(id)) {
        app.hist.sel = Some(row);
    }
    let mut key = history_cache_key(
        &app.hist.filter,
        app.hist.table.sort_col,
        app.hist.table.sort_asc,
        app.bambdas.tables.history.filter_version(),
        // Sorting by the custom column depends on its values, so a new run of
        // it is a change too.
        app.bambdas.tables.history.column_version(),
        scope.as_ref(),
    );
    key.annotations = crate::hist_view::annotations_seen(&app.hist.filter, &app.shared.history);
    // A long history is gone through on a worker thread, and the view on
    // screen stays until the new one is there.
    // `None`: rows the view was made from are gone.
    let unread = app.shared.history.unread(&app.hist.cache_at);
    // A search looks inside the messages. That may take long, so new rows never
    // make it start over, and it is not for a frame when there is much to read.
    let searches = app.hist.filter.reads_messages();
    let frame_rows = crate::background_view::FRAME_ROWS;
    let behind = unread.is_none_or(|n| n > frame_rows && !searches);
    // A project opened just now has its rows, and the titles, notes and cookies
    // follow. New rows wait for them when the table is in their order.
    let reading = webprobe_core::project::db::loading();
    let in_order_of_texts = matches!(app.hist.table.sort_col, 10 | 11 | 14);
    let loading = if !app.hist.cache.is_current(&key) || behind {
        let tables = &app.bambdas.tables.history;
        let (bambda_filter, bambda_column) =
            (tables.filter.applied().cloned(), tables.column_run());
        let (shared, filter) = (app.shared.clone(), app.hist.filter.clone());
        let (scope, sort) = (scope.clone(), app.hist.table.clone());
        let make = move |stop: &crate::background_view::Stop| {
            let filter = filter.compile(scope.as_ref()).until(stop);
            let custom_column = |id: u64| {
                crate::bambda_tables::cell_text(bambda_column.as_deref().and_then(|a| a.cell(id)))
            };
            let (rows, read_to) = history_view(
                &shared.history,
                || stop.is_set(),
                |e| filter.matches(e) && bambda_filter.as_ref().is_none_or(|a| a.keeps(e.id)),
                &sort,
                Some(&custom_column),
            );
            crate::hist_view::BuiltHistory {
                ids: rows.iter().copied().collect(),
                rows,
                truncated: false,
                read_to,
            }
        };
        // Rows removed since a build began make it start again.
        let build_key = format!("{key:?}|{}", app.shared.history.responses_rev());
        let hist = &mut app.hist;
        hist.fresh_build.cancel();
        let long = searches
            && (hist.build.is_running()
                || crate::message_search::is_long(&app.shared.history, &Cursor::default()));
        let rows = if long {
            total.max(frame_rows + 1)
        } else {
            total
        };
        let built = hist
            .build
            .get(ui.ctx(), "history-view", &build_key, rows, make);
        let loading = built.is_none();
        if let Some(built) = built {
            let old = hist.cache.put(&key, built.rows);
            let n = old.len();
            crate::background_view::free(old, n);
            hist.cache_ids = built.ids;
            hist.cache_truncated = built.truncated;
            hist.cache_at = built.read_to;
            hist.multi.retain_visible(hist.cache.rows());
        }
        loading
    } else if unread != Some(0) && !(in_order_of_texts && reading.is_some()) {
        let hist = &mut app.hist;
        let long = searches
            && (hist.fresh_build.is_running()
                || crate::message_search::is_long(&app.shared.history, &hist.cache_at));
        let read = {
            let mut at = hist.cache_at.clone();
            let build_key = format!("{key:?}|{at:?}");
            let bambda_filter = app.bambdas.tables.history.filter.applied().cloned();
            let (shared, filter) = (app.shared.clone(), hist.filter.clone());
            let scope = scope.clone();
            let make = move |stop: &crate::background_view::Stop| {
                let filter = filter.compile(scope.as_ref()).until(stop);
                let keep = |e: &Row| {
                    !stop.is_set()
                        && filter.matches(e)
                        && bambda_filter.as_ref().is_none_or(|a| a.keeps(e.id))
                };
                (history_new_rows(&shared.history, &mut at, keep), at)
            };
            let rows = if long { frame_rows + 1 } else { 0 };
            (hist.fresh_build).get(ui.ctx(), "history-new-rows", &build_key, rows, make)
        };
        // Nothing new until the messages of the new rows were looked through.
        let fresh = read.and_then(|(fresh, at)| {
            hist.cache_at = at;
            if fresh.is_none() {
                // Rows went since `unread` was asked: the next frame builds
                // anew.
                hist.cache.invalidate();
                ui.ctx().request_repaint();
            }
            fresh
        });
        if let Some(fresh) = fresh {
            let old = std::mem::take(app.hist.cache.rows_mut());
            // A row the cached view already holds is never added again, wherever
            // the history was read to (#913).
            let fresh = history_drop_cached(&app.hist.cache_ids, fresh);
            app.hist.cache_ids.extend(&fresh);
            // Newest first: on top. A sorted table takes each new row at its
            // place instead of being rebuilt for it (AR-07).
            let bambda_column = app.bambdas.tables.history.column_run();
            let custom_column = |id: u64| {
                crate::bambda_tables::cell_text(bambda_column.as_deref().and_then(|a| a.cell(id)))
            };
            let shot = app.shared.history.shot();
            let rows = table::merge_sorted_rows(old, fresh, &app.hist.table, |id, col| {
                shot.row(*id).map_or_else(String::new, |e| {
                    history_sort_key(&e, col, Some(&custom_column))
                })
            });
            *app.hist.cache.rows_mut() = rows;
        }
        false
    } else {
        false
    };
    let (mut rows, truncated) = (app.hist.cache.rows().clone(), app.hist.cache_truncated);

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
    if let Some((done, all)) = reading {
        ui.label(
            RichText::new(format!(
                "{total} items. Reading their titles, notes and cookies: {} %",
                done * 100 / all.max(1)
            ))
            .size(12.0)
            .color(theme::ink_dim()),
        );
        let soon = std::time::Duration::from_millis(100);
        ui.ctx().request_repaint_after(soon);
    }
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
        table::Column::new("MIME type", 68.0),
        table::Column::new("Extension", 66.0),
        table::Column::new("Title", 96.0),
        table::Column::new("Notes", 50.0),
        // #1709: the protocol agreed with the server ("TLS 1.2"); the
        // cipher suite is in the cell's tooltip.
        table::Column::new("TLS", 56.0),
        table::Column::new("IP", 90.0),
        table::Column::new("Cookies", 64.0),
        table::Column::new("Time", 140.0),
        table::Column::new("Listener port", 84.0),
        // "Diff count", Proxy history (build 52685 burp.Zxwu.java:56); off by default.
        table::Column::new("Diff count", 64.0),
        // #1666: the tool the row came from (Proxy, Scanner, Crawler).
        table::Column::new("Source", 64.0),
        // Milliseconds; both off by default, like "Diff count".
        table::Column::new("Start response timer", 120.0),
        table::Column::new("End response timer", 120.0),
        // #2356: the item's number in the Burp project it was imported from.
        table::Column::new("Burp #", 60.0),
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
        v[19] = false;
        v[20] = false;
        v[BURP_NUMBER_COLUMN] = crate::hist_view::has_other_burp_numbers(&app.shared);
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

    // The requests that are not over yet are above the others (#2398). A Bambda
    // filter takes finished ones only.
    let mut open = Vec::new();
    if app.bambdas.tables.history.filter.applied().is_none() {
        open = open_rows.shown(net::SHOWN_AFTER);
        if !open.is_empty() {
            let filter = app.hist.filter.compile(scope.as_ref());
            open.retain(|o| filter.matches(&o.entry));
            // A copy, and only while there are some.
            std::sync::Arc::make_mut(&mut rows).splice(0..0, open.iter().map(|o| o.entry.id));
        }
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
        |id| *id,
    ) {
        // A keyboard move is a click for the multi-row selection; with
        // Shift it extends the range from the anchor, as a Shift+click does.
        if let Some(id) = app.hist.sel {
            let shift = ui.input(|i| i.modifiers.shift);
            app.hist.multi.click(&rows, id, false, shift);
        }
    }

    // A row the filter or search no longer shows cannot stay selected: its
    // messages would sit in the panes below with no row to account for them.
    if app.hist.sel.is_some_and(|id| {
        !loading
            && !app.hist.cache_ids.contains(&id)
            && !open.iter().any(|o| o.entry.id == id)
            && open_rows.became(id).is_none()
    }) {
        app.hist.sel = None;
    }
    let order = rows.clone();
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
    // One state of the history for the frame. The rows in view are read whole:
    // a few dozen, from memory or mapped files.
    let shot = app.shared.history.shot();
    table::table_body_with_empty(
        ui,
        "proxy_history",
        &columns,
        &rows,
        &mut app.hist.table,
        row_height,
        table_h,
        &mut |id, ui| {
            let open = open.iter().find(|o| o.entry.id == *id);
            let (entry, is_in) = match (shot.row(*id), open) {
                (Some(item), _) => (item.listed(), item.is_in()),
                (None, Some(open)) => (std::sync::Arc::new(open.entry.clone()), true),
                (None, None) => return missing_row(ui, row_height),
            };
            let e = &entry;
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
            // #1709: what the TLS cell shows, and its tooltip.
            let mut tls: Option<(String, String)> = None;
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
                    tls = net::tls_seen::column(&ext_shared, e.https, &e.host, e.port);
                    // An open request has no number and no length yet.
                    let (id_text, status, length) = match open {
                        Some(_) => (String::new(), "\u{2026}".into(), String::new()),
                        None => (e.id.to_string(), e.status.clone(), e.resp_len.to_string()),
                    };
                    let mut cells = vec![
                        (0, id_text, ink),
                        (1, history_host(e), ink),
                        (2, e.method.clone(), ink),
                        (3, e.path.clone(), ink),
                        (4, tick(e.params), ink),
                        (5, tick(e.edited), ink),
                        (6, status, ink),
                        (7, length, ink),
                        (
                            8,
                            crate::history_filter::HistoryFilter::burp_mime_of(e).to_string(),
                            ink,
                        ),
                        (9, e.extension.clone(), ink),
                        (10, e.title.clone(), ink),
                        (
                            11,
                            if let Some(open) = open {
                                open.stage.label().to_string()
                            } else if team_rows.is_active() {
                                team_rows
                                    .note_of(e.item_uuid.as_deref())
                                    .unwrap_or("")
                                    .to_string()
                            } else {
                                e.note.clone().unwrap_or_default()
                            },
                            ink,
                        ),
                        (
                            12,
                            (tls.as_ref()).map_or_else(|| tick(e.https), |t| t.0.clone()),
                            ink,
                        ),
                        (13, e.ip.clone(), ink),
                        (14, e.cookies.clone(), ink),
                        (15, crate::timefmt::display_time(e.ts), ink),
                        (16, e.listener_port.to_string(), ink),
                        (17, e.diffs.map_or_else(String::new, |n| n.to_string()), ink),
                        (18, e.source.label().to_string(), ink),
                        (
                            19,
                            (e.timing.and_then(|t| t.start_ms()))
                                .map_or_else(String::new, |ms| ms.to_string()),
                            ink,
                        ),
                        (
                            20,
                            (e.timing.and_then(|t| t.end_ms()))
                                .map_or_else(String::new, |ms| ms.to_string()),
                            ink,
                        ),
                    ];
                    if col_state.is_visible(BURP_NUMBER_COLUMN) && open.is_none() {
                        let number = webprobe_core::burp_project::with_origin(&ext_shared, |o| {
                            o.and_then(|o| o.any_number_of(e.id))
                        });
                        let number = number.map_or_else(String::new, |n| n.to_string());
                        cells.push((BURP_NUMBER_COLUMN, number, ink));
                    }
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
            if let Some((_, agreed)) = &tls {
                table::tls_cell_tooltip(ui, &columns, &col_state, &row, 12, agreed);
            }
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
            if !is_in {
                // A command would act on an item without its messages.
                return;
            }
            if let Some(open) = open {
                // The Notes column is narrow.
                let row = row.on_hover_text(open.stage.label());
                // What needs no more than the request.
                row.context_menu(|ui| {
                    ui.set_min_width(260.0);
                    ui.label(RichText::new(history_url(e)).strong().size(12.5));
                    ui.separator();
                    for (label, command) in OPEN_ROW_COMMANDS {
                        if menu_action(ui, label) {
                            pending_menu = Some((e.clone(), command));
                        }
                    }
                });
                return;
            }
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
                    pending_menu = Some((e.clone(), "copy_url"));
                }
                if menu_action(ui, "Copy as curl command (bash)") {
                    pending_menu = Some((e.clone(), "copy_curl"));
                }
                if menu_action(ui, "Copy links in response") {
                    pending_menu = Some((e.clone(), "copy_links"));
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
                if crate::detail_view::at_hand(&ext_shared, e) {
                    let ctx = webprobe_core::ext_host::MenuContext {
                        tool: "Proxy".into(),
                        invocation: "PROXY_HISTORY".into(),
                        messages: vec![crate::ext_menu::message_of(&ext_shared, e, false)],
                        editor: None,
                        ..Default::default()
                    };
                    crate::ext_menu::submenu(ui, &ext_shared, &ctx, None);
                }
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
    if let Some((e, cmd)) = &pending_menu
        && !net::is_open_row(e.id)
    {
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
            let entries = (selected_entries(&shot, &rows, &ids).into_iter())
                .map(std::sync::Arc::unwrap_or_clone)
                .collect();
            crate::item_commands::with_messages(app, entries, move |app, entries| {
                record_issue_on(app, pick, entries);
            });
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
            let entries: Vec<net::HistEntry> = selected_entries(&shot, &rows, &ids)
                .into_iter()
                .map(std::sync::Arc::unwrap_or_clone)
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
            "scope" => {
                app.shared.scope.lock().add_origin(e.https, &e.host, e.port);
                webprobe_core::ext_host::scope_changed(&app.shared);
                app.shared.log(&format!("Added {} to target scope", e.host));
            }
            "show_browser" => {
                app.hist.browser_url = Some((
                    "Show response in browser".into(),
                    net::browser_link(&app.shared, &format!("/show/{}", e.id)),
                ))
            }
            "req_browser" => {
                app.hist.browser_url = Some((
                    "Request in browser".into(),
                    net::browser_link(&app.shared, &format!("/repeat/{}", e.id)),
                ))
            }
            "req_browser_original" => {
                app.hist.browser_url = Some((
                    "Request in browser (original session)".into(),
                    net::browser_link(&app.shared, &format!("/repeat/{}?session=original", e.id)),
                ))
            }
            "hist_window" => app.hist.window_open = true,
            "docs" => app.tab = Tab::Discover,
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
                    app.hist.cache.invalidate();
                }
            }
            "delete" => {
                delete_history_rows(app, &[e.id]);
                selected = None;
                app.shared.log(&format!("Deleted history item {}", e.id));
            }
            "copy_url" | "copy_curl" | "copy_links" => {
                let ctx = ui.ctx().clone();
                let text = match cmd {
                    "copy_url" => history_url,
                    "copy_curl" => curl_command_of,
                    _ => links_in_response,
                };
                let entry = vec![net::HistEntry::clone(&e)];
                crate::item_commands::with_messages(app, entry, move |_, entry| {
                    entry.iter().for_each(|e| ctx.copy_text(text(e)));
                });
            }
            // Clear history asks first (#1700).
            "clear" => crate::confirm::open(ui.ctx(), clear_history_id()),
            _ => {
                let entry = vec![net::HistEntry::clone(&e)];
                crate::item_commands::with_messages(app, entry, move |app, entry| {
                    if let [e] = entry {
                        history_item_command(app, e, cmd);
                    }
                });
            }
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
                messages: vec![crate::ext_menu::message_of(&ext_shared, &entry, false)],
                editor: None,
                ..Default::default()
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

    /// #2398: a request that is held, or that its server has not answered, is
    /// on top of the table, and stays selected when it gets its row.
    #[test]
    fn an_open_request_is_listed_and_keeps_the_selection_when_it_is_over() {
        let shared = net::Shared::in_memory();
        shared.history.push(net::HistEntry {
            id: 41,
            method: "GET".into(),
            host: "example.test".into(),
            path: "/finished".into(),
            ..Default::default()
        });
        shared
            .ids
            .next_id
            .store(42, std::sync::atomic::Ordering::SeqCst);
        shared
            .intercept
            .on
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        let (stream, _) = proxy.accept().unwrap();
        std::io::Write::write_all(
            &mut client,
            b"GET http://127.0.0.1:9/pending HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
        )
        .unwrap();
        let worker = {
            let shared = shared.clone();
            std::thread::spawn(move || net::handle_conn(shared, stream))
        };
        let started = std::time::Instant::now();
        while shared.open_rows().shown(net::SHOWN_AFTER).is_empty() {
            assert!(started.elapsed() < std::time::Duration::from_secs(20));
            std::thread::yield_now();
        }

        let mut app = App::new(shared.clone());
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1600.0, 800.0));
        let launched = std::cell::Cell::new(false);
        let frame = |app: &mut App| {
            proxy_history_frame(app, &ctx, screen, vec![], &launched);
            proxy_history_frame(app, &ctx, screen, vec![], &launched).0
        };
        let painted = frame(&mut app);
        let place = |text: &str| painted.iter().position(|t| t == text);
        assert!(place("Not sent yet").is_some(), "{painted:?}");
        assert!(place("/pending").is_some() && place("/pending") < place("/finished"));

        let open = shared.open_rows().shown(net::SHOWN_AFTER)[0].entry.id;
        app.hist.sel = Some(open);
        frame(&mut app);
        assert_eq!(app.hist.sel, Some(open));
        let shown = app.detail.shown_entry(&shared, Some(open));
        assert_eq!(shown.expect("its request is shown").entry.path, "/pending");

        net::intercept_release_all(&shared, true);
        worker.join().unwrap();
        frame(&mut app);
        assert_eq!(app.hist.sel, Some(42), "its row is selected");
        assert_eq!(shared.history.get(42).unwrap().path, "/pending");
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
