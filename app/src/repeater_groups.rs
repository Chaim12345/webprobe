//! Repeater tab groups in the desktop app (R-12): the tab context menu's
//! group items, the create/edit group dialog, the group colour chips in
//! the tab strip, and the background "Send group" worker with Burp's
//! three modes (groups.html, send-group.html). The model — membership,
//! colours, ordering, validation, the senders — is core's `send_group`;
//! this module only wires it to widgets and to the shared tab list.

use crate::dialog::WindowExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, RichText, Ui};

use webprobe_core::net;
use webprobe_core::send_group::{self, GroupItem, GroupMode, RepGroup};

use crate::feedback;
use crate::theme::{self, c};

/// The 15 group colours (burp.Zxpb GROUP_0..GROUP_14), as RGB.
pub const GROUP_RGB: [(u8, u8, u8); 15] = [
    (229, 57, 53),   // red
    (251, 140, 0),   // orange
    (253, 216, 53),  // yellow
    (175, 180, 43),  // lime
    (67, 160, 71),   // green
    (0, 137, 123),   // teal
    (0, 172, 193),   // cyan
    (30, 136, 229),  // blue
    (57, 73, 171),   // indigo
    (94, 53, 177),   // deep purple
    (142, 36, 170),  // purple
    (216, 27, 96),   // pink
    (109, 76, 65),   // brown
    (117, 117, 117), // gray
    (84, 110, 122),  // blue gray
];

fn colour(i: u8) -> egui::Color32 {
    let (r, g, b) = GROUP_RGB[(i as usize) % GROUP_RGB.len()];
    egui::Color32::from_rgb(r, g, b)
}

/// Repeater tab groups (R-12): membership, colours and bar order, persisted
/// in the project file and sent through core's send_group; the create/edit
/// dialog, when open; and the group send in flight, if any.
#[derive(Default)]
pub struct RepGroupState {
    pub groups: Vec<RepGroup>,
    pub dialog: Option<GroupDialog>,
    pub send: Option<GroupSend>,
    /// The highest tab id already considered for the default group; None
    /// until the tabs of the project in use have been seen.
    pub seen_tab: Option<u64>,
}

/// The create/edit group dialog's state (`RepGroupState::dialog`).
pub struct GroupDialog {
    /// None: creating a group around `tab`; Some(id): editing group id.
    pub group: Option<u64>,
    pub tab: u64,
    pub name: String,
    pub colour: u8,
}

/// A running group send: the cancel flag the worker checks and the
/// running flag it lowers at the end (the UI clears the slot then).
pub struct GroupSend {
    pub cancel: Arc<AtomicBool>,
    pub running: Arc<AtomicBool>,
    pub name: String,
    /// The tabs it sends: it writes their responses and history.
    pub tabs: Vec<u64>,
}

/// The tab bar as tab ids, in order.
fn bar_order(app: &crate::App) -> Vec<u64> {
    app.shared.repeaters.lock().iter().map(|r| r.id).collect()
}

/// Reorder the shared tab list to `order` (the model's `gather` works on
/// an id list; this applies it to the tabs themselves).
fn apply_order(app: &crate::App, order: &[u64]) {
    let mut reps = app.shared.repeaters.lock();
    let mut sorted = Vec::with_capacity(reps.len());
    for id in order {
        if let Some(pos) = reps.iter().position(|r| r.id == *id) {
            sorted.push(reps.remove(pos));
        }
    }
    sorted.append(&mut reps);
    *reps = sorted;
}

/// Drop groups whose tabs are gone (after tab closes); member lists
/// follow the tab bar. Call after any close/reorder.
pub fn prune(app: &mut crate::App) {
    let order = bar_order(app);
    send_group::prune(&mut app.repeater.groups.groups, &order);
}

/// Settings > Repeater > "Default tab group": tabs opened since the last
/// look join the named group, which is made again when it has no tabs left.
pub fn adopt_new_tabs(app: &mut crate::App) {
    let mut order = bar_order(app);
    let newest = order.iter().copied().max().unwrap_or(0);
    let Some(seen) = app.repeater.groups.seen_tab.replace(newest) else {
        return;
    };
    // Kept when a tab closes, so a reused look never goes backwards.
    app.repeater.groups.seen_tab = Some(newest.max(seen));
    if newest <= seen {
        return;
    }
    let name = webprobe_core::tool_settings::get(&app.shared).default_tab_group;
    if name.is_empty() {
        return;
    }
    let fresh: Vec<u64> = order
        .iter()
        .copied()
        .filter(|id| *id > seen && send_group::group_of(&app.repeater.groups.groups, *id).is_none())
        .collect();
    for tab in fresh {
        let groups = &mut app.repeater.groups.groups;
        match groups.iter().find(|g| g.name == name).map(|g| g.id) {
            Some(group) => send_group::add_to_group(groups, &mut order, group, tab),
            None => {
                let colour = send_group::next_colour(groups);
                let id = app.shared.rep.new_tab_id();
                send_group::create_group(groups, &mut order, id, &name, colour, &[tab]);
            }
        }
    }
    apply_order(app, &order);
}

/// The group chip in the tab strip: a small square of the group's colour
/// before the tab's label, tooltip naming the group.
pub fn chip(ui: &mut Ui, groups: &[RepGroup], tab: u64) {
    let Some(g) = send_group::group_of(groups, tab) else {
        return;
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 2.0, colour(g.colour));
    resp.on_hover_text(format!("Group: {}", g.name));
}

/// The group items of a tab's context menu (Burp's "Add tab to group",
/// "Remove tab from group", the group submenu with edit/ungroup/delete
/// and the three "Send group" modes). Returns true when it changed the
/// tab bar (the caller refreshes its selection).
pub fn menu_section(ui: &mut Ui, app: &mut crate::App, idx: usize) {
    let Some(tab) = app.shared.repeaters.lock().get(idx).map(|r| r.id) else {
        return;
    };
    let item = |ui: &mut Ui, label: &str, enabled: bool| -> bool {
        ui.add_enabled(
            enabled,
            egui::Button::new(RichText::new(label).size(13.0))
                .wrap_mode(egui::TextWrapMode::Extend),
        )
        .clicked()
    };
    ui.separator();
    match send_group::group_of(&app.repeater.groups.groups, tab).map(|g| (g.id, g.name.clone())) {
        None => {
            if item(ui, "Add tab to new group...", true) {
                ui.close();
                let colour = send_group::next_colour(&app.repeater.groups.groups);
                app.repeater.groups.dialog = Some(GroupDialog {
                    group: None,
                    tab,
                    name: String::new(),
                    colour,
                });
            }
            if !app.repeater.groups.groups.is_empty() {
                ui.menu_button(RichText::new("Add tab to group").size(13.0), |ui| {
                    for g in app.repeater.groups.groups.clone() {
                        if item(ui, &g.name, true) {
                            ui.close();
                            let mut order = bar_order(app);
                            send_group::add_to_group(
                                &mut app.repeater.groups.groups,
                                &mut order,
                                g.id,
                                tab,
                            );
                            apply_order(app, &order);
                        }
                    }
                });
            }
        }
        Some((gid, gname)) => {
            if item(ui, "Remove tab from group", true) {
                ui.close();
                send_group::remove_from_group(&mut app.repeater.groups.groups, tab);
            }
            if item(ui, &format!("Edit group \"{gname}\"..."), true) {
                ui.close();
                let (name, col) = app
                    .repeater
                    .groups
                    .groups
                    .iter()
                    .find(|g| g.id == gid)
                    .map(|g| (g.name.clone(), g.colour))
                    .unwrap_or_default();
                app.repeater.groups.dialog = Some(GroupDialog {
                    group: Some(gid),
                    tab,
                    name,
                    colour: col,
                });
            }
            if item(ui, "Ungroup tabs", true) {
                ui.close();
                send_group::ungroup(&mut app.repeater.groups.groups, gid);
            }
            if item(ui, "Close all tabs in group", true) {
                ui.close();
                close_group_tabs(app, gid);
            }
            ui.separator();
            ui.label(
                RichText::new(format!("Send group \"{gname}\""))
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
            let busy = app
                .repeater
                .groups
                .send
                .as_ref()
                .is_some_and(|s| s.running.load(Ordering::SeqCst));
            for (label, mode) in [
                (
                    "in sequence (single connection)",
                    GroupMode::SingleConnection,
                ),
                ("in sequence (separate connections)", GroupMode::Separate),
                ("in parallel", GroupMode::Parallel),
            ] {
                if item(ui, label, !busy) {
                    ui.close();
                    send(app, gid, mode);
                }
            }
        }
    }
}

/// "Close all tabs in group" (burp.Zio9): the tabs go the way of any
/// closed tab (reopenable), the group goes.
fn close_group_tabs(app: &mut crate::App, group: u64) {
    let ids = send_group::delete_group(&mut app.repeater.groups.groups, group);
    let mut gone = Vec::new();
    let mut reps = app.shared.repeaters.lock();
    for id in ids.iter().copied() {
        if let Some(pos) = reps.iter().position(|r| r.id == id) {
            let mut one = Vec::new();
            close_tabs(&mut reps, pos, CloseWhich::This, &mut one, || {
                app.shared.rep.new_tab_id()
            });
            gone.append(&mut one);
        }
    }
    drop(reps);
    remember_closed(&mut app.rops.closed, gone);
    for id in ids {
        app.shared.rep.cancel(id);
    }
    if app.repeater.sel >= app.shared.repeaters.lock().len() {
        app.repeater.sel = app.shared.repeaters.lock().len().saturating_sub(1);
    }
}

/// The create/edit group dialog window; call once per frame.
pub fn dialog(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = &mut app.repeater.groups.dialog else {
        return;
    };
    let creating = d.group.is_none();
    let title = if creating {
        "Create Repeater tab group"
    } else {
        "Edit Repeater tab group"
    };
    let mut open = true;
    let mut done = false;
    let mut cancelled = false;
    crate::dialog::window(title)
        .default_pos(crate::theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            let Some(d) = app.repeater.groups.dialog.as_mut() else {
                return;
            };
            egui::Grid::new("rep_group").num_columns(2).show(ui, |ui| {
                ui.label("Name:");
                ui.text_edit_singleline(&mut d.name);
                ui.end_row();
                ui.label("Colour:");
                ui.horizontal_wrapped(|ui| {
                    for i in 0..send_group::GROUP_COLOURS {
                        let (rect, resp) =
                            ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::click());
                        ui.painter().rect_filled(rect, 3.0, colour(i));
                        if d.colour == i {
                            ui.painter().rect_stroke(
                                rect,
                                3.0,
                                egui::Stroke::new(2.0, c(theme::ORANGE_1)),
                                egui::StrokeKind::Outside,
                            );
                        }
                        if resp.clicked() {
                            d.colour = i;
                        }
                    }
                });
                ui.end_row();
            });
            // #969: Burp's "Add tabs to group" checklist of the open tabs
            // not yet in a group, the current tab ticked.
            if creating {
                let tab = d.tab;
                let tabs = eligible_tabs(&app.shared, &app.repeater.groups.groups);
                let ids: Vec<u64> = tabs.iter().map(|(id, _)| *id).collect();
                // Re-checked every frame: a tab closed or grouped elsewhere
                // while the dialog is open drops out of the selection.
                let stored: Option<Vec<u64>> = ui.data_mut(|m| m.get_temp(pick_id(tab)));
                let mut picked = members_to_create(stored.as_deref(), &ids, tab);
                ui.add_space(6.0);
                ui.label("Add tabs to group:");
                let mut all = tabs.iter().all(|(id, _)| picked.contains(id));
                if ui.checkbox(&mut all, "Select all").changed() {
                    picked = if all {
                        tabs.iter().map(|(id, _)| *id).collect()
                    } else {
                        Vec::new()
                    };
                }
                egui::ScrollArea::vertical()
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for (id, name) in &tabs {
                            let mut on = picked.contains(id);
                            if ui.checkbox(&mut on, name.as_str()).changed() {
                                if on {
                                    picked.push(*id);
                                } else {
                                    picked.retain(|p| p != id);
                                }
                            }
                        }
                    });
                ui.data_mut(|m| m.insert_temp(pick_id(tab), picked));
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let Some(d) = app.repeater.groups.dialog.as_ref() else {
                    return;
                };
                let picked_any = !creating || {
                    let ids: Vec<u64> = eligible_tabs(&app.shared, &app.repeater.groups.groups)
                        .into_iter()
                        .map(|(id, _)| id)
                        .collect();
                    let stored: Option<Vec<u64>> = ui.data(|m| m.get_temp(pick_id(d.tab)));
                    !members_to_create(stored.as_deref(), &ids, d.tab).is_empty()
                };
                let valid = !d.name.trim().is_empty() && picked_any;
                if ui
                    .add_enabled(
                        valid,
                        egui::Button::new(if creating { "Create group" } else { "Save" }),
                    )
                    .clicked()
                {
                    done = true;
                }
                if ui.button("Cancel").clicked() {
                    cancelled = true;
                }
            });
        });
    let dialog_tab = app
        .repeater
        .groups
        .dialog
        .as_ref()
        .map(|d| d.tab)
        .unwrap_or_default();
    let picked: Option<Vec<u64>> = ctx.data(|m| m.get_temp(pick_id(dialog_tab)));
    if done || !open || cancelled {
        ctx.data_mut(|m| m.remove::<Vec<u64>>(pick_id(dialog_tab)));
    }
    if done {
        let Some(d) = app.repeater.groups.dialog.take() else {
            return;
        };
        match d.group {
            None => {
                let mut order = bar_order(app);
                let id = app.shared.rep.new_tab_id();
                // Only tabs still open and ungrouped; create_group keeps
                // them in tab-bar order.
                let ids: Vec<u64> = eligible_tabs(&app.shared, &app.repeater.groups.groups)
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                let tabs = members_to_create(picked.as_deref(), &ids, d.tab);
                if tabs.is_empty() {
                    return;
                }
                send_group::create_group(
                    &mut app.repeater.groups.groups,
                    &mut order,
                    id,
                    &d.name,
                    d.colour,
                    &tabs,
                );
                apply_order(app, &order);
            }
            Some(gid) => {
                send_group::edit_group(&mut app.repeater.groups.groups, gid, &d.name, d.colour);
            }
        }
    } else if !open || cancelled {
        app.repeater.groups.dialog = None;
    }
}

/// Where the create dialog for `tab` keeps its ticked tabs between
/// frames (#969); each dialog has its own.
fn pick_id(tab: u64) -> egui::Id {
    egui::Id::unique(("rep_group_dialog_picked", tab))
}

/// The tabs a new group may take: open and in no group, with their labels.
fn eligible_tabs(shared: &net::Shared, groups: &[RepGroup]) -> Vec<(u64, String)> {
    shared
        .repeaters
        .lock()
        .iter()
        .enumerate()
        .filter(|(_, r)| send_group::group_of(groups, r.id).is_none())
        .map(|(i, r)| {
            let label = if r.name.is_empty() {
                (i + 1).to_string()
            } else {
                r.name.clone()
            };
            (r.id, label)
        })
        .collect()
}

/// The tabs the create dialog will put in the new group: the ticked ones
/// (the dialog's own tab before anything was ticked), kept only while they
/// are still eligible.
pub(crate) fn members_to_create(picked: Option<&[u64]>, eligible: &[u64], tab: u64) -> Vec<u64> {
    let own = [tab];
    picked
        .unwrap_or(&own)
        .iter()
        .copied()
        .filter(|t| eligible.contains(t))
        .collect()
}

/// The group's items in tab-bar order, each with its tab's target (a tab
/// with none is refused before the send, #972).
pub(crate) fn group_items(app: &crate::App, group: u64) -> Vec<GroupItem> {
    let reps = app.shared.repeaters.lock();
    reps.iter()
        .filter(|r| {
            send_group::group_of(&app.repeater.groups.groups, r.id).is_some_and(|g| g.id == group)
        })
        .map(|r| {
            let options = crate::repeater_tab_options::of_tab(app, r.id);
            GroupItem {
                tab: r.id,
                host: r.host.clone(),
                port: r.port,
                https: r.https,
                // AR-09: a binary body goes out as its bytes, not as
                // the editor's lossy text.
                // "Normalize HTTP/1 line endings" applies here as in Send.
                request: app.repeater.wire_for_group(
                    r.id,
                    &r.request,
                    options.normalize_line_endings && r.ws.is_none(),
                ),
                http2: crate::reqfmt::is_http2(&r.request),
                // #972: the tab's "Override SNI", given to the connection.
                sni: app.repeater.sni.get(&r.id).cloned(),
                websocket: r.ws.is_some(),
                update_content_length: options.update_content_length,
            }
        })
        .collect()
}

/// The "Override SNI" name a group send uses (#972), or why the group's tabs
/// cannot go as they are: a tab with no target, or tabs whose SNI overrides
/// differ.
pub(crate) fn group_sni(app: &crate::App, group: u64) -> Result<Option<String>, String> {
    let reps = app.shared.repeaters.lock();
    let members: Vec<&net::RepTab> = reps
        .iter()
        .filter(|r| {
            send_group::group_of(&app.repeater.groups.groups, r.id).is_some_and(|g| g.id == group)
        })
        .collect();
    if let Some(r) = members.iter().find(|r| r.host.trim().is_empty()) {
        return Err(format!(
            "tab \"{}\" has no target; send it on its own once to set one",
            r.name
        ));
    }
    let mut names = members.iter().map(|r| app.repeater.sni.get(&r.id).cloned());
    let first = names.next().flatten();
    if names.any(|n| n != first) {
        return Err("the tabs' Override SNI settings differ".to_string());
    }
    Ok(first)
}

/// "Send group": validate the group's items for the mode (burp.Zr4d), then
/// run the matching sender on a worker thread, updating each tab with its
/// result as it lands. Problems refuse the send with a toast naming them.
pub fn send(app: &mut crate::App, group: u64, mode: GroupMode) {
    // #971 review: a tab send in flight and a group send would both write the
    // same tab's response and history.
    if is_sending(app) || member_is_sending(app, group) {
        feedback::toast(
            feedback::Level::Error,
            "Send group: wait for the send in progress, or cancel it",
        );
        return;
    }
    // #972: every tab sends to its own target, so one with none is named
    // and nothing goes (and nothing is edited); the tabs' "Override SNI"
    // must agree (one ClientHello name per group send).
    if let Err(problem) = group_sni(app, group) {
        feedback::toast(
            feedback::Level::Error,
            format!("Send group refused: {problem}"),
        );
        return;
    }
    // #971 review: "Update Content-Length" applies to each grouped request,
    // as Send does for a single tab.
    update_group_lengths(app, group);
    let items = group_items(app, group);
    let problems = send_group::validate(mode, &items);
    if !problems.is_empty() {
        let mut msg = problems[0].text().to_string();
        if problems.len() > 1 {
            msg.push_str(&format!(" ({} problems)", problems.len()));
        }
        feedback::toast(feedback::Level::Error, format!("Send group refused: {msg}"));
        return;
    }
    // A tag that cannot be expanded refuses the whole group, before
    // anything is sent; and which requests are expanded marks their history.
    let mut expanded = Vec::with_capacity(items.len());
    for (n, item) in items.iter().enumerate() {
        match webprobe_core::conversion_tags::traffic::prepare_tab(
            &app.shared,
            Some(item.tab),
            &item.request,
            item.update_content_length,
        ) {
            Ok(out) => expanded.push(out.is_some()),
            Err(e) => {
                feedback::toast(
                    feedback::Level::Error,
                    format!("Send group refused: request {}: {e}", n + 1),
                );
                return;
            }
        }
    }
    let name = app
        .repeater
        .groups
        .groups
        .iter()
        .find(|g| g.id == group)
        .map(|g| g.name.clone())
        .unwrap_or_default();
    let tabs: Vec<u64> = items.iter().map(|i| i.tab).collect();
    let unpack: Vec<bool> = (tabs.iter())
        .map(|&tab| crate::repeater_tab_options::of_tab(app, tab).unpack_gzip_deflate)
        .collect();
    let cancel = Arc::new(AtomicBool::new(false));
    let running = Arc::new(AtomicBool::new(true));
    app.repeater.groups.send = Some(GroupSend {
        cancel: cancel.clone(),
        running: running.clone(),
        name: name.clone(),
        tabs: tabs.clone(),
    });
    let sh = app.shared.clone();
    feedback::toast(
        feedback::Level::Info,
        format!("Sending group \"{name}\" ({} requests)", items.len()),
    );
    webprobe_core::util::spawn_named("send-group", move || {
        let _tool = net::tool_scope("Repeater");
        let sh_report = sh.clone();
        let report = move |n: usize, r: send_group::GroupResult| {
            let shown: Option<net::TabResponse> =
                (r.response.clone()).map(|r| net::shown_response(r, unpack[n]).into());
            {
                let mut reps = sh_report.repeaters.lock();
                if let Some(t) = reps.iter_mut().find(|t| Some(t.id) == tabs.get(n).copied()) {
                    t.response = shown;
                    t.result_line = match &r.error {
                        Some(e) => format!("error: {e}"),
                        None => {
                            let arrival = r
                                .arrival
                                .map(|(a, total)| format!(" | arrival {a}/{total}"))
                                .unwrap_or_default();
                            format!(
                                "Done\t{} bytes | {} millis | {}{arrival}",
                                r.response.as_ref().map_or(0, Vec::len),
                                webprobe_core::util::millis_text(r.elapsed),
                                r.protocol
                            )
                        }
                    };
                    if expanded.get(n) == Some(&true) {
                        t.result_line.push_str(" | ");
                        t.result_line.push_str(webprobe_core::conversion_tags::MARK);
                    }
                    // response_sources stays parallel to history (a group
                    // send has no follow-redirect source).
                    t.response_sources.resize_with(t.history.len(), || None);
                    t.response_sources.push(None);
                    let entry = net::RepHistoryEntry {
                        request: String::from_utf8_lossy(&r.sent).into_owned(),
                        response: net::RepHistoryEntry::kept(t.response.as_deref()),
                        status: t.result_line.clone(),
                        // The group's own wire bytes: another entry with
                        // the same lossy text must not take them over.
                        request_body: crate::util::binary_body_of_raw(&r.sent),
                    };
                    t.history.push(entry.into());
                    t.hist_pos = t.history.len() - 1;
                }
            }
            sh_report.wake();
        };
        let end = match mode {
            GroupMode::SingleConnection => {
                send_group::run_sequence(&sh, &items, true, &cancel, report)
            }
            GroupMode::Separate => send_group::run_sequence(&sh, &items, false, &cancel, report),
            GroupMode::Parallel => send_group::run_parallel(&sh, &items, &cancel, report),
        };
        running.store(false, Ordering::SeqCst);
        if let send_group::SequenceEnd::UnknownHost(n) = end {
            feedback::toast(
                feedback::Level::Error,
                format!(
                    "Group \"{name}\": unknown host stopped the sequence at request {}",
                    n + 1
                ),
            );
        }
        sh.wake();
    });
}

/// Rewrite Content-Length on every tab of `group` that has the setting on, from
/// its own body bytes, as `repeater_send` does for the selected tab (AR-09 body
/// sync first).
pub(crate) fn update_group_lengths(app: &mut crate::App, group: u64) {
    let mut ids: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
    ids.retain(|id| crate::repeater_tab_options::of_tab(app, *id).update_content_length);
    let mut reps = app.shared.repeaters.lock();
    for r in reps.iter_mut().filter(|r| ids.contains(&r.id)) {
        if send_group::group_of(&app.repeater.groups.groups, r.id).is_some_and(|g| g.id == group) {
            app.repeater.sync_body(r.id, &r.request);
            r.request = crate::reqfmt::update_content_length(&r.request);
        }
    }
}

/// Cancel the running group send, if any (the toolbar's Cancel button).
pub fn cancel(app: &mut crate::App) {
    if let Some(s) = &app.repeater.groups.send {
        s.cancel.store(true, Ordering::SeqCst);
    }
}

/// The group send in flight, if it is still running.
pub fn is_sending(app: &crate::App) -> bool {
    app.repeater
        .groups
        .send
        .as_ref()
        .is_some_and(|s| s.running.load(Ordering::SeqCst))
}

/// Whether the group send in flight sends this tab.
pub fn sends_tab(app: &crate::App, tab: u64) -> bool {
    is_sending(app) && (app.repeater.groups.send.as_ref()).is_some_and(|s| s.tabs.contains(&tab))
}

/// Whether a tab of `group` waits for the answer of its own send.
pub fn member_is_sending(app: &crate::App, group: u64) -> bool {
    let groups = &app.repeater.groups.groups;
    let group = groups.iter().find(|g| g.id == group);
    group.is_some_and(|g| g.tabs.iter().any(|t| app.shared.rep.is_sending(*t)))
}

/// Clear the slot of a finished send; call once per frame.
pub fn tick(app: &mut crate::App) {
    if app
        .repeater
        .groups
        .send
        .as_ref()
        .is_some_and(|s| !s.running.load(Ordering::SeqCst))
    {
        app.repeater.groups.send = None;
    }
}

/// Which tabs a close command removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseWhich {
    This,
    Others,
    Left,
    Right,
    /// Every tab ("Close all tabs" on the "+" menu, #973).
    All,
}

/// Put tabs closed together on the reopen stack. Burp's list is short: it
/// keeps the last 20, or all that were closed at once when these are more.
fn remember_closed(closed: &mut Vec<ClosedTab>, gone: Vec<ClosedTab>) {
    let most = gone.len().max(20);
    closed.extend(gone);
    closed.drain(..closed.len().saturating_sub(most));
}

/// Close tabs relative to `idx`; returns the new selection. The closed tabs
/// go on the reopen stack. Repeater always keeps one tab: closing the last
/// one leaves a fresh empty tab with `fresh_id`.
pub fn close_tabs(
    reps: &mut Vec<net::RepTab>,
    idx: usize,
    which: CloseWhich,
    closed: &mut Vec<ClosedTab>,
    fresh_id: impl FnOnce() -> u64,
) -> usize {
    if idx >= reps.len() {
        return reps.len().saturating_sub(1);
    }
    let keep = |i: usize| match which {
        CloseWhich::This => i != idx,
        CloseWhich::Others => i == idx,
        CloseWhich::Left => i >= idx,
        CloseWhich::Right => i <= idx,
        CloseWhich::All => false,
    };
    let selected_id = reps[idx].id;
    let mut gone = Vec::new();
    let mut kept = Vec::with_capacity(reps.len());
    for (i, t) in std::mem::take(reps).into_iter().enumerate() {
        if keep(i) {
            kept.push(t);
        } else {
            gone.push(ClosedTab::of(t));
        }
    }
    remember_closed(closed, gone);
    *reps = kept;
    if reps.is_empty() {
        reps.push(new_tab(fresh_id(), "", 80, false, String::new()));
        return 0;
    }
    match reps.iter().position(|t| t.id == selected_id) {
        Some(i) => i,
        None => idx.saturating_sub(1).min(reps.len() - 1),
    }
}

/// A fresh Repeater tab.
pub fn new_tab(id: u64, host: &str, port: u16, https: bool, request: String) -> net::RepTab {
    net::RepTab {
        id,
        name: id.to_string(),
        host: host.to_string(),
        port,
        https,
        request,
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: None,
    }
}

/// A closed tab, kept for "Reopen closed tab".
pub struct ClosedTab {
    /// Its id while it was open.
    pub id: u64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub request: String,
    pub response: Option<net::TabResponse>,
    pub result_line: String,
    pub history: Vec<std::sync::Arc<net::RepHistoryEntry>>,
    pub response_sources: Vec<Option<net::RepResponseSource>>,
    /// Its "Override SNI" (#972), restored with the tab.
    pub sni: Option<String>,
    /// Its own settings, restored with the tab.
    pub options: Option<webprobe_core::burp_config::RepeaterOptions>,
    /// A WebSocket tab's upgrade request (#1131): reopening makes a new,
    /// disconnected session with it.
    pub ws_handshake: Option<String>,
}

impl ClosedTab {
    fn of(t: net::RepTab) -> Self {
        Self {
            id: t.id,
            name: t.name,
            host: t.host,
            port: t.port,
            https: t.https,
            request: t.request,
            response: t.response,
            result_line: t.result_line,
            history: t.history,
            response_sources: t.response_sources,
            sni: None,
            options: None,
            ws_handshake: None,
        }
    }

    pub(crate) fn reopen(self, id: u64) -> net::RepTab {
        let hist_pos = self.history.len().saturating_sub(1);
        net::RepTab {
            id,
            name: self.name,
            host: self.host,
            port: self.port,
            https: self.https,
            request: self.request,
            response: self.response,
            result_line: self.result_line,
            history: self.history,
            response_sources: self.response_sources,
            hist_pos,
            ws: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #969: three of five tabs ticked, in any order, make a group that
    /// holds those three in tab order.
    #[test]
    fn ticked_tabs_join_the_new_group_in_tab_order() {
        let mut groups = Vec::new();
        let mut order = vec![1, 2, 3, 4, 5];
        let id =
            send_group::create_group(&mut groups, &mut order, 100, "g", 0, &[5, 2, 4]).unwrap();
        let g = send_group::group_of(&groups, 2).unwrap();
        assert_eq!(g.id, id);
        let members: Vec<u64> = order
            .iter()
            .copied()
            .filter(|t| send_group::group_of(&groups, *t).is_some())
            .collect();
        assert_eq!(members, [2, 4, 5]);
        assert!(
            send_group::group_of(&groups, 1).is_none()
                && send_group::group_of(&groups, 3).is_none()
        );
    }

    /// #969 review: the dialog's create path takes the ticked tabs that are
    /// still eligible; a tab closed or grouped elsewhere meanwhile drops out.
    #[test]
    fn create_takes_only_ticked_tabs_still_eligible() {
        // Nothing ticked yet: the dialog's own tab.
        assert_eq!(members_to_create(None, &[1, 2, 3], 2), [2]);
        // Its own tab joined another group: nothing.
        assert!(members_to_create(None, &[1, 3], 2).is_empty());
        // Ticked 5, 2, 4; tab 4 was closed and 5 grouped elsewhere.
        assert_eq!(members_to_create(Some(&[5, 2, 4]), &[1, 2, 3], 2), [2]);
        // The create path end to end, minus the window: ticked and still
        // eligible tabs become the group, in tab order.
        let picked = members_to_create(Some(&[5, 2, 4]), &[1, 2, 4, 5], 2);
        let mut groups = Vec::new();
        let mut order = vec![1, 2, 3, 4, 5];
        send_group::create_group(&mut groups, &mut order, 100, "g", 0, &picked).unwrap();
        let members: Vec<u64> = order
            .iter()
            .copied()
            .filter(|t| send_group::group_of(&groups, *t).is_some())
            .collect();
        assert_eq!(members, [2, 4, 5]);
    }

    /// #971 review: a group send refuses to start while one of its tabs waits
    /// for its own answer, and such a tab refuses while the group send runs, so
    /// the two never write the same tab's response and history. Other tabs
    /// are not held up (#1871).
    #[test]
    fn group_and_tab_sends_do_not_overlap() {
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        let tab = app.shared.repeaters.lock()[0].id;
        send_group::create_group(
            &mut app.repeater.groups.groups,
            &mut vec![tab],
            700,
            "g",
            0,
            &[tab],
        )
        .unwrap();
        app.shared.rep.begin(tab);
        assert!(member_is_sending(&app, 700));
        send(&mut app, 700, GroupMode::Parallel);
        assert!(
            app.repeater.groups.send.is_none(),
            "a tab send is in flight"
        );
        app.shared.rep.cancel(tab);
        assert!(!member_is_sending(&app, 700));

        app.repeater.groups.send = Some(GroupSend {
            cancel: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(true)),
            name: "g".into(),
            tabs: vec![tab],
        });
        assert!(sends_tab(&app, tab) && !sends_tab(&app, tab + 1));
        crate::ui::repeater_send(&mut app);
        assert!(!app.shared.rep.is_busy(), "the group send owns the tab");
    }

    /// #971 review: with "Update Content-Length" on, a group send fixes each
    /// member's length from its own body, and leaves other tabs alone.
    #[test]
    fn group_send_updates_each_members_content_length() {
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        let req = "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\n\r\nabcd".to_string();
        {
            let mut reps = app.shared.repeaters.lock();
            reps.clear();
            for id in [10, 11, 12] {
                reps.push(new_tab(id, "h.test", 80, false, req.clone()));
            }
        }
        let mut order = vec![10, 11, 12];
        send_group::create_group(
            &mut app.repeater.groups.groups,
            &mut order,
            7,
            "g",
            0,
            &[10, 12],
        )
        .unwrap();
        update_group_lengths(&mut app, 7);
        let reps = app.shared.repeaters.lock();
        let len = |i: usize| {
            crate::util::get_header(
                &crate::util::parse_http(reps[i].request.as_bytes()).headers,
                "Content-Length",
            )
        };
        assert_eq!(len(0).as_deref(), Some("4"));
        assert_eq!(len(1).as_deref(), Some("1"), "not in the group");
        assert_eq!(len(2).as_deref(), Some("4"));
    }
}

#[cfg(test)]
mod default_group_tests {
    use super::*;

    /// New tabs join the default group; the tabs already there do not.
    #[test]
    fn a_new_tab_joins_the_default_group() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        let add = |app: &mut crate::App| {
            let id = app.shared.rep.new_tab_id();
            app.shared
                .repeaters
                .lock()
                .push(new_tab(id, "h.test", 80, false, String::new()));
            id
        };
        webprobe_core::tool_settings::set(
            &app.shared,
            webprobe_core::tool_settings::ToolSettings {
                default_tab_group: "Login".into(),
                ..Default::default()
            },
        );
        let old = add(&mut app);
        adopt_new_tabs(&mut app);
        let first = add(&mut app);
        adopt_new_tabs(&mut app);
        let second = add(&mut app);
        adopt_new_tabs(&mut app);
        let groups = &app.repeater.groups.groups;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Login");
        assert_eq!(groups[0].tabs, [first, second]);
        assert!(send_group::group_of(groups, old).is_none());
    }
}
