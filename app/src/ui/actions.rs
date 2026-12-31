// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::repeater_ops::Service;

/// Run one command from the hotkey table. Ids are Burp's own
/// (`burp.Zmcg.ZB()`), so a shortcut can be traced back to the reference build.
pub(crate) fn run_shortcut(app: &mut App, idx: usize) {
    use crate::shortcuts::ACTIONS;
    let Some(def) = ACTIONS.get(idx) else { return };
    match def.id {
        // In Repeater, Burp sends the current tab's request (Ctrl+R opens a
        // copy in a new tab, Ctrl+I loads it into Intruder); elsewhere the
        // selected history item.
        "send_to_repeater" if app.tab == Tab::Repeater => repeater_tab_to_new_tab(app),
        "send_to_intruder" if app.tab == Tab::Repeater => repeater_tab_to_intruder(app),
        // On Proxy > Intercept, the held request.
        "send_to_repeater" if super::held_menu::on_screen(app) => {
            super::held_menu::send_to(app, "repeater");
        }
        "send_to_intruder" if super::held_menu::on_screen(app) => {
            super::held_menu::send_to(app, "intruder");
        }
        "send_to_organizer" if super::held_menu::on_screen(app) => {
            super::held_menu::send_to(app, "organizer");
        }
        "send_to_repeater" => {
            if app.hist.sel.is_none() {
                feedback::toast(feedback::Level::Warn, "Select a history entry first");
            }
            send_history_to_repeater(app);
        }
        "send_to_intruder" => {
            if app.hist.sel.is_none() {
                feedback::toast(feedback::Level::Warn, "Select a history entry first");
            }
            send_history_to_intruder(app);
        }
        // Ctrl+O, as the context menus show it: the Repeater tab's request
        // and response, or the selected history item.
        "send_to_organizer" if app.tab == Tab::Repeater => {
            if crate::repeater_ops::tab_to_organizer(app) {
                feedback::toast(feedback::Level::Success, "Sent to Organizer");
            }
        }
        "send_to_organizer" => match selected_history_item(app) {
            Some(e) => bulk_history_command(app, &[e], "organizer"),
            None => feedback::toast(feedback::Level::Warn, "Select a history entry first"),
        },
        "forward_intercepted_proxy_message" => {
            // The message on screen, with its edits (Burp forwards the selection).
            app.icpt.store(&app.shared);
            let done = (app.icpt.cur.take())
                .is_some_and(|id| net::intercept_release(&app.shared, id, false, None));
            if !done {
                net::intercept_forward(&app.shared, false);
            }
        }
        "toggle_proxy_interception" => {
            let now = !app.shared.intercept.on.load(Ordering::SeqCst);
            set_intercept(app, now);
            app.shared.log(if now {
                "Interception enabled (Ctrl+T)"
            } else {
                "Interception disabled (Ctrl+T)"
            });
        }
        "issue_repeater_request" => {
            if app.tab == Tab::Repeater {
                repeater_send(app);
            } else {
                app.tab = Tab::Repeater;
            }
        }
        "switch_to_dashboard" => app.tab = Tab::Dashboard,
        "switch_to_target" => app.tab = Tab::Target,
        "switch_to_proxy" => app.tab = Tab::Proxy,
        "switch_to_intruder" => app.tab = Tab::Intruder,
        "switch_to_repeater" => app.tab = Tab::Repeater,
        // Convert the selection of the focused message editor.
        "editor_url_decode"
        | "editor_url_encode_key_characters"
        | "editor_html_decode"
        | "editor_html_encode_key_characters"
        | "editor_base64_decode"
        | "editor_base64_encode" => {
            use crate::msgpane::{EditorCommand, Transform as T};
            crate::msgpane::request_command(Some(EditorCommand::Convert(match def.id {
                "editor_url_decode" => T::UrlDecode,
                "editor_url_encode_key_characters" => T::UrlEncodeKey,
                "editor_html_decode" => T::HtmlDecode,
                "editor_html_encode_key_characters" => T::HtmlEncodeKey,
                "editor_base64_decode" => T::Base64Decode,
                _ => T::Base64Encode,
            })));
        }
        // The assistant: nothing is sent until the user presses Send there.
        "explain_this" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::Explain))
        }
        "open_burp_at" => app.tab = Tab::BurpAi,
        "send_to_burp_at" if app.tab == Tab::Repeater => {
            if let Some((req, resp)) = current_repeater_exchange(app) {
                app.ai.input = crate::ai::explain_prompt(&req, resp.as_deref());
                app.tab = Tab::BurpAi;
            }
        }
        "send_to_burp_at" => match selected_history_item(app) {
            Some(e) => entry_command(app, &e, "ai", "Proxy"),
            None => feedback::toast(feedback::Level::Warn, "Select a history entry first"),
        },
        "editor_copy_prettified" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::CopyPrettified))
        }
        "editor_delete_line" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::DeleteLine))
        }
        "editor_search" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::Search))
        }
        "editor_go_to_previous_search_match" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::SearchPrevious))
        }
        "editor_go_to_next_search_match" => {
            crate::msgpane::request_command(Some(crate::msgpane::EditorCommand::SearchNext))
        }
        "switch_to_logger" => app.tab = Tab::Logger,
        "switch_to_organizer" => app.tab = Tab::Organizer,
        "go_to_previous_tab" => cycle_tab(app, -1),
        "go_to_next_tab" => cycle_tab(app, 1),
        "open_quick_search" => crate::quick_search::open(app),
        "paste_from_clipboard_history" => crate::clipboard_history::open(app),
        "open_command_palette" => {
            app.shell.palette.open = true;
            app.shell.palette.query.clear();
            app.shell.palette.sel = 0;
        }
        _ => feedback::toast(
            feedback::Level::Info,
            format!("{} is not available in WebProbe yet", def.label),
        ),
    }
}

/// Put the request or the response of a history item in the Comparer, which
/// then knows the request and where it went.
pub(crate) fn send_to_comparer(app: &mut App, e: &net::HistEntry, response: bool) {
    let sent = crate::sent::Sent::of(e);
    if response {
        let raw = e.resp_raw.as_deref().unwrap_or_default();
        app.comparer.push_sent(raw, sent);
    } else {
        app.comparer.push_sent(&sent.request.clone(), sent);
    }
}

/// Burp's Ctrl+Minus / Ctrl+Equals walk the tab strip in its own order.
pub(crate) fn cycle_tab(app: &mut App, delta: i32) {
    // Next and previous follow the bar as the user ordered it.
    let order = app.shell.tab_order.indices(TABS.len());
    let Some(pos) = order.iter().position(|i| TABS[*i].1 == app.tab) else {
        return;
    };
    let n = TABS.len() as i32;
    let next = (pos as i32 + delta).rem_euclid(n) as usize;
    app.tab = TABS[order[next]].1;
}

/// A context-menu item rendered as a full-width button: closes the menu on
/// click. egui 0.29 has no Ui::menu_item in this feature set, so the context
/// menu uses this; visually close to the native menu rows.
pub(crate) fn menu_action(ui: &mut Ui, label: &str) -> bool {
    if ui
        .add(
            egui::Button::new(RichText::new(label).size(13.0))
                .wrap_mode(egui::TextWrapMode::Extend),
        )
        .clicked()
    {
        ui.close();
        true
    } else {
        false
    }
}

/// The API tab, and what it hands to the other tools.
pub(crate) fn api_tab(app: &mut App, ui: &mut Ui) {
    let commands =
        crate::api_client::show(&mut app.rops.api, &app.shared, &mut app.shell.toasts, ui);
    for command in commands {
        use crate::api_client::Target;
        let p = command.request;
        let parts = util::parse_http(&p.raw);
        let e = net::HistEntry {
            method: parts.method.clone(),
            path: parts.path.clone(),
            host: p.host,
            port: p.port,
            https: p.https,
            req_raw: p.raw.into(),
            ..Default::default()
        };
        match command.target {
            Target::Repeater => send_entry_to_repeater(app, &e),
            Target::Intruder => send_entry_to_intruder(app, &e),
            Target::ActiveScan => run_active_scan_on(app, &e),
            Target::CopyCurl => ui.ctx().copy_text(curl_command_of(&e)),
            Target::Fuzz => send_fuzz_to_intruder(app, &e, command.payloads),
        }
    }
}

/// Run the light active scan on one history entry (shared by the scanner
/// button and the history context menu): one Collaborator payload per URL
/// parameter for the OOB family, plus two per parameter for Burp's SMTP
/// header injection check when a Collaborator server or the local SMTP
/// listener is active (Burp runs that check only with Collaborator enabled,
/// burp.Zgcg).
pub(crate) fn run_active_scan_on(app: &mut App, e: &net::HistEntry) {
    let parts = util::parse_http(&e.req_raw);
    let names: Vec<String> = scan::query_params(&parts.path)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let oob: Vec<(String, String, String)> = scan::oob_slots(&app.shared, &e.req_raw)
        .iter()
        .map(|name| {
            let payload = app.collab_state.lock().generate_payload();
            (name.clone(), payload.token, payload.dns_name)
        })
        .collect();
    // Mail reaches a payload through a Collaborator server or the local
    // SMTP listener (F-05, #1299).
    let mail = {
        let collab = app.collab_state.lock();
        collab.remote_server().is_some() || collab.smtp.is_running()
    };
    let smtp: Vec<scan::SmtpOob> = if mail {
        names
            .iter()
            .map(|name| {
                let mut collab = app.collab_state.lock();
                let a = collab.generate_payload();
                let b = collab.generate_payload();
                scan::SmtpOob {
                    param: name.clone(),
                    simple: (a.token, a.dns_name),
                    enclosed: (b.token, b.dns_name),
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let name = format!("Active scan of {}", history_url(e));
    crate::tasks::enqueue(
        &app.shared,
        name,
        crate::tasks::TaskKind::Single {
            entry: Box::new(e.clone()),
            oob,
            smtp,
        },
    );
    feedback::toast(feedback::Level::Info, "Active scan queued");
}

/// The absolute URL of a history entry, the way the "Copy URL" menu item
/// puts it on the clipboard: where the request was sent, which its Host
/// header need not say (#1870).
pub(crate) fn history_url(e: &net::HistEntry) -> String {
    let parts = util::parse_http(&e.req_raw);
    match Service::of_tab(&e.host, e.port, e.https) {
        Some(service) => format!(
            "{}{}",
            service.origin(),
            crate::repeater_ops::request_path(&parts.path)
        ),
        // An item that does not say where it went.
        None if parts.path.starts_with("http") => parts.path,
        None => {
            let host = util::get_header(&parts.headers, "Host").unwrap_or_default();
            let scheme = if e.https { "https" } else { "http" };
            format!("{scheme}://{host}{}", parts.path)
        }
    }
}

/// Where a history item's response came from, for the Render tab.
pub(crate) fn page_source(e: &net::HistEntry) -> crate::render_tab::Source {
    crate::render_tab::Source {
        // From the row's own columns: this is asked on every frame, and
        // `history_url` parses the request.
        url: webprobe_core::render_page::recorded::url_of(e),
        at: Some(e.ts),
    }
}

/// "Copy as curl command (bash)": Burp's curl line (Zc2z) for the request.
pub(crate) fn curl_command_of(e: &net::HistEntry) -> String {
    crate::repeater_ops::curl_command(&e.req_raw, &history_url(e))
}

/// Engagement tools > Generate CSRF PoC: the window for an entry's request.
/// Its page goes where the request was sent, which its Host header need not
/// say (#1870); the window can change the request and make the page again.
pub(crate) fn open_csrf_poc(app: &mut App, e: &net::HistEntry) {
    let url = history_url(e);
    let scheme = url.find("://").map_or(0, |at| at + 3);
    let origin = match url[scheme..].find('/') {
        Some(at) => url[..scheme + at].to_string(),
        None => url,
    };
    let request = crate::reqfmt::request_for_tools(&e.req_raw);
    app.hist.csrf_poc = Some(crate::hist_view::CsrfPocWindow::new(request, origin));
}

/// The item selected in Proxy history, which may still be open.
fn selected_history_item(app: &App) -> Option<net::HistEntry> {
    let id = app.hist.sel?;
    (app.shared.history.get(id)).or_else(|| app.shared.open_rows().get(id))
}

pub fn send_history_to_repeater(app: &mut App) {
    if let Some(e) = selected_history_item(app) {
        entry_command(app, &e, "repeater", "Proxy");
    }
}

/// Open a new Repeater tab holding `e`'s request (history and Logger menus).
pub(crate) fn send_entry_to_repeater(app: &mut App, e: &net::HistEntry) {
    let id = app.shared.rep.new_tab_id();
    let request = request_for_tools(&e.req_raw);
    // AR-09: the tab keeps the bytes of a binary body just remembered for
    // it, before another entry with the same text is sent here.
    app.repeater.capture_body(id, &request);
    webprobe_core::conversion_tags::traffic::came_with_traffic(&app.shared, id, request.as_bytes());
    let mut reps = app.shared.repeaters.lock();
    reps.push(net::RepTab {
        id,
        name: id.to_string(),
        host: e.host.clone(),
        port: e.port,
        https: e.https,
        request,
        // Burp opens a new Repeater tab with no response until Send.
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: None,
    });
    app.repeater.sel = reps.len() - 1;
    drop(reps);
    app.sent_to_tool(Tab::Repeater);
}

/// The selected Repeater tab's (request, https, host, port).
pub(crate) fn current_repeater(app: &App) -> Option<(String, bool, String, u16)> {
    let reps = app.shared.repeaters.lock();
    let r = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))?;
    Some((r.request.clone(), r.https, r.host.clone(), r.port))
}

/// The selected Repeater tab's request and response text ("" before Send).
/// The bytes of the selected Repeater tab's request and response.
fn current_repeater_exchange(app: &App) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let reps = app.shared.repeaters.lock();
    let r = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))?;
    let response = (r.response.as_ref())
        .filter(|r| !r.is_empty())
        .map(|r| r.to_vec());
    Some((app.repeater.wire(r.id, &r.request), response))
}

pub(crate) fn repeater_tab_to_intruder(app: &mut App) {
    let Some((req, https, host, port)) = current_repeater(app) else {
        return;
    };
    if req.trim().is_empty() {
        feedback::toast(feedback::Level::Warn, "The Repeater tab has no request");
        return;
    }
    let selected = crate::repeater_ops::selected_tab_id(app);
    request_to_intruder(app, req, &host, port, https);
    // What the user wrote in Repeater is the user's here too.
    app.intr.text_tags = selected
        .map(|tab| webprobe_core::conversion_tags::traffic::names_for(&app.shared, tab))
        .unwrap_or_default();
}

/// Fill an Intruder tab with a request that went to `host`:`port`. The
/// attack goes to the same place and sends the same Host header, also when
/// the two differ (#1870): the user then decides about "Update Host header
/// to match target".
fn request_to_intruder(app: &mut App, req: String, host: &str, port: u16, https: bool) {
    // #663: a new tab unless the current one is still empty, as in Burp.
    app.intr.tab_for_send(None);
    app.intr.fill_from_traffic(req);
    app.intr.https = https;
    app.intr.target = Service::of_tab(host, port, https)
        .map(|service| service.origin())
        .unwrap_or_default();
    app.intr.keep_other_host_header();
    app.sent_to_tool(Tab::Intruder);
}

pub(crate) fn repeater_tab_to_new_tab(app: &mut App) {
    let Some((request, https, host, port)) = current_repeater(app) else {
        return;
    };
    let selected = crate::repeater_ops::selected_tab_id(app);
    let mut reps = app.shared.repeaters.lock();
    let id = app.shared.rep.new_tab_id();
    if let Some(from) = selected {
        webprobe_core::conversion_tags::traffic::copy(&app.shared, from, id);
    }
    reps.push(net::RepTab {
        id,
        name: id.to_string(),
        host,
        port,
        https,
        request,
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: None,
    });
    app.repeater.sel = reps.len() - 1;
}

pub fn send_history_to_intruder(app: &mut App) {
    if let Some(e) = selected_history_item(app) {
        entry_command(app, &e, "intruder", "Proxy");
    }
}

pub(crate) fn send_entry_to_intruder(app: &mut App, e: &net::HistEntry) {
    let req = request_for_tools(&e.req_raw);
    request_to_intruder(app, req, &e.host, e.port, e.https);
}

/// The API tab's "Fuzz a variable": `e`'s request already carries the
/// position, and `payloads` become its simple list.
fn send_fuzz_to_intruder(app: &mut App, e: &net::HistEntry, payloads: String) {
    send_entry_to_intruder(app, e);
    app.intr.attack = crate::intruder::AttackType::Sniper;
    app.intr.sets = vec![payloads];
    app.intr.sources = Vec::new();
    app.intr.set_sel = 0;
}

/// Store the exact bytes of `e` in the Organizer.
pub(crate) fn add_to_organizer(app: &App, e: &net::HistEntry, tool: &str) {
    let organizer_slot = app.shared.organizer();
    let mut org = organizer_slot.lock();
    let id = org.add_exchange(
        &format!("{} {}", e.method, e.path),
        "",
        &e.req_raw,
        e.resp_raw.as_deref().unwrap_or_default(),
        util::now_secs(),
        (&e.host, e.port, e.https),
    );
    org.set_tool(id, tool);
}

/// Add `e` to the Organizer (history and Logger menus). Returns the toast-free
/// result so tests can assert on the Organizer contents.
pub(crate) fn send_entry_to_organizer(app: &mut App, e: &net::HistEntry, tool: &str) {
    add_to_organizer(app, e, tool);
    app.shared
        .log(&format!("Sent {} {} to Organizer", e.method, e.path));
    feedback::toast(feedback::Level::Success, "Sent to Organizer");
}

/// The message a Logger row stands for, as a history-shaped entry so the
/// Proxy history menu commands apply unchanged. A proxy row mirrors its
/// history item; a tool row (Repeater, Intruder, Scanner...) carries its own
/// bytes. `None` when the row's message is no longer retained.
pub(crate) fn log_row_entry(
    shared: &net::Shared,
    r: &crate::logger::LogEntry,
) -> Option<net::HistEntry> {
    if let Some(h) = r.hist_id {
        return shared.history.get(h);
    }
    let req = r.request.as_ref()?;
    Some(net::HistEntry {
        id: r.id,
        ts: r.ts,
        method: r.method.clone(),
        host: r.host.clone(),
        port: r.port,
        https: r.https,
        path: r.path.clone(),
        status: r.status.clone(),
        resp_len: r.resp_len,
        req_raw: req.to_vec().into(),
        resp_raw: r.response.as_ref().map(|b| b.to_vec().into()),
        ..Default::default()
    })
}

/// Apply a Logger context-menu command to one row. Same commands and labels
/// as the Proxy history menu (Burp's Logger offers them too).
pub(crate) fn logger_command(app: &mut App, e: &net::HistEntry, cmd: &str) {
    entry_command(app, e, cmd, "Logger");
}

/// The commands of a message table's row menu on one message, whichever
/// store it is from; `tool` is where the Organizer says it came from.
pub(crate) fn entry_command(app: &mut App, e: &net::HistEntry, cmd: &str, tool: &str) {
    if !crate::item_commands::reads_messages(cmd) {
        return entry_command_now(app, e, cmd, tool);
    }
    let (cmd, tool) = (cmd.to_string(), tool.to_string());
    crate::item_commands::with_messages(app, vec![e.clone()], move |app, entry| {
        if let [e] = entry {
            entry_command_now(app, e, &cmd, &tool);
        }
    });
}

/// [`entry_command`] on an item whose messages are at hand, when `cmd` needs
/// them.
fn entry_command_now(app: &mut App, e: &net::HistEntry, cmd: &str, tool: &str) {
    match cmd {
        "scope" => {
            app.shared.scope.lock().add_origin(e.https, &e.host, e.port);
            webprobe_core::ext_host::scope_changed(&app.shared);
            app.shared.log(&format!("Added {} to target scope", e.host));
        }
        "scan" => run_active_scan_on(app, e),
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
        "intruder" => send_entry_to_intruder(app, e),
        "repeater" => send_entry_to_repeater(app, e),
        "organizer" => send_entry_to_organizer(app, e, tool),
        "ai" => {
            app.ai.input = crate::ai::explain_prompt(
                &request_for_tools(&e.req_raw).into_bytes(),
                e.resp_raw.as_deref(),
            );
            app.tab = Tab::BurpAi;
        }
        "sequencer" => {
            app.sequencer.requests.push(e.clone());
            app.sequencer.req_sel = Some(app.sequencer.requests.len() - 1);
            app.sent_to_tool(Tab::Sequencer);
        }
        // The request, as Repeater's "Send to Decoder" sends it.
        "decoder" => {
            app.decoder.input = util::restore_binary_body(request_for_tools(&e.req_raw).as_bytes());
            app.sent_to_tool(Tab::Decoder);
        }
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
        _ => {}
    }
}
