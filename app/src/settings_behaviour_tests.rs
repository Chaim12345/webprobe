//! What the settings pages' switches do to the screens they govern.

use eframe::egui::{self, Color32, Ui};
use webprobe_core::inspector::Section;

use crate::App;
use crate::msgpane::{InspectorState, PaneState, editable_pane, inspector, message_pane};
use crate::net;
use crate::ui_prefs::{self, EditorView, UiPrefs};

/// A test starts from the default settings and puts back what it found. The
/// settings are its thread's own, so no other test sees them.
struct Prefs {
    before: UiPrefs,
}

impl Prefs {
    fn with(change: impl FnOnce(&mut UiPrefs)) -> Self {
        let before = ui_prefs::get();
        let mut prefs = UiPrefs::default();
        change(&mut prefs);
        ui_prefs::set(prefs);
        Prefs { before }
    }
}

impl Drop for Prefs {
    fn drop(&mut self) {
        ui_prefs::set(self.before.clone());
    }
}

/// One painted text: what it says, where its middle is, and its colours.
struct Painted {
    text: String,
    at: egui::Pos2,
    colours: Vec<Color32>,
}

fn frame(
    ctx: &egui::Context,
    events: Vec<egui::Event>,
    draw: &mut dyn FnMut(&mut Ui),
) -> Vec<Painted> {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1800.0, 900.0),
        )),
        events,
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| draw(ui));
    let painted = out
        .shapes
        .iter()
        .filter_map(|cs| match &cs.shape {
            egui::epaint::Shape::Text(t) => Some(Painted {
                text: t.galley.text().to_string(),
                at: t.visual_bounding_rect().center(),
                colours: t
                    .galley
                    .job
                    .sections
                    .iter()
                    .map(|s| s.format.color)
                    .collect(),
            }),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    painted
}

/// Two frames, for layouts that settle on the second.
fn draw(ctx: &egui::Context, show: &mut dyn FnMut(&mut Ui)) -> Vec<Painted> {
    frame(ctx, Vec::new(), show);
    frame(ctx, Vec::new(), show)
}

fn click(ctx: &egui::Context, label: &str, show: &mut dyn FnMut(&mut Ui)) {
    let at = draw(ctx, show)
        .iter()
        .find(|p| p.text == label)
        .unwrap_or_else(|| panic!("{label:?} is not painted"))
        .at;
    frame(ctx, vec![egui::Event::PointerMoved(at)], show);
    for pressed in [true, false] {
        let press = egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, vec![press], show);
    }
}

fn shows(painted: &[Painted], part: &str) -> bool {
    painted.iter().any(|p| p.text.contains(part))
}

/// UG-11: which message a history row shows first.
#[test]
fn a_history_row_shows_the_original_or_the_auto_modified_message_as_set() {
    for original in [true, false] {
        let _prefs = Prefs::with(|p| {
            p.tools.original_requests = original;
            p.tools.original_responses = original;
        });
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.push(net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: "/sent".into(),
            status: "202".into(),
            req_raw: b"GET /sent HTTP/1.1\r\nHost: h.test\r\n\r\n"
                .to_vec()
                .into(),
            orig_req: Some(
                b"GET /received HTTP/1.1\r\nHost: h.test\r\n\r\n"
                    .to_vec()
                    .into(),
            ),
            resp_raw: Some(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
                    .into(),
            ),
            orig_resp: Some(
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
                    .into(),
            ),
            ..Default::default()
        });
        app.hist.sel = Some(1);
        let ctx = egui::Context::default();
        let painted = draw(&ctx, &mut |ui| crate::ui::detail(&mut app, ui));
        assert_eq!(shows(&painted, "GET /received HTTP/1.1"), original);
        assert_eq!(shows(&painted, "GET /sent HTTP/1.1"), !original);
        assert_eq!(shows(&painted, "201 Created"), original);
        assert_eq!(shows(&painted, "202 Accepted"), !original);
    }
}

/// The colours of the header line of `message` as a fresh Raw pane paints it.
fn header_colours(message: &[u8], response: bool) -> Vec<Color32> {
    let ctx = egui::Context::default();
    let mut pane = PaneState {
        view: EditorView::Raw.index(),
        ..Default::default()
    };
    let painted = draw(&ctx, &mut |ui| {
        message_pane(
            ui,
            "hl",
            "Message",
            Some(message),
            &mut pane,
            response,
            500.0,
        );
    });
    painted
        .into_iter()
        .find(|p| p.text.starts_with("X-Probe"))
        .expect("the header line is painted")
        .colours
}

/// UG-14: syntax highlighting, for requests and responses apart.
#[test]
fn syntax_highlighting_colours_a_message_only_while_switched_on() {
    let request = b"GET / HTTP/1.1\r\nX-Probe: value\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nX-Probe: value\r\n\r\n";
    for (requests, responses) in [(true, false), (false, true)] {
        let _prefs = Prefs::with(|p| {
            p.editor.highlight_requests = requests;
            p.editor.highlight_responses = responses;
        });
        for (message, is_response, on) in [
            (&request[..], false, requests),
            (&response[..], true, responses),
        ] {
            // The palette is the whole process's: draw again if another test
            // switched it in between.
            let (colours, got) = loop {
                let colours = crate::theme::editor_colours();
                let got = header_colours(message, is_response);
                let after = crate::theme::editor_colours();
                if (after.header_name, after.header_value, after.text)
                    == (colours.header_name, colours.header_value, colours.text)
                {
                    break (colours, got);
                }
            };
            if on {
                assert!(got.contains(&colours.header_name), "{got:?}");
                assert!(got.contains(&colours.header_value), "{got:?}");
            } else {
                assert!(got.iter().all(|c| *c == colours.text), "{got:?}");
            }
        }
    }
}

/// The rectangles filled with `fill` and the colours of the header line, of a
/// read-only pane and of an editable one.
fn themed_panes(fill: Color32) -> Vec<(usize, Vec<Color32>)> {
    let request = "GET / HTTP/1.1\r\nX-Probe: value\r\n\r\n";
    [false, true]
        .into_iter()
        .map(|editable| {
            let ctx = egui::Context::default();
            let mut pane = PaneState {
                view: EditorView::Raw.index(),
                ..Default::default()
            };
            let mut text = request.replace('\r', "");
            let mut run = || {
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    if editable {
                        editable_pane(ui, "et", "Request", &mut text, &mut pane, 500.0);
                    } else {
                        let bytes = Some(request.as_bytes());
                        message_pane(ui, "et", "Request", bytes, &mut pane, false, 500.0);
                    }
                });
                let mut found = (0, Vec::new());
                for cs in &out.shapes {
                    match &cs.shape {
                        egui::epaint::Shape::Rect(r)
                            if r.fill == fill && r.rect.height() > 300.0 =>
                        {
                            found.0 += 1;
                        }
                        egui::epaint::Shape::Text(t) if t.galley.text().contains("X-Probe") => {
                            let used = t.galley.job.sections.iter().map(|s| s.format.color);
                            found.1.extend(used);
                        }
                        _ => {}
                    }
                }
                out.drop_without_applying_deltas();
                found
            };
            run();
            run()
        })
        .collect()
}

/// #2103: messages can be dark in a light window, and nothing else changes.
#[test]
fn a_message_editor_can_have_a_theme_of_its_own() {
    use crate::theme::{Palette, Tokens, editor_colours, is_light};
    use crate::ui_prefs::EditorTheme;
    assert!(is_light(), "a test's window is light");
    let dark = Tokens::for_palette(Palette::Dark).surface;
    let _prefs = Prefs::with(|p| p.editor.theme = EditorTheme::Window);
    let light_name = editor_colours().header_name;
    for (areas, colours) in themed_panes(dark) {
        assert_eq!(areas, 0);
        assert!(colours.contains(&light_name), "{colours:?}");
    }
    let _prefs = Prefs::with(|p| p.editor.theme = EditorTheme::Dark);
    for (areas, colours) in themed_panes(dark) {
        assert_eq!(areas, 1);
        assert!(!colours.contains(&light_name), "{colours:?}");
    }
    // The window is as it was.
    assert!(is_light());
    assert_eq!(editor_colours().header_name, light_name);
}

/// UG-14: "Pretty print by default".
#[test]
fn a_new_pane_pretty_prints_only_while_that_is_the_default() {
    let body = r#"{"alpha":1,"beta":2}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for (view, pretty) in [(EditorView::Pretty, true), (EditorView::Raw, false)] {
        let _prefs = Prefs::with(|p| p.editor.default_view = view);
        let ctx = egui::Context::default();
        let mut pane = PaneState::default();
        let painted = draw(&ctx, &mut |ui| {
            let bytes = Some(response.as_bytes());
            message_pane(ui, "pretty", "Response", bytes, &mut pane, true, 500.0);
        });
        assert_eq!(shows(&painted, body), !pretty);
        assert!(shows(&painted, "beta"));
    }
}

/// UG-14: which Inspector widgets start open.
#[test]
fn an_inspector_widget_starts_open_only_when_set_to() {
    let request = b"GET / HTTP/1.1\r\nHost: h.test\r\nX-Probe: value\r\n\r\n";
    let headers = Section::Headers.label().to_string();
    for open in [true, false] {
        let _prefs = Prefs::with(|p| {
            if open {
                p.side_panel.open_widgets = vec![headers.clone()];
            }
        });
        let ctx = egui::Context::default();
        let mut state = InspectorState::default();
        let painted = draw(&ctx, &mut |ui| {
            inspector(ui, "open", Some(&request[..]), None, &mut state);
        });
        assert!(shows(&painted, &headers));
        assert_eq!(shows(&painted, "X-Probe"), open);
    }
}

/// UG-19: a long value takes the lines it needs in the sections set to wrap,
/// and one line in the others.
#[test]
fn an_inspector_widget_wraps_long_values_only_when_set_to() {
    let long = "v".repeat(2000);
    let request = format!("GET / HTTP/1.1\r\nHost: h.test\r\nX-Long: {long}\r\nX-Next: 1\r\n\r\n");
    let headers = Section::Headers.label().to_string();
    for wrap in [true, false] {
        let _prefs = Prefs::with(|p| {
            p.side_panel.open_widgets = vec![headers.clone()];
            if wrap {
                p.side_panel.wrapped_widgets = vec![headers.clone()];
            }
        });
        let ctx = egui::Context::default();
        let mut state = InspectorState::default();
        let painted = draw(&ctx, &mut |ui| {
            inspector(ui, "wrap", Some(request.as_bytes()), None, &mut state);
        });
        let y = |name: &str| painted.iter().find(|p| p.text == name).unwrap().at.y;
        let height = y("X-Next") - y("X-Long");
        assert_eq!(height > 30.0, wrap, "the row is {height} high");
        assert!(height > 20.0);
    }
}

/// UG-19: every section at once.
#[test]
fn the_inspector_opens_and_closes_all_its_sections() {
    let _prefs = Prefs::with(|p| p.side_panel.open_widgets.clear());
    let request = b"GET /?q-name=1 HTTP/1.1\r\nHost: h.test\r\nX-Probe: value\r\n\r\n";
    let ctx = egui::Context::default();
    let mut state = InspectorState::default();
    let mut show = |ui: &mut Ui| {
        inspector(ui, "all", Some(&request[..]), None, &mut state);
    };
    for (button, open) in [("Expand all", true), ("Collapse all", false)] {
        click(&ctx, button, &mut show);
        let painted = draw(&ctx, &mut show);
        assert_eq!(shows(&painted, "X-Probe"), open, "{button}");
        assert_eq!(shows(&painted, "q-name"), open, "{button}");
    }
}

/// UG-14: "Always collapsed", also for a project saved with the panel open.
#[test]
fn an_always_collapsed_side_panel_stays_closed_when_a_project_opens() {
    for collapsed in [true, false] {
        let _prefs = Prefs::with(|p| p.side_panel.always_collapsed = collapsed);
        let mut app = App::new(net::Shared::in_memory());
        assert_eq!(app.detail.dock_sel == 2, collapsed);
        assert_eq!(app.target.site_insp_open, !collapsed);
        let mut project = crate::project::ProjectData::default();
        project.layout.dock = Some(0);
        crate::project_io::apply_project(&mut app, &project, true);
        assert_eq!(app.detail.dock_sel == 2, collapsed);
    }
}

/// UG-15: the start-up switch also decides how projects open from then on.
#[test]
fn the_pause_switch_decides_whether_an_opened_project_is_paused() {
    let _prefs = Prefs::with(|p| p.suite.pause_tasks_on_start = true);
    let mut app = App::new(net::Shared::in_memory());
    let ctx = egui::Context::default();
    for paused in [false, true] {
        click(&ctx, "Pause automated tasks by default", &mut |ui| {
            crate::settings_pages::startup_page(&mut app, ui);
        });
        assert_eq!(ui_prefs::with(|p| p.suite.pause_tasks_on_start), paused);
        webprobe_core::tasks::set_task_execution_paused(&app.shared, false);
        webprobe_core::tasks::project_opened(&app.shared);
        assert_eq!(webprobe_core::tasks::engine_paused(&app.shared), paused);
    }
}

/// UG-19: "Always trust project files" leaves the question out.
#[test]
fn the_trust_switch_decides_whether_a_project_is_asked_about() {
    let _prefs = Prefs::with(|_| ());
    let mut app = App::new(net::Shared::in_memory());
    app.proj.ask_trust = true;
    let mut data = webprobe_core::project::ProjectData::new_project();
    data.proxy.listener_all_interfaces = true;
    let asks =
        |app: &App| !crate::project_trust::question(app, "/nowhere/theirs.json", &data).is_empty();
    assert!(asks(&app));
    click(
        &egui::Context::default(),
        "Always trust project files",
        &mut |ui| crate::settings_pages::startup_page(&mut app, ui),
    );
    assert!(!asks(&app));
}

const INTERIM: &[u8] = b"HTTP/1.1 103 Early Hints\r\nX-Early: yes\r\n\r\n";
const FINAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const INTERIM_LINE: &str = "Interim responses: 103 Early Hints";

/// Two history items with a response, the first with an interim one before
/// it.
fn app_with_an_interim_response() -> App {
    let app = App::new(net::Shared::in_memory());
    for id in [1, 2] {
        app.shared.history.push(net::HistEntry {
            id,
            method: "GET".into(),
            host: "a.example".into(),
            port: 80,
            path: "/".into(),
            status: "200".into(),
            req_raw: b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec().into(),
            resp_raw: Some(FINAL.to_vec().into()),
            ..Default::default()
        });
    }
    net::interim::keep(&app.shared, 1, INTERIM);
    app
}

/// UG-13: the line is there for the item that had one, and opens to the head.
#[test]
fn the_history_pane_names_interim_responses_and_opens_to_their_heads() {
    let mut app = app_with_an_interim_response();
    let ctx = egui::Context::default();
    app.hist.sel = Some(2);
    let none = draw(&ctx, &mut |ui| crate::ui::detail(&mut app, ui));
    assert!(!shows(&none, "Interim responses"));
    app.hist.sel = Some(1);
    let closed = draw(&ctx, &mut |ui| crate::ui::detail(&mut app, ui));
    assert!(shows(&closed, INTERIM_LINE) && !shows(&closed, "X-Early"));
    click(&ctx, INTERIM_LINE, &mut |ui| {
        crate::ui::detail(&mut app, ui);
    });
    // It opens over a few frames.
    let mut open = Vec::new();
    for _ in 0..20 {
        open = draw(&ctx, &mut |ui| crate::ui::detail(&mut app, ui));
    }
    assert!(shows(&open, "X-Early: yes"));
}

#[test]
fn the_logger_names_the_interim_responses_of_a_proxied_row() {
    let mut app = app_with_an_interim_response();
    let ctx = egui::Context::default();
    // The app's frame loop brings the Logger up to date with the history;
    // a test that draws only the view does it itself.
    net::sync_logger(&app.shared);
    draw(&ctx, &mut |ui| crate::ui::logger_view(&mut app, ui));
    let row = (net::logger_rows(&app.shared).iter())
        .find(|e| e.hist_id == Some(1))
        .map(|e| e.id);
    assert!(row.is_some(), "the proxied item is a Logger row");
    app.log.sel = row;
    let painted = draw(&ctx, &mut |ui| crate::ui::logger_view(&mut app, ui));
    assert!(shows(&painted, INTERIM_LINE));
}

/// #1696: a proxied row reads its history item, and "Clear history" leaves
/// the Logger's table as it was. So does a project that is saved and opened.
#[test]
fn the_logger_shows_its_rows_after_the_history_is_cleared_and_in_a_saved_project() {
    let mut app = app_with_an_interim_response();
    app.shared
        .history
        .update(2, |e| e.path = "/second?x=1".into());
    let ctx = egui::Context::default();
    net::sync_logger(&app.shared);
    assert!(app.log.store.lock().logger.refers(), "no copy is kept");
    app.log
        .store
        .lock()
        .logger
        .annotate(2, |m| m.note = "mine".into());
    let before = net::logger_rows(&app.shared);
    assert_eq!(before[1].path, "/second?x=1");
    let table = |app: &mut App| {
        let painted = draw(&ctx, &mut |ui| crate::ui::logger_view(app, ui));
        ["a.example", "/second", "x=1", "mine"].map(|text| shows(&painted, text))
    };
    assert_eq!(table(&mut app), [true; 4]);

    // Saved with the history, the rows refer to its items again.
    let data = crate::project_io::project_snapshot(&mut app);
    let mut opened = App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut opened, &data, true);
    assert!(opened.log.store.lock().logger.refers());
    assert_eq!(net::logger_rows(&opened.shared), before);
    assert_eq!(table(&mut opened), [true; 4]);

    app.shared.history.clear();
    assert!(app.shared.history.is_empty());
    // #2044: the rows have the messages of their items now, and the panes
    // under the table show those of the row that is selected.
    let mut before = before;
    for row in &mut before {
        row.hist_id = None;
        row.request = Some(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"[..].into());
        row.response = Some(FINAL.into());
    }
    assert_eq!(net::logger_rows(&app.shared), before);
    assert_eq!(table(&mut app), [true; 4]);
    app.log.sel = Some(2);
    let mut painted = Vec::new();
    for _ in 0..3 {
        painted = draw(&ctx, &mut |ui| crate::ui::logger_view(&mut app, ui));
    }
    assert!(shows(&painted, "Host: a.example"), "the request");
    assert!(shows(&painted, "Content-Length: 2"), "the response");
    // A project does not hold a Logger row's messages, a tool's neither.
    for row in &mut before {
        (row.request, row.response) = (None, None);
    }
    // Saved without the history, they are the Logger's own.
    let data = crate::project_io::project_snapshot(&mut app);
    let mut opened = App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut opened, &data, true);
    assert!(!opened.log.store.lock().logger.refers());
    assert_eq!(net::logger_rows(&opened.shared), before);
}

/// The line follows the request shown, stepped through with < and >.
#[test]
fn a_repeater_tab_names_the_interim_responses_of_the_request_shown() {
    let mut app = App::new(net::Shared::in_memory());
    let ctx = egui::Context::default();
    let tab = {
        let mut tabs = app.shared.repeaters.lock();
        let tab = &mut tabs[0];
        tab.host = "a.example".into();
        tab.response = Some(FINAL.to_vec().into());
        for _ in 0..2 {
            let sent = net::RepHistoryEntry {
                request: tab.request.clone(),
                response: net::RepHistoryEntry::kept(tab.response.as_deref()),
                status: String::new(),
                request_body: None,
            };
            tab.history.push(sent.into());
        }
        tab.id
    };
    net::interim::keep_sent(&app.shared, tab, 1, INTERIM);
    for (at, named) in [(0, false), (1, true)] {
        app.shared.repeaters.lock()[0].hist_pos = at;
        let painted = draw(&ctx, &mut |ui| crate::ui::repeater(&mut app, ui));
        assert_eq!(shows(&painted, INTERIM_LINE), named, "request {at}");
    }
}

/// UG-13: the check box on Network > HTTP is the engine's switch.
#[test]
fn keep_interim_responses_is_set_on_the_http_page() {
    let mut app = App::new(net::Shared::in_memory());
    let ctx = egui::Context::default();
    let label = "Keep interim responses (100 Continue, 103 Early Hints)";
    for kept in [false, true] {
        click(&ctx, label, &mut |ui| {
            crate::settings_pages::interim_responses(&mut app, ui);
        });
        let tools = webprobe_core::tool_settings::get(&app.shared);
        assert_eq!(tools.keep_interim_responses, kept);
    }
}

/// UG-13: "Clear DNS cache" forgets what was looked up.
#[test]
fn clear_dns_cache_on_the_dns_page_empties_the_cache() {
    webprobe_core::dns::resolve("localhost", 80, 5000).expect("localhost resolves");
    let ctx = egui::Context::default();
    click(&ctx, "Clear DNS cache", &mut |ui| {
        crate::settings_pages::dns_page(ui);
    });
    assert_eq!(webprobe_core::dns::clear_cache(), 0);
}
