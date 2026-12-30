//! The macro editor's controls (#1708): a recorder that picks a macro's
//! requests from the proxy history, each step's settings as controls, and a
//! test run that shows every step's request, response and derived values.
//!
//! The macro itself stays the text form (`webprobe_core::macros`): these
//! controls read it into steps and write the steps back, so a macro edited
//! here and one typed or imported as text are the same thing.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::history::{ProxyHistory, Which};
use webprobe_core::macros::{self, Capture, End, Place, Start, Step};

use crate::App;
use crate::dialog::WindowExt;
use crate::net;
use crate::theme;
use crate::widgets::typed;

/// How a step sets one of its parameters.
#[derive(Clone, Debug, PartialEq)]
pub enum ParamMode {
    /// Burp's "Use the value present in the request".
    Request,
    /// Burp's "Use preset value".
    Preset(String),
    /// Burp's "Derive from prior response": the last one, or step N's.
    Derive(Option<usize>),
}

pub fn param_mode(step: &Step, name: &str) -> ParamMode {
    if let Some((_, v)) = step.preset.iter().find(|(n, _)| n == name) {
        return ParamMode::Preset(v.clone());
    }
    if let Some((_, at)) = step.derive.iter().find(|(n, _)| n == name) {
        return ParamMode::Derive(*at);
    }
    ParamMode::Request
}

pub fn set_param_mode(step: &mut Step, name: &str, mode: ParamMode) {
    step.preset.retain(|(n, _)| n != name);
    step.derive.retain(|(n, _)| n != name);
    match mode {
        ParamMode::Request => {}
        ParamMode::Preset(v) => step.preset.push((name.to_string(), v)),
        ParamMode::Derive(at) => step.derive.push((name.to_string(), at)),
    }
}

/// "POST app.test /login": what a step is, for its heading.
pub fn step_title(step: &Step) -> String {
    let p = webprobe_core::util::parse_http(&step.request);
    let host = webprobe_core::util::get_header(&p.headers, "Host").unwrap_or_default();
    let first = String::from_utf8_lossy(&step.request);
    let mut words = first.lines().next().unwrap_or_default().split(' ');
    let method = words.next().unwrap_or_default();
    let target: String = words.next().unwrap_or_default().chars().take(60).collect();
    match &step.to {
        Some((server, port)) => format!("{method} {host} {target} (sent to {server}:{port})"),
        None => format!("{method} {host} {target}"),
    }
}

/// The "Send to" field of step `i`. What is typed changes the step once it is
/// a host and a port, or empty.
fn server_field(ui: &mut Ui, i: usize, step: &mut Step) {
    let id = ui.scope_id().with(("macro_step_server", i));
    let typed: Option<String> = ui.data(|d| d.get_temp(id));
    let mut text = typed.unwrap_or_else(|| {
        (step.to.as_ref()).map_or_else(String::new, |(host, port)| format!("{host}:{port}"))
    });
    ui.horizontal(|ui| {
        ui.label("Send to");
        let field = ui.add(
            egui::TextEdit::singleline(&mut text)
                .desired_width(220.0)
                .hint_text("The server in the Host header"),
        );
        let server = macros::read_server(&text);
        if field.changed() && (server.is_some() || text.trim().is_empty()) {
            step.to = server.clone();
        }
        if field.has_focus() {
            if server.is_none() && !text.trim().is_empty() {
                ui.colored_label(theme::bad(), "host:port");
            }
            ui.data_mut(|d| d.insert_temp(id, text));
        } else {
            ui.data_mut(|d| d.remove::<String>(id));
        }
    });
}

/// A step's parameters: the ones in its request, then any the step line
/// names that the request does not carry (shown so they can be removed).
pub fn step_params(step: &Step) -> Vec<String> {
    let mut names = macros::param_names(&step.request);
    for n in step
        .derive
        .iter()
        .map(|(n, _)| n)
        .chain(step.preset.iter().map(|(n, _)| n))
    {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    names
}

/// One step of a test run, as shown.
struct TestStep {
    line: String,
    request: String,
    response: String,
}

impl TestStep {
    fn of((i, r): (usize, &net::MacroStepResult)) -> Self {
        let status = r
            .response
            .as_deref()
            .map_or_else(|| "no response".to_string(), first_line);
        let list = |what: &str, values: &[(String, String)]| {
            let all: Vec<_> = values.iter().map(|(n, v)| format!("{n}={v}")).collect();
            if all.is_empty() {
                return String::new();
            }
            format!("  {what}: {}", all.join(", "))
        };
        let derived = list("filled", &r.derived) + &list("found", &r.captured);
        TestStep {
            line: format!(
                "{}. {}  ->  {status}{derived}",
                i + 1,
                first_line(&r.request)
            ),
            request: shown(&r.request),
            response: r
                .response
                .as_deref()
                .map_or_else(|| "No response.".to_string(), shown),
        }
    }
}

/// "Test macro": the run in flight, and the steps of the last one.
#[derive(Default)]
pub struct TestRun {
    job: crate::background_job::Job<Vec<TestStep>>,
    steps: Option<Vec<TestStep>>,
}

impl TestRun {
    fn start(&mut self, shared: &std::sync::Arc<net::Shared>, text: &str) {
        let (on, text) = (shared.clone(), text.to_string());
        self.job.start(shared, "macro-test", move || {
            let results = net::run_macro_text(&on, &text);
            results.iter().enumerate().map(TestStep::of).collect()
        });
    }
}

const SHOWN_BYTES: usize = 8 * 1024;

fn shown(bytes: &[u8]) -> String {
    let cut = bytes.len().min(SHOWN_BYTES);
    let mut text = String::from_utf8_lossy(&bytes[..cut]).into_owned();
    if cut < bytes.len() {
        text.push_str(&format!(
            "\n[{} more not shown]",
            crate::feedback::byte_size(bytes.len() - cut)
        ));
    }
    text
}

fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|b| *b == b'\n').next().unwrap_or_default())
        .trim()
        .to_string()
}

fn recorder_id() -> egui::Id {
    egui::Id::unique("macro_recorder")
}

/// The recorder's state: the filter and the picked history ids, in the
/// order they were ticked.
#[derive(Clone, Default)]
struct Recorder {
    open: bool,
    filter: String,
    picked: Vec<u64>,
}

/// The rows the recorder lists: newest first, matching `filter` in the
/// host, path or method, at most `limit`.
pub fn recorder_rows(
    history: &ProxyHistory,
    filter: &str,
    limit: usize,
) -> Vec<(u64, String, String)> {
    let f = filter.trim().to_ascii_lowercase();
    let matches = |e: &webprobe_core::history::Row| {
        f.is_empty()
            || e.host().to_ascii_lowercase().contains(&f)
            || e.path().to_ascii_lowercase().contains(&f)
            || e.method().to_ascii_lowercase().contains(&f)
    };
    (history.newest(Which::All, limit, matches).iter())
        .map(|e| {
            (
                e.id,
                format!(
                    "{} {}://{}",
                    e.method,
                    if e.https { "https" } else { "http" },
                    e.host
                ),
                e.path.chars().take(90).collect(),
            )
        })
        .collect()
}

fn append_step(text: &mut String, block: &str) {
    // An editor still holding a single plain request becomes step one.
    if !text.trim().is_empty() && !text.contains("###") {
        *text = macros::step_block(&macros::plain_step(text.as_bytes()));
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(block);
}

/// Append the recorded `items`. A parameter with the value an earlier one of
/// them was answered with is derived from that step's response.
fn record(text: &mut String, items: &[net::HistEntry]) {
    // The responses the steps already there were recorded with are not kept.
    let mut prior = vec![None; macros::parse(text).len()];
    for e in items {
        let request = crate::util::origin_form(&e.req_raw);
        let derive = macros::recorded_sources(&request, &prior);
        append_step(text, &net::recorded_step(e, &request, derive));
        prior.push(e.resp_raw.as_deref().map(macros::Answer::from));
    }
}

fn recorder_window(app: &mut App, ctx: &egui::Context) {
    let mut rec: Recorder = ctx.data_mut(|d| d.get_temp(recorder_id()).unwrap_or_default());
    if !rec.open {
        return;
    }
    let mut open = true;
    let mut add = false;
    crate::dialog::window("Macro recorder")
        .default_pos(theme::window_pos(ctx))
        .default_size(egui::vec2(760.0, 460.0))
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(
                RichText::new(
                    "Tick the requests the macro should send. They are added in the order you tick them. A parameter with a value from an earlier response, a CSRF token for one, is set to be derived from it.",
                )
                .size(12.0)
                .color(theme::ink_dim()),
            );
            ui.horizontal(|ui| {
                ui.label("Filter");
                ui.add(
                    egui::TextEdit::singleline(&mut rec.filter)
                        .hint_text("host, path or method")
                        .desired_width(240.0),
                );
                let n = rec.picked.len();
                if ui
                    .add_enabled(
                        n > 0,
                        egui::Button::new(webprobe_core::util::plurals(format!(
                            "Add {n} request(s)"
                        ))),
                    )
                    .clicked()
                {
                    add = true;
                }
                if ui
                    .add_enabled(n > 0, egui::Button::new("Clear selection"))
                    .clicked()
                {
                    rec.picked.clear();
                }
            });
            let rows = recorder_rows(&app.shared.history, &rec.filter, 500);
            if rows.is_empty() {
                ui.add_space(12.0);
                ui.label(
                    RichText::new(if rec.filter.trim().is_empty() {
                        "The proxy history is empty. Browse the login through the proxy first."
                    } else {
                        "No request in the proxy history matches the filter."
                    })
                    .color(theme::ink_faint()),
                );
            }
            egui::ScrollArea::vertical()
                .id_salt("macro_recorder_rows")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (id, origin, path) in &rows {
                        ui.horizontal(|ui| {
                            let at = rec.picked.iter().position(|p| p == id);
                            let mut on = at.is_some();
                            let mark = at.map_or(String::new(), |i| format!("{}", i + 1));
                            if ui.checkbox(&mut on, mark).changed() {
                                if on {
                                    rec.picked.push(*id);
                                } else {
                                    rec.picked.retain(|p| p != id);
                                }
                            }
                            ui.label(RichText::new(format!("#{id}")).color(theme::ink_faint()));
                            ui.label(RichText::new(origin).monospace().color(theme::ink()));
                            ui.label(RichText::new(path).monospace().color(theme::ink_dim()));
                        });
                    }
                });
        });
    if add {
        let picked = rec.picked.drain(..);
        let items: Vec<_> = picked.filter_map(|id| app.shared.history.get(id)).collect();
        record(&mut app.shell.macro_ed.request, &items);
        open = false;
    }
    rec.open = open;
    ctx.data_mut(|d| d.insert_temp(recorder_id(), rec));
}

/// The row of actions over the steps: record, add the selected history
/// row, test.
fn actions(app: &mut App, ui: &mut Ui) {
    ui.horizontal_wrapped(|ui| {
        if ui
            .button("Record macro")
            .on_hover_text("Pick the macro's requests from the proxy history")
            .clicked()
        {
            ui.data_mut(|d| {
                let mut rec: Recorder = d.get_temp(recorder_id()).unwrap_or_default();
                rec.open = true;
                d.insert_temp(recorder_id(), rec);
            });
        }
        let selected = app.hist.sel.and_then(|id| app.shared.history.get(id));
        let label = match &selected {
            Some(e) => format!(
                "Add step: {} {}",
                e.method,
                e.path.chars().take(40).collect::<String>()
            ),
            None => "Add step from selected history item".to_string(),
        };
        if ui
            .add_enabled(selected.is_some(), egui::Button::new(label))
            .on_disabled_hover_text("Select a request in Proxy > HTTP history first")
            .clicked()
            && let Some(e) = selected
        {
            record(&mut app.shell.macro_ed.request, &[e]);
        }
        let editor = &mut app.shell.macro_ed;
        let running = editor.test.job.is_running();
        if ui
            .add_enabled(!running, egui::Button::new("Test macro"))
            .on_disabled_hover_text("The macro is running")
            .clicked()
        {
            editor.test.start(&app.shared, &editor.request);
        }
    });
}

fn test_results(ui: &mut Ui, test: &mut TestRun) {
    if let Some(steps) = test.job.take() {
        test.steps = Some(steps);
    }
    if test.job.is_running() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new("Sending the macro's requests...").color(theme::ink_faint()));
        });
        return;
    }
    let Some(steps) = &test.steps else {
        return;
    };
    if steps.is_empty() {
        ui.label(RichText::new("The macro has no requests.").color(theme::ink_faint()));
        return;
    }
    for (i, step) in steps.iter().enumerate() {
        egui::CollapsingHeader::new(
            RichText::new(&step.line)
                .size(12.0)
                .monospace()
                .color(theme::ink_dim()),
        )
        .id_salt(("macro_test_step", i))
        .show(ui, |ui| {
            for (title, text) in [
                ("Request sent", &step.request),
                ("Response", &step.response),
            ] {
                ui.label(RichText::new(title).size(12.0).strong());
                ui.add(
                    egui::Label::new(
                        RichText::new(text)
                            .monospace()
                            .size(theme::mono_size())
                            .color(theme::ink()),
                    )
                    .wrap()
                    .selectable(true),
                );
            }
        });
    }
}

/// The steps as controls. Returns the steps when a control changed them.
fn steps_panel(ui: &mut Ui, text: &str) -> Option<Vec<Step>> {
    let mut steps = macros::parse(text);
    if steps.is_empty() {
        ui.label(
            RichText::new(
                "No requests yet. Record the macro, or paste a request into the text form.",
            )
            .color(theme::ink_faint()),
        );
        return None;
    }
    let before = steps.clone();
    let count = steps.len();
    let mut moved: Option<(usize, usize)> = None;
    let mut removed: Option<usize> = None;
    for (i, step) in steps.iter_mut().enumerate() {
        egui::CollapsingHeader::new(
            RichText::new(format!("{}. {}", i + 1, step_title(step)))
                .size(12.5)
                .color(theme::ink()),
        )
        .id_salt(("macro_step", i))
        .default_open(count <= 3)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(i > 0, egui::Button::new("Move up"))
                    .clicked()
                {
                    moved = Some((i, i - 1));
                }
                if ui
                    .add_enabled(i + 1 < count, egui::Button::new("Move down"))
                    .clicked()
                {
                    moved = Some((i, i + 1));
                }
                if ui.button("Remove step").clicked() {
                    removed = Some(i);
                }
            });
            server_field(ui, i, step);
            ui.checkbox(&mut step.https, "Send over HTTPS");
            ui.checkbox(
                &mut step.use_cookies,
                "Use cookies from the session handling cookie jar",
            );
            ui.checkbox(
                &mut step.accept_cookies,
                "Add cookies received in responses to the session handling cookie jar",
            );
            captures(ui, i, step);
            let names = step_params(step);
            if names.is_empty() {
                ui.label(
                    RichText::new("This request has no parameters to set.")
                        .size(12.0)
                        .color(theme::ink_faint()),
                );
                return;
            }
            egui::Grid::new(("macro_step_params", i))
                .num_columns(3)
                .spacing(egui::vec2(12.0, 4.0))
                .show(ui, |ui| {
                    for name in &names {
                        let mut mode = param_mode(step, name);
                        let was = mode.clone();
                        ui.label(RichText::new(name).monospace());
                        let label = match &mode {
                            ParamMode::Request => "Use the value in the request",
                            ParamMode::Preset(_) => "Use preset value",
                            ParamMode::Derive(_) => "Derive from prior response",
                        };
                        egui::ComboBox::from_id_salt(("macro_param_mode", i, name))
                            .selected_text(label)
                            .width(210.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(
                                        mode == ParamMode::Request,
                                        "Use the value in the request",
                                    )
                                    .clicked()
                                {
                                    mode = ParamMode::Request;
                                }
                                if ui
                                    .selectable_label(
                                        matches!(mode, ParamMode::Preset(_)),
                                        "Use preset value",
                                    )
                                    .clicked()
                                    && !matches!(mode, ParamMode::Preset(_))
                                {
                                    let current = macros::param_location(&step.request, name)
                                        .map(|(_, v)| v)
                                        .unwrap_or_default();
                                    mode = ParamMode::Preset(current);
                                }
                                if ui
                                    .add_enabled(
                                        i > 0,
                                        egui::Button::selectable(
                                            matches!(mode, ParamMode::Derive(_)),
                                            "Derive from prior response",
                                        ),
                                    )
                                    .on_disabled_hover_text("The first step has no prior response")
                                    .clicked()
                                    && !matches!(mode, ParamMode::Derive(_))
                                {
                                    mode = ParamMode::Derive(None);
                                }
                            });
                        match &mut mode {
                            ParamMode::Request => {
                                let v = macros::param_location(&step.request, name)
                                    .map(|(_, v)| v)
                                    .unwrap_or_default();
                                ui.label(
                                    RichText::new(v.chars().take(60).collect::<String>())
                                        .monospace()
                                        .color(theme::ink_faint()),
                                );
                            }
                            ParamMode::Preset(v) => {
                                ui.add(
                                    egui::TextEdit::singleline(v)
                                        .desired_width(220.0)
                                        .font(egui::TextStyle::Monospace),
                                );
                            }
                            ParamMode::Derive(at) => {
                                let text = |at: &Option<usize>| match at {
                                    None => "the previous response".to_string(),
                                    Some(n) => format!("step {n}'s response"),
                                };
                                egui::ComboBox::from_id_salt(("macro_param_from", i, name))
                                    .selected_text(text(at))
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(at, None, text(&None));
                                        for n in 1..=i {
                                            ui.selectable_value(at, Some(n), text(&Some(n)));
                                        }
                                    });
                            }
                        }
                        if mode != was {
                            set_param_mode(step, name, mode);
                        }
                        ui.end_row();
                    }
                });
        });
    }
    if let Some((from, to)) = moved {
        steps.swap(from, to);
    }
    if let Some(i) = removed {
        steps.remove(i);
    }
    (steps != before).then_some(steps)
}

/// The step's custom parameters: values taken from its response.
fn captures(ui: &mut Ui, i: usize, step: &mut Step) {
    let mut removed = None;
    if !step.capture.is_empty() {
        ui.label("Custom parameters from the response:");
    }
    for (n, capture) in step.capture.iter_mut().enumerate() {
        ui.push_id(("macro_capture", i, n), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(field(&mut capture.name, "name", 120.0));
                place(ui, &mut capture.place);
                ui.checkbox(&mut capture.body_only, "Body only")
                    .on_hover_text("Do not look in the headers");
                ui.checkbox(&mut capture.url_encoded, "URL-decode")
                    .on_hover_text("The value stands URL-encoded in the response");
                if ui.button("x").on_hover_text("Remove").clicked() {
                    removed = Some(n);
                }
            });
        });
    }
    if let Some(n) = removed {
        step.capture.remove(n);
    }
    if ui
        .button("Add custom parameter")
        .on_hover_text(
            "Take a value from this step's response, for later steps and the request a session \
             rule updates",
        )
        .clicked()
    {
        step.capture.push(Capture::default());
    }
}

fn field<'a>(text: &'a mut String, hint: &'static str, width: f32) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(text)
        .desired_width(width)
        .hint_text(hint)
        .font(egui::TextStyle::Monospace)
}

/// Where a custom parameter stands: by expression, or a start and an end.
fn place(ui: &mut Ui, place: &mut Place) {
    let kind = |place: &Place| match place {
        Place::Expression(_) => "Expression",
        Place::Between(Start::After(_), _) => "After text",
        Place::Between(Start::Offset(_), _) => "At offset",
    };
    let end = || End::Before(String::new());
    egui::ComboBox::from_id_salt("start")
        .selected_text(kind(place))
        .width(100.0)
        .show_ui(ui, |ui| {
            for choice in [
                Place::default(),
                Place::Between(Start::After(String::new()), end()),
                Place::Between(Start::Offset(0), end()),
            ] {
                let same = kind(place) == kind(&choice);
                if ui.selectable_label(same, kind(&choice)).clicked() && !same {
                    // Another start keeps the end.
                    *place = match (choice, &*place) {
                        (Place::Between(start, _), Place::Between(_, end)) => {
                            Place::Between(start, end.clone())
                        }
                        (choice, _) => choice,
                    };
                }
            }
        });
    let (start, end) = match place {
        Place::Expression(expression) => {
            ui.add(field(expression, "token\":\"([^\"]*)", 300.0))
                .on_hover_text(
                    "A regular expression over the response. The value is what its first group \
                     matches.",
                );
            if regex::Regex::new(expression).is_err() {
                ui.colored_label(theme::bad(), "not a valid expression");
            }
            return;
        }
        Place::Between(start, end) => (start, end),
    };
    match start {
        Start::After(text) => literal(ui, "after", text),
        Start::Offset(at) => {
            ui.add(egui::DragValue::new(at))
                .on_hover_text("Bytes from the start of the response, headers included, from 0");
        }
    }
    let by_length = matches!(end, End::Length(_));
    egui::ComboBox::from_id_salt("end")
        .selected_text(if by_length { "Length" } else { "Until text" })
        .width(90.0)
        .show_ui(ui, |ui| {
            if ui.selectable_label(!by_length, "Until text").clicked() && by_length {
                *end = End::Before(String::new());
            }
            if ui.selectable_label(by_length, "Length").clicked() && !by_length {
                *end = End::Length(1);
            }
        });
    match end {
        End::Before(text) => literal(ui, "until", text),
        End::Length(len) => {
            ui.add(egui::DragValue::new(len));
        }
    }
}

/// A text that is looked for as it is; `\r`, `\n` and `\t` stand for the
/// characters a field cannot show.
fn literal(ui: &mut Ui, id: &str, text: &mut String) {
    let id = ui.make_persistent_id(id);
    typed(
        ui,
        id,
        text,
        |text| escaped(text),
        |shown| Some(unescaped(shown)),
        |ui, shown| {
            ui.add(field(shown, "text", 160.0)).on_hover_text(
                "Exact text, case-sensitive. \\r, \\n and \\t stand for a line end and a tab.",
            )
        },
    );
}

fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// [`escaped`] read back; a backslash before anything else is one.
fn unescaped(shown: &str) -> String {
    let mut out = String::new();
    let mut chars = shown.chars().peekable();
    while let Some(c) = chars.next() {
        let special = match (c, chars.peek()) {
            ('\\', Some('\\')) => Some('\\'),
            ('\\', Some('r')) => Some('\r'),
            ('\\', Some('n')) => Some('\n'),
            ('\\', Some('t')) => Some('\t'),
            _ => None,
        };
        if special.is_some() {
            chars.next();
        }
        out.push(special.unwrap_or(c));
    }
    out
}

/// The whole editor under the macro's name: actions, steps, the last test
/// run, and the text form.
pub fn show(app: &mut App, ui: &mut Ui) {
    actions(app, ui);
    if let Some(steps) = steps_panel(ui, &app.shell.macro_ed.request) {
        app.shell.macro_ed.request = macros::to_text(&steps);
    }
    test_results(ui, &mut app.shell.macro_ed.test);
    egui::CollapsingHeader::new("Text form (import and export)")
        .id_salt("macro_text_form")
        .show(ui, |ui| {
            crate::tools::hint(
                ui,
                "The same macro as text, to copy out or paste in. Separate steps with a line starting with ###. On that line: 'https' sends the step over TLS; 'to=10.0.0.5:8443' sends it to this server instead of the one in its Host header; 'derive=csrf,token@1' fills parameters from the previous response (or step 1's); 'preset=user:bob' sets a fixed value (%20 for a space); 'capture=token:expression' takes a value from this response by regular expression; 'crlf' ends the body's lines with CRLF (a multipart form) and 'base64' takes the body in base64; 'nocookies' leaves out the session cookie jar's cookies and 'noaccept' keeps this response's cookies out of the jar.",
            );
            egui::ScrollArea::vertical()
                .id_salt("macro_scroll")
                .max_height(180.0)
                .show(ui, |ui| {
                    egui::TextEdit::multiline(&mut app.shell.macro_ed.request)
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_rows(7)
                        .desired_width(ui.available_width())
                        .show(ui);
                });
        });
    recorder_window(app, ui.ctx());
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "### https\nGET /login HTTP/1.1\nHost: app.test\n### https derive=csrf preset=user:bob\nPOST /login?next=1 HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nuser=a&csrf=x\n";

    #[test]
    fn a_parameter_mode_reads_and_writes_the_step_line() {
        let mut steps = macros::parse(TEXT);
        let s = &mut steps[1];
        assert_eq!(param_mode(s, "csrf"), ParamMode::Derive(None));
        assert_eq!(param_mode(s, "user"), ParamMode::Preset("bob".into()));
        assert_eq!(param_mode(s, "next"), ParamMode::Request);
        set_param_mode(s, "csrf", ParamMode::Derive(Some(1)));
        set_param_mode(s, "user", ParamMode::Request);
        set_param_mode(s, "next", ParamMode::Preset("a b".into()));
        let text = macros::to_text(&steps);
        assert!(text.contains("derive=csrf@1"), "{text}");
        assert!(text.contains("preset=next:a%20b"), "{text}");
        assert!(!text.contains("user:bob"), "{text}");
        assert_eq!(macros::parse(&text), steps, "the text is the same macro");
    }

    /// A text field shows a line end as Burp's does, and every text it shows
    /// reads back as the one it stands for.
    #[test]
    fn a_text_to_look_for_can_have_line_ends() {
        assert_eq!(escaped("X: \r\n\t\\d"), r"X: \r\n\t\\d");
        assert_eq!(unescaped(r"X: \r\n\d\"), "X: \r\n\\d\\");
        for text in ["\\r\r", "\\\\n", "\\", "", "\n\\\n"] {
            assert_eq!(unescaped(&escaped(text)), text);
        }
    }

    #[test]
    fn a_step_lists_its_request_parameters_and_names_itself() {
        let steps = macros::parse(TEXT);
        assert_eq!(step_params(&steps[1]), ["next", "user", "csrf"]);
        assert_eq!(step_title(&steps[1]), "POST app.test /login?next=1");
        assert!(step_params(&steps[0]).is_empty());
    }

    /// A login recorded in one go sends the token of its own form.
    #[test]
    fn a_recorded_token_is_derived_from_its_form() {
        let item = |request: &str, response: &str| net::HistEntry {
            https: true,
            req_raw: request.as_bytes().to_vec().into(),
            resp_raw: Some(response.as_bytes().to_vec().into()),
            ..Default::default()
        };
        let form = item(
            "GET /login HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n<input name=csrf value=t1>",
        );
        let ad = item(
            "GET /ad HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
        );
        let login = item(
            "GET /do?csrf=t1&user=bob HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 302 Found\r\n\r\n",
        );
        let mut text = "GET /first HTTP/1.1\nHost: a\n".to_string();
        record(&mut text, &[form, ad, login]);
        let steps = macros::parse(&text);
        assert_eq!(steps.len(), 4);
        assert_eq!(param_mode(&steps[3], "csrf"), ParamMode::Derive(Some(2)));
        assert_eq!(param_mode(&steps[3], "user"), ParamMode::Request);
    }

    #[test]
    fn appending_to_a_plain_request_makes_it_step_one() {
        let mut text = "GET /a HTTP/1.1\nHost: a\n".to_string();
        append_step(
            &mut text,
            &macros::step_block(&Step {
                https: true,
                ..macros::plain_step(b"GET /b HTTP/1.1\r\nHost: a\r\n\r\n")
            }),
        );
        let steps = macros::parse(&text);
        assert_eq!(steps.len(), 2);
        assert!(!steps[0].https && steps[1].https);
    }

    #[test]
    fn the_steps_panel_draws_without_changing_an_untouched_macro() {
        let ctx = egui::Context::default();
        let mut changed = None;
        for _ in 0..2 {
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| changed = steps_panel(ui, TEXT));
            });
            out.drop_without_applying_deltas();
        }
        assert!(changed.is_none());
    }

    #[test]
    fn the_recorder_lists_newest_first_and_filters() {
        let row = |id: u64, host: &str, path: &str| net::HistEntry {
            id,
            method: "GET".into(),
            host: host.into(),
            path: path.into(),
            ..Default::default()
        };
        let rows = ProxyHistory::default();
        rows.extend([
            row(1, "a.test", "/x"),
            row(2, "b.test", "/login"),
            row(3, "a.test", "/y"),
        ]);
        let all = recorder_rows(&rows, "", 10);
        assert_eq!(all.iter().map(|r| r.0).collect::<Vec<_>>(), [3, 2, 1]);
        assert_eq!(recorder_rows(&rows, "LOGIN", 10).len(), 1);
        assert_eq!(recorder_rows(&rows, "", 2).len(), 2);
    }
}
