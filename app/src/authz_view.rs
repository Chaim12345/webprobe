//! Target > Authorization (ledger NX-5 and NX-6): the identities, the matrix
//! of verdicts and the two messages behind a cell. With following switched on
//! each new in-scope proxied request is added as it arrives.

//!
//! The view knows nothing of the app around it: what needs another tab or
//! dialog comes back as a [`Command`], which the Target tab carries out.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::authz::{
    self, AuthzError, Exchange, Identity, NONE_LABEL, ProjectAuthz, Row, RunOptions, Verdict,
    follow,
};
use webprobe_core::net::{HistEntry, Shared};

use crate::authz_session_ui::{self, SessionDialog, SignIn};
use crate::row_cache::RowCache;
use crate::{feedback, msgpane, table, theme};

pub(crate) const FOLLOW_LABEL: &str = "Replay proxied requests as they arrive";
pub(crate) const EXPORT_LABEL: &str = "Export";
pub(crate) const EXPORTS: [(&str, &str, authz::Format); 2] = [
    ("As CSV", "webprobe-authorization.csv", authz::Format::Csv),
    (
        "As HTML",
        "webprobe-authorization.html",
        authz::Format::Html,
    ),
];
pub(crate) const STATE_LABEL: &str = "Include state-changing methods";
pub(crate) const AGENT_SENDS_ALL: &str = ", switched on by an agent, with state-changing methods";
pub(crate) const AGENT_SENDS_SAFE: &str =
    ", switched on by an agent, without state-changing methods";
const REFUSAL_LABEL: &str = "Access is also refused when";
pub(crate) const REFUSAL_HINT: &str =
    "for example status == 200 AND response.body contains \"access denied\"";
const LIVE_LABEL: &str = "Replay only when";
pub(crate) const LIVE_HINT: &str =
    "for example path contains \"/api/\"; empty: all but scripts, styles, fonts and pictures";
const ROW_HEIGHT: f32 = 19.0;

/// The Target sub-tab this view is.
pub const SUB_TAB: usize = 3;

/// One identity as typed.
#[derive(Clone, Default, PartialEq)]
pub struct Draft {
    pub name: String,
    pub cookies: String,
    /// One "Name: value" per line.
    pub headers: String,
    /// Header names, comma separated.
    pub remove: String,
    pub sign_in: SignIn,
}

impl Draft {
    fn from_identity(i: &Identity) -> Self {
        Draft {
            name: i.name.clone(),
            cookies: i.cookies.clone(),
            headers: i
                .headers
                .iter()
                .map(|h| format!("{}: {}", h.name, h.value))
                .collect::<Vec<_>>()
                .join("\n"),
            remove: i.remove.join(", "),
            sign_in: SignIn {
                login: i.login.clone(),
                keep_login: i.keep_login,
                login_env: i.login_env.clone(),
                expired_if: i.expired_if.clone(),
                rules: i.rules.clone(),
                remove_params: i.remove_params.join(", "),
                refused_if: i.refused_if.clone(),
                replace: i.replace.clone(),
            },
        }
    }

    fn to_json(&self) -> serde_json::Value {
        let headers: Vec<&str> = self
            .headers
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        let names = |text: &str| -> Vec<String> {
            let names = text.split(',').map(str::trim);
            names.filter(|n| !n.is_empty()).map(String::from).collect()
        };
        serde_json::json!({
            "name": self.name,
            "cookies": self.cookies,
            "headers": headers,
            "remove": names(&self.remove),
            "login": self.sign_in.login,
            "keep_login": self.sign_in.keep_login,
            "login_env": self.sign_in.login_env,
            "expired_if": self.sign_in.expired_if,
            "rules": self.sign_in.rules,
            "remove_params": names(&self.sign_in.remove_params),
            "refused_if": self.sign_in.refused_if,
            "replace": self.sign_in.replace,
        })
    }
}

/// An expression as typed: the refusal rule, or the live replay filter.
#[derive(Default)]
struct RuleDraft {
    /// What is typed and not in force: still being typed, or not readable.
    text: Option<String>,
    /// The rule in force when the typing began.
    before: String,
    typing: bool,
    error: String,
}

impl RuleDraft {
    /// Put what was typed in force with `set` once `done`. `now` is the rule
    /// in force.
    fn settle(&mut self, now: &str, done: bool, set: impl FnOnce(&str) -> Result<(), AuthzError>) {
        if self.text.is_some() && self.before != now {
            // Changed elsewhere in the meantime: that wins.
            *self = RuleDraft::default();
        }
        if self.typing && done {
            self.typing = false;
            self.error = match set(self.text.as_deref().unwrap_or_default()) {
                Ok(()) => {
                    self.text = None;
                    String::new()
                }
                Err(e) => format!("Not applied: {e}"),
            };
        }
    }

    /// The field, and why what it has is not in force.
    fn show(&mut self, ui: &mut Ui, label: &str, id: &str, hint: &str, help: &str, now: &str) {
        ui.horizontal(|ui| {
            ui.label(label);
            let mut text = match &self.text {
                Some(typed) => typed.clone(),
                None => {
                    self.before = now.to_string();
                    now.to_string()
                }
            };
            let field = egui::TextEdit::singleline(&mut text)
                .id_salt(id)
                .hint_text(hint)
                .desired_width(520.0);
            if ui.add(field).on_hover_text(help).changed() {
                self.text = Some(text);
                self.typing = true;
            }
        });
        if !self.error.is_empty() {
            ui.label(RichText::new(&self.error).size(12.0).color(theme::bad()));
        }
    }
}

/// A table cell: its text, the verdict that colours it and the evidence a
/// click on it opens.
struct ViewCell {
    text: String,
    verdict: Option<Verdict>,
    evidence: u64,
}

struct ViewRow {
    cells: Vec<ViewCell>,
}

/// The matrix as drawn, made when the results or the filter change.
#[derive(Default)]
struct Matrix {
    columns: Vec<table::Column>,
    rows: Vec<ViewRow>,
    total: usize,
}

/// The messages behind the selected cell.
struct Shown {
    evidence: u64,
    row: Arc<Row>,
    exchange: Exchange,
}

pub struct AuthzView {
    /// The identities revision the drafts were read from.
    seen: Option<u64>,
    pub drafts: Vec<Draft>,
    /// The drafts were typed in and are not in force yet.
    unapplied: bool,
    pub session: SessionDialog,
    error: String,
    refusal: RuleDraft,
    live: RuleDraft,
    pub branch: String,
    pub items: String,
    filter: Option<Verdict>,
    matrix: RowCache<(u64, Option<Verdict>), Matrix>,
    table: table::TableState,
    /// The selected cell's evidence id.
    pub sel: Option<u64>,
    shown: Option<Shown>,
    req_pane: msgpane::PaneState,
    resp_pane: msgpane::PaneState,
}

impl Default for AuthzView {
    fn default() -> Self {
        AuthzView {
            seen: None,
            drafts: Vec::new(),
            unapplied: false,
            session: SessionDialog::default(),
            error: String::new(),
            refusal: RuleDraft::default(),
            live: RuleDraft::default(),
            branch: String::new(),
            items: String::new(),
            filter: None,
            matrix: RowCache::default(),
            table: table::TableState::new(),
            sel: None,
            shown: None,
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
        }
    }
}

/// What a click or a menu in the table asks for. `P` is the choice made in
/// the "Record an issue" menu.
#[derive(Clone, Copy)]
enum Act<P> {
    Select(u64),
    Repeater(u64),
    Issue(u64, P),
}

/// What the app around the view has to do.
pub enum Command<P> {
    Repeater(Box<HistEntry>),
    /// Record an issue on `messages` (credentials hidden), filled in from
    /// `entry`.
    Issue {
        pick: P,
        entry: Box<HistEntry>,
        messages: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    },
}

/// The "Record an issue" submenu, drawn by the caller.
pub type IssueMenu<'a, P> = &'a dyn Fn(&mut Ui) -> Option<P>;

/// Test `entries` (a history selection) on a worker thread.
pub fn run_items(shared: &Arc<Shared>, entries: Vec<HistEntry>) {
    report(authz::start(shared, entries, options(shared)));
}

/// How a run sends: by the box, which only the user sets. What an agent's
/// live replay may send is not a word on the user's runs.
fn options(shared: &Shared) -> RunOptions {
    RunOptions {
        include_state_changing: follow::status(shared).include_state_changing,
        max_requests: 0,
    }
}

fn report(result: Result<(), authz::AuthzError>) {
    if let Err(e) = result {
        feedback::toast(feedback::Level::Warn, e.to_string());
    }
}

/// "3, 5-9" as history ids; `None` when it is not that.
pub fn parse_ids(text: &str) -> Option<Vec<u64>> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        let (from, to): (u64, u64) = (from.trim().parse().ok()?, to.trim().parse().ok()?);
        if to < from || to - from >= authz::MAX_ROWS as u64 {
            return None;
        }
        out.extend(from..=to);
    }
    (!out.is_empty()).then_some(out)
}

pub fn show<P: Copy>(
    view: &mut AuthzView,
    shared: &Arc<Shared>,
    issue_menu: IssueMenu<'_, P>,
    ui: &mut Ui,
) -> Option<Command<P>> {
    follow_bar(shared, ui);
    view.live.show(
        ui,
        LIVE_LABEL,
        "authz_follow_if",
        LIVE_HINT,
        "Which of the proxied requests in scope are replayed as they arrive.\n\
         An expression, as in the Logger: method, host, path, url, status, mime, \
         request.header.NAME, response.body; contains, matches /regex/, AND, OR, NOT.",
        &authz::current(shared).follow_if,
    );
    identities(view, shared, ui);
    session_dialog(view, shared, ui.ctx());
    let section = authz::current(shared);
    view.refusal.show(
        ui,
        REFUSAL_LABEL,
        "authz_refused_if",
        REFUSAL_HINT,
        "What a refusal looks like, for an application that refuses with a page of its own.\n\
         An expression, as in the Logger: status, length, mime, response.body, \
         response.header.NAME; contains, matches /regex/, AND, OR, NOT.\n\
         It is used beside the built-in signs (status 401, 403, 404 or a redirect), \
         for what is run or replayed from now on. It decides nothing where the original \
         answer matches it too.",
        &section.refused_if,
    );
    run_bar(view, shared, ui);
    ui.add_space(theme::SPACE_XS);
    matrix(view, shared, issue_menu, ui)
}

fn follow_bar(shared: &Arc<Shared>, ui: &mut Ui) {
    let status = follow::status(shared);
    ui.horizontal_wrapped(|ui| {
        let mut on = status.enabled;
        if ui.checkbox(&mut on, FOLLOW_LABEL).changed() {
            report(follow::set_enabled(shared, on));
        }
        let label = if status.paused { "Resume" } else { "Pause" };
        if ui
            .add_enabled(status.enabled, egui::Button::new(label))
            .clicked()
        {
            follow::set_paused(shared, !status.paused);
        }
        let mut include = status.include_state_changing;
        if ui
            .checkbox(&mut include, STATE_LABEL)
            .on_hover_text(
                "Also send POST, PUT, PATCH, DELETE and the rest, in your runs and in \
                 the live replay you switch on",
            )
            .changed()
        {
            follow::set_include_state_changing(shared, include);
        }
        if status.enabled {
            let mut text = format!("{} waiting", status.queued);
            if status.dropped > 0 {
                text.push_str(&format!(
                    ", {} left out: the queue was full",
                    status.dropped
                ));
            }
            if status.filtered > 0 {
                text.push_str(&format!(", {} not matching", status.filtered));
            }
            // The box is not about what an agent switched on.
            match status.granted {
                Some(true) => text.push_str(AGENT_SENDS_ALL),
                Some(false) => text.push_str(AGENT_SENDS_SAFE),
                None => {}
            }
            ui.label(RichText::new(text).size(12.0).color(theme::ink_faint()));
        }
    });
}

fn identities(view: &mut AuthzView, shared: &Arc<Shared>, ui: &mut Ui) {
    let revision = authz::identities_revision(shared);
    if view.seen != Some(revision) {
        view.seen = Some(revision);
        view.drafts = authz::current(shared)
            .identities
            .iter()
            .map(Draft::from_identity)
            .collect();
        view.error.clear();
        view.session.editing = None;
        view.unapplied = false;
    }
    let mut changed = false;
    let mut typed = false;
    egui::CollapsingHeader::new("Identities (highest privilege first)")
        .id_salt("authz_identities")
        .default_open(true)
        .show(ui, |ui| {
            let count = view.drafts.len();
            let (mut up, mut remove, mut edit) = (None, None, None);
            egui::ScrollArea::vertical()
                .id_salt("authz_identity_list")
                .max_height(150.0)
                .show(ui, |ui| {
                    for (i, d) in view.drafts.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            let field =
                                |ui: &mut Ui, text: &mut String, hint: &'static str, w: f32| {
                                    ui.add(
                                        egui::TextEdit::singleline(text)
                                            .hint_text(hint)
                                            .desired_width(w),
                                    )
                                    .changed()
                                };
                            typed |= field(ui, &mut d.name, "Name", 110.0);
                            typed |= field(ui, &mut d.cookies, "Cookie header value", 260.0);
                            typed |= ui
                                .add(
                                    egui::TextEdit::multiline(&mut d.headers)
                                        .hint_text("Header: value")
                                        .desired_rows(1)
                                        .desired_width(260.0),
                                )
                                .changed();
                            typed |= field(ui, &mut d.remove, "Headers to remove", 160.0);
                            if ui.button(authz_session_ui::BUTTON).clicked() {
                                edit = Some(i);
                            }
                            if ui.add_enabled(i > 0, egui::Button::new("Up")).clicked() {
                                up = Some(i);
                            }
                            if ui.button("Remove").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                });
            if edit.is_some() {
                view.session.editing = edit;
            }
            if up.is_some() || remove.is_some() {
                view.session.editing = None;
            }
            if let Some(i) = up {
                view.drafts.swap(i - 1, i);
                changed = true;
            }
            if let Some(i) = remove {
                view.drafts.remove(i);
                changed = true;
            }
            if ui
                .add_enabled(
                    count < authz::MAX_IDENTITIES,
                    egui::Button::new("Add identity"),
                )
                .clicked()
            {
                view.drafts.push(Draft {
                    name: (1..)
                        .map(|n| format!("user {n}"))
                        .find(|name| view.drafts.iter().all(|d| d.name != *name))
                        .unwrap_or_default(),
                    ..Draft::default()
                });
                changed = true;
            }
            if !view.error.is_empty() {
                ui.label(RichText::new(&view.error).size(12.0).color(theme::bad()));
            }
        });
    view.unapplied |= typed;
    if changed {
        apply(view, shared);
    }
}

/// Put the drafts in force once the typing has ended: half a cookie or name
/// is not used for traffic (#1873). Called at the start of each frame, so it
/// also counts when the page was left.
pub(crate) fn settle(view: &mut AuthzView, shared: &Arc<Shared>, ctx: &egui::Context) {
    if view.unapplied && (!ctx.text_edit_focused() || crate::widgets::typing_ends(ctx)) {
        // Changed elsewhere in the meantime: that wins.
        if view.seen == Some(authz::identities_revision(shared)) {
            apply(view, shared);
        }
        view.unapplied = false;
    }
    let done = !ctx.text_edit_focused() || crate::widgets::typing_ends(ctx);
    let now = authz::current(shared);
    view.refusal.settle(&now.refused_if, done, |rule| {
        authz::set_refused_if(shared, rule)
    });
    view.live.settle(&now.follow_if, done, |rule| {
        authz::set_follow_if(shared, rule)
    });
}

/// The open identity's login and rules.
fn session_dialog(view: &mut AuthzView, shared: &Arc<Shared>, ctx: &egui::Context) {
    let Some(index) = view.session.editing else {
        return;
    };
    let Some(draft) = view.drafts.get_mut(index) else {
        view.session.editing = None;
        return;
    };
    if authz_session_ui::show(
        &mut view.session,
        &draft.name,
        &mut draft.sign_in,
        &view.error,
        shared,
        ctx,
    ) {
        view.unapplied = true;
        ctx.request_repaint();
    }
}

/// Put the drafts in force, or say why not.
fn apply(view: &mut AuthzView, shared: &Arc<Shared>) {
    view.unapplied = false;
    let json = serde_json::Value::Array(view.drafts.iter().map(Draft::to_json).collect());
    let set = authz::parse_identities(&json).and_then(|list| authz::set_identities(shared, list));
    match set {
        Ok(()) => {
            view.error.clear();
            // The drafts are what was just set: do not reread them over
            // what is being typed.
            view.seen = Some(authz::identities_revision(shared));
        }
        Err(e) => view.error = format!("Not applied: {e}"),
    }
}

fn run_bar(view: &mut AuthzView, shared: &Arc<Shared>, ui: &mut Ui) {
    let progress = authz::progress(shared);
    let clear_id = egui::Id::unique("confirm_clear_authz");
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut view.branch)
                .hint_text("URL prefix, e.g. https://host/api/")
                .desired_width(260.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut view.items)
                .hint_text("or history items: 3, 5-9")
                .desired_width(160.0),
        );
        let given = !view.branch.trim().is_empty() || !view.items.trim().is_empty();
        if ui
            .add_enabled(given && !progress.running, egui::Button::new("Run"))
            .clicked()
        {
            let entries = if view.items.trim().is_empty() {
                authz::branch_items(shared, &view.branch)
            } else {
                match parse_ids(&view.items) {
                    Some(ids) => authz::history_items(shared, &ids),
                    None => {
                        feedback::toast(
                            feedback::Level::Warn,
                            "History items are numbers and ranges: 3, 5-9",
                        );
                        return;
                    }
                }
            };
            report(entries.and_then(|list| authz::start(shared, list, options(shared))));
        }
        if progress.running {
            if ui.button("Stop").clicked() {
                authz::cancel(shared);
            }
            ui.label(format!("{} of {}", progress.done, progress.total));
        }
        egui::ComboBox::from_id_salt("authz_filter")
            .selected_text(filter_label(view.filter))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut view.filter, None, filter_label(None));
                for v in Verdict::ALL {
                    ui.selectable_value(&mut view.filter, Some(v), filter_label(Some(v)));
                }
            });
        ui.menu_button(EXPORT_LABEL, |ui| {
            for (label, name, format) in EXPORTS {
                if ui.button(label).clicked() {
                    export(view.filter, shared, name, format);
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text("The rows listed below, without messages and credentials");
        if ui.button("Clear results").clicked() {
            crate::confirm::open(ui.ctx(), clear_id);
        }
    });
    if crate::confirm::show(ui.ctx(), clear_id, || {
        crate::confirm::Confirm::remove(
            "Clear results",
            authz::current(shared).rows.len(),
            "result",
            "results",
        )
    }) {
        authz::clear_results(shared);
        view.sel = None;
    }
}

/// Ask where to save the rows the table lists.
fn export(filter: Option<Verdict>, shared: &Shared, name: &str, format: authz::Format) {
    let section = authz::current(shared);
    let listed = |r: &Row| shows(filter, r);
    if !section.rows.iter().any(|r| listed(r)) {
        feedback::toast(feedback::Level::Info, "There are no rows to export");
        return;
    }
    let text = authz::export(&section, format, &listed);
    crate::save_as::ask(vec![(name.to_string(), text.into_bytes())]);
}

/// Whether the table lists `row` with this filter.
fn shows(filter: Option<Verdict>, row: &Row) -> bool {
    filter.is_none_or(|v| row.cells.iter().any(|c| c.verdict == v))
}

fn filter_label(filter: Option<Verdict>) -> &'static str {
    match filter {
        None => "All verdicts",
        Some(Verdict::Same) => "Same (bypassed)",
        Some(Verdict::Different) => "Different (unclear)",
        Some(Verdict::Refused) => "Refused (enforced)",
        Some(Verdict::Skipped) => "Not sent",
        Some(Verdict::Failed) => "Error",
    }
}

fn build(section: &ProjectAuthz, filter: Option<Verdict>) -> Matrix {
    let mut columns = vec![
        table::Column::right("#", 50.0),
        table::Column::new("Method", 60.0),
        table::Column::new("URL", 380.0),
        table::Column::new("Original", 70.0),
    ];
    let names: Vec<&str> = section.identities.iter().map(|i| i.name.as_str()).collect();
    columns.extend(names.iter().map(|n| table::Column::new(*n, 100.0)));
    columns.push(table::Column::new(NONE_LABEL, 100.0));
    columns.push(table::Column::new("Lowest with access", 130.0));
    let rows = section
        .rows
        .iter()
        .filter(|r| shows(filter, r))
        .map(|r| {
            let original = r.original.id;
            let plain = |text: String| ViewCell {
                text,
                verdict: None,
                evidence: original,
            };
            let mut cells = vec![
                plain(r.history_id.to_string()),
                plain(r.method.clone()),
                plain(r.url.clone()),
                plain(r.original_status.to_string()),
            ];
            let asked = names.iter().map(|n| Some(*n)).chain([None]);
            for name in asked {
                let found = r.cells.iter().find(|c| match name {
                    Some(name) => !c.anonymous && c.identity == name,
                    None => c.anonymous,
                });
                cells.push(match found {
                    Some(c) => ViewCell {
                        text: if c.status == 0 {
                            c.verdict.label().to_string()
                        } else {
                            format!("{} {}", c.status, c.verdict.label())
                        },
                        verdict: Some(c.verdict),
                        evidence: c.exchange.as_ref().map_or(original, |e| e.id),
                    },
                    None => plain(String::new()),
                });
            }
            cells.push(plain(r.lowest().unwrap_or("").to_string()));
            ViewRow { cells }
        })
        .collect();
    Matrix {
        columns,
        rows,
        total: section.rows.len(),
    }
}

fn verdict_colour(v: Verdict) -> Option<egui::Color32> {
    match v {
        Verdict::Same => Some(theme::bad()),
        Verdict::Different | Verdict::Failed => Some(theme::warn()),
        Verdict::Refused => Some(theme::good()),
        Verdict::Skipped => None,
    }
}

fn matrix<P: Copy>(
    view: &mut AuthzView,
    shared: &Arc<Shared>,
    issue_menu: IssueMenu<'_, P>,
    ui: &mut Ui,
) -> Option<Command<P>> {
    let key = (authz::revision(shared), view.filter);
    if !view.matrix.is_current(&key) {
        let built = build(&authz::current(shared), view.filter);
        view.matrix.put(&key, built);
    }
    let matrix = view.matrix.rows().clone();
    if matrix.total == 0 {
        ui.label(
            RichText::new(
                "No results yet. Add identities, then run a URL prefix or history items, \
                 or switch on replaying. Only in-scope requests are sent.",
            )
            .size(12.0)
            .color(theme::ink_faint()),
        );
        return None;
    }
    let count = format!(
        "{} of {} {}",
        matrix.rows.len(),
        matrix.total,
        if matrix.total == 1 {
            "request"
        } else {
            "requests"
        }
    );
    ui.label(RichText::new(count).size(12.0).color(theme::ink_faint()));
    let mut act = None;
    let selected = view.sel;
    let mut state = view.table.clone();
    let widths = state.view();
    let body = (ui.available_height() * 0.45).max(80.0);
    table::table_body(
        ui,
        "authz_matrix",
        &matrix.columns,
        &matrix.rows,
        &mut state,
        ROW_HEIGHT,
        body,
        &mut |row, ui| {
            let line = ui.max_rect();
            if selected.is_some_and(|id| row.cells.iter().skip(3).any(|c| c.evidence == id)) {
                ui.painter().rect_filled(line, 0.0, theme::selection_bg());
            }
            for (i, cell) in row.cells.iter().enumerate() {
                if !widths.is_visible(i) {
                    continue;
                }
                let width = widths.width_of(&matrix.columns, i);
                let at = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(width, ROW_HEIGHT));
                let colour = cell.verdict.and_then(verdict_colour);
                table::cell_w(
                    ui,
                    &matrix.columns[i],
                    width,
                    cell.text.clone(),
                    colour,
                    ROW_HEIGHT,
                );
                ui.add_space(table::DIVIDER);
                let click = ui.interact(
                    at,
                    egui::Id::unique(("authz_cell", row.cells[0].evidence, i)),
                    egui::Sense::click(),
                );
                if click.clicked() || click.secondary_clicked() {
                    act = Some(Act::Select(cell.evidence));
                }
                click.context_menu(|ui| {
                    if ui.button("Send to Repeater").clicked() {
                        act = Some(Act::Repeater(cell.evidence));
                        ui.close();
                    }
                    if let Some(pick) = issue_menu(ui) {
                        act = Some(Act::Issue(cell.evidence, pick));
                    }
                    table::copy_menu(ui);
                });
            }
        },
    );
    view.table = state;
    if let Some(Act::Select(id)) = act {
        view.sel = Some(id);
    }
    let picked = messages(view, shared, issue_menu, ui);
    match picked.or(act)? {
        Act::Select(_) => None,
        Act::Repeater(id) => {
            let (row, exchange) = find(shared, id)?;
            Some(Command::Repeater(Box::new(entry_of(&row, &exchange))))
        }
        Act::Issue(id, pick) => issue_command(shared, id, pick),
    }
}

fn find(shared: &Shared, evidence: u64) -> Option<(Arc<Row>, Exchange)> {
    authz::current(shared)
        .rows
        .iter()
        .find_map(|r| r.exchange(evidence).map(|e| (r.clone(), e.clone())))
}

/// The request and response of the selected cell, with the row actions.
fn messages<P: Copy>(
    view: &mut AuthzView,
    shared: &Arc<Shared>,
    issue_menu: IssueMenu<'_, P>,
    ui: &mut Ui,
) -> Option<Act<P>> {
    let sel = view.sel?;
    if view.shown.as_ref().is_none_or(|s| s.evidence != sel) {
        view.shown = find(shared, sel).map(|(row, exchange)| Shown {
            evidence: sel,
            row,
            exchange,
        });
    }
    let shown = view.shown.as_ref()?;
    let mut act = None;
    let who = shown
        .row
        .cells
        .iter()
        .find(|c| c.exchange.as_ref().is_some_and(|e| e.id == sel));
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        let name = who.map_or("Original", |c| c.identity.as_str());
        ui.label(RichText::new(name).strong().size(12.5));
        for note in [who.map(|c| c.note.as_str()), Some(shown.row.note.as_str())]
            .into_iter()
            .flatten()
            .filter(|n| !n.is_empty())
        {
            ui.label(RichText::new(note).size(12.0).color(theme::ink_dim()));
        }
        if ui.button("Send to Repeater").clicked() {
            act = Some(Act::Repeater(sel));
        }
        if let Some(pick) = issue_menu(ui) {
            act = Some(Act::Issue(sel, pick));
        }
    });
    let height = ui.available_height().max(120.0);
    let exchange = &shown.exchange;
    view.req_pane.stable = Some((sel as usize * 2, exchange.request.len()));
    view.resp_pane.stable = Some((sel as usize * 2 + 1, exchange.response.len()));
    ui.columns(2, |cols| {
        msgpane::message_pane(
            &mut cols[0],
            "authz_request",
            "Request",
            Some(&exchange.request),
            &mut view.req_pane,
            false,
            height,
        );
        msgpane::message_pane(
            &mut cols[1],
            "authz_response",
            "Response",
            (!exchange.response.is_empty()).then_some(&exchange.response[..]),
            &mut view.resp_pane,
            true,
            height,
        );
    });
    act
}

fn entry_of(row: &Row, exchange: &Exchange) -> HistEntry {
    HistEntry {
        method: row.method.clone(),
        host: row.host.clone(),
        port: row.port,
        https: row.https,
        req_raw: exchange.request.to_vec().into(),
        resp_raw: (!exchange.response.is_empty()).then(|| exchange.response.to_vec().into()),
        ..Default::default()
    }
}

/// The manual issue on the original and the replay, credentials hidden: an
/// issue's evidence ends up in reports.
fn issue_command<P>(shared: &Shared, evidence: u64, pick: P) -> Option<Command<P>> {
    let (row, exchange) = find(shared, evidence)?;
    let mut chosen = vec![&row.original];
    if exchange.id != row.original.id {
        chosen.push(&exchange);
    }
    let messages = chosen
        .iter()
        .map(|e| {
            (
                row.redacted(&e.request),
                (!e.response.is_empty()).then(|| row.redacted(&e.response)),
            )
        })
        .collect();
    Some(Command::Issue {
        pick,
        entry: Box::new(entry_of(&row, &exchange)),
        messages,
    })
}
