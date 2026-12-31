// Additional Burp-parity tools: scope, upstream routing, Sequencer,
// Comparer, session rules/macros, WebSocket history, cross-tool search,
// local Collaborator, project persistence, and the extension blocker.

use crate::dialog::WindowExt as _;
use crate::widgets::{RowAct, RowMenu, settled, typed};
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::net;
use crate::theme;
use crate::upstream::UpstreamKind;

pub(crate) fn hint(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).size(12.0).color(theme::ink_faint()))
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

// ================= Target scope =================

pub fn scope_editor(app: &mut App, ui: &mut Ui) {
    // No heading here: the Target > Scope tab and the Settings page already
    // name it (the label used to repeat under the tab of the same name).
    // Burp's checkbox (live build 52685): the advanced rules decide when it
    // is ticked; each list keeps its rules while the other is in use.
    let was_advanced = app.shared.scope.lock().advanced_mode();
    let mut advanced = was_advanced;
    ui.checkbox(&mut advanced, "Use advanced scope control");
    if advanced != was_advanced {
        let mut scope = app.shared.scope.lock();
        // The mode may have changed since the read above (an extension):
        // then this click is dropped, as the rule editors drop a stale edit.
        if scope.advanced_mode() != was_advanced {
            return;
        }
        *scope = net::ScopeRules::with_advanced(
            scope.rules().to_vec(),
            scope.advanced_rules().to_vec(),
            advanced,
        );
        drop(scope);
        webprobe_core::ext_host::scope_changed(&app.shared);
        return;
    }
    if advanced {
        advanced_scope_editor(app, ui);
    } else {
        simple_scope_editor(app, ui);
    }
    ui.add_space(12.0);
    out_of_scope_handling(app, ui);
}

/// Burp's "Out-of-scope request handling" (#831), off by default.
fn out_of_scope_handling(app: &mut App, ui: &mut Ui) {
    ui.label(
        RichText::new("Out-of-scope request handling")
            .strong()
            .size(13.5),
    );
    let before = net::out_of_scope_requests(&app.shared);
    let mut s = before.clone();
    ui.checkbox(&mut s.drop_all, "Drop all out-of-scope requests")
        .on_hover_text(
            "Nothing is sent for a request outside the scope below: not from the Proxy, \
         Repeater, Intruder, Scanner, Sequencer or an extension's HTTP calls. \
         The browser's connection is closed and the event log says why.",
        );
    ui.add_enabled_ui(s.drop_all, |ui| {
        ui.radio_value(&mut s.scope, net::OutOfScopeScope::Suite, "Use suite scope [defined above]");
        ui.radio_value(&mut s.scope, net::OutOfScopeScope::Custom, "Use custom scope");
        if s.scope == net::OutOfScopeScope::Custom {
            let includes = s.custom.iter().filter(|r| r.include).count()
                + s.custom.advanced_rules().iter().filter(|r| r.include).count();
            let excludes = s.custom.len() + s.custom.advanced_rules().len() - includes;
            ui.label(
                RichText::new(webprobe_core::util::plurals(format!(
                    "{includes} include and {excludes} exclude rule(s), from a project options file \
                     (connections.out_of_scope_requests). With no include rule, every request is dropped."
                )))
                .size(12.0)
                .color(theme::ink_dim()),
            );
        }
    });
    ui.label(
        RichText::new("Sockets that an extension opens itself are not covered.")
            .size(12.0)
            .color(theme::ink_hint()),
    );
    if s.drop_all != before.drop_all || s.scope != before.scope {
        net::set_out_of_scope_requests(&app.shared, s);
    }
}

/// #953: Paste URL waits this long (seconds) for the clipboard's text;
/// after that the request lapses, so a later paste is not taken for it.
const PASTE_WAIT: f64 = 2.0;

/// What an import did, as the toast says it.
pub(crate) fn import_message(
    out: net::UrlListImport,
    include: bool,
    from: &str,
) -> (crate::feedback::Level, String) {
    use crate::feedback::Level;
    let side = if include { "include" } else { "exclude" };
    let bad = if out.bad > 0 {
        webprobe_core::util::plurals(format!(
            "; {} line(s) skipped (not a URL that a scope can hold)",
            out.bad
        ))
    } else {
        String::new()
    };
    let present = if out.present > 0 {
        format!("; {} already in the table", out.present)
    } else {
        String::new()
    };
    match (out.added, out.present) {
        (0, 0) => (Level::Warn, format!("No URL in the {from}{bad}")),
        (0, n) => (
            Level::Info,
            webprobe_core::util::plurals(format!(
                "All {n} URL(s) in the {from} are already in the table{bad}"
            )),
        ),
        (n, _) => (
            if out.bad > 0 {
                Level::Warn
            } else {
                Level::Success
            },
            webprobe_core::util::plurals(format!(
                "Added {n} {side} rule(s) from the {from}{present}{bad}"
            )),
        ),
    }
}

/// Paste URL and Load: add a URL list's rules to the list in use, simple or
/// advanced, in the shared scope at once
/// (not to this frame's copy, which a concurrent change could drop), then
/// say what happened.
pub(crate) fn import_url_list(
    shared: &net::Shared,
    text: &str,
    include: bool,
    from: &str,
) -> net::UrlListImport {
    let out = {
        let mut scope = shared.scope.lock();
        if scope.advanced_mode() {
            scope.import_url_list(text, include)
        } else {
            scope.import_prefix_list(text, include)
        }
    };
    if out.added > 0 {
        webprobe_core::ext_host::scope_changed(shared);
    }
    let (level, message) = import_message(out, include, from);
    crate::feedback::toast(level, message);
    out
}

/// The end of a Load: the file's text (read on a worker) imported, or why
/// it could not be read.
pub(crate) fn finish_load(
    shared: &net::Shared,
    read: std::io::Result<String>,
    include: bool,
    path: &str,
) -> Option<net::UrlListImport> {
    match read {
        Ok(text) => Some(import_url_list(shared, &text, include, "file")),
        Err(e) => {
            crate::feedback::toast(
                crate::feedback::Level::Error,
                format!("Could not read {path}: {e}"),
            );
            None
        }
    }
}

/// Edit: the rule as it was when the dialog opened, and the draft.
#[derive(Clone)]
struct ScopeEdit {
    index: usize,
    original: net::AdvancedScopeRule,
    draft: net::AdvancedScopeRule,
}

type LoadSlot = std::sync::Arc<std::sync::Mutex<Option<std::io::Result<String>>>>;

/// What the scope tables are doing across frames: the row picked in each
/// table, the rule open in Edit, a Paste URL waiting for the clipboard
/// (since when), and the Load window with a read in progress.
#[derive(Clone, Default)]
struct ScopeTablesUi {
    picked: [Option<usize>; 2],
    /// The simple rule that Add just made: its field takes the keyboard.
    fresh: Option<usize>,
    editing: Option<ScopeEdit>,
    paste: Option<(bool, f64)>,
    load_into: Option<bool>,
    load_path: String,
    loading: Option<(bool, String, LoadSlot)>,
}

/// Write an edited rule into the shared scope, only if the rule at
/// `index` is still the one the dialog opened with.
fn replace_rule(shared: &net::Shared, edit: &ScopeEdit) -> bool {
    let mut scope = shared.scope.lock();
    let mut rules = scope.advanced_rules().to_vec();
    if rules.get(edit.index) != Some(&edit.original) {
        return false;
    }
    rules[edit.index] = edit.draft.clone();
    *scope = net::ScopeRules::with_advanced(scope.rules().to_vec(), rules, scope.advanced_mode());
    drop(scope);
    webprobe_core::ext_host::scope_changed(shared);
    true
}

/// The clipboard text Paste URL asked for: the first paste event, taken out
/// of the frame's input so a focused text field does not get it too.
fn take_paste(ui: &Ui) -> Option<String> {
    ui.input_mut(|i| {
        let at = i
            .events
            .iter()
            .position(|e| matches!(e, egui::Event::Paste(_)))?;
        match i.events.remove(at) {
            egui::Event::Paste(text) => Some(text),
            _ => None,
        }
    })
}

/// A Paste URL or a Load that has its text: imported into the shared scope,
/// before the frame takes its copy of the rules.
fn scope_imports(ui: &Ui, shared: &net::Shared, st: &mut ScopeTablesUi) {
    if let Some((include, since)) = st.paste {
        if let Some(text) = take_paste(ui) {
            st.paste = None;
            import_url_list(shared, &text, include, "clipboard");
        } else if ui.input(|i| i.time) - since > PASTE_WAIT {
            st.paste = None;
            crate::feedback::toast(
                crate::feedback::Level::Warn,
                "The clipboard gave no text to paste",
            );
        } else {
            ui.ctx().request_repaint();
        }
    }
    let read = st
        .loading
        .as_ref()
        .and_then(|(_, _, slot)| slot.lock().ok().and_then(|mut g| g.take()));
    if let Some(read) = read
        && let Some((include, path, _)) = st.loading.take()
    {
        if finish_load(shared, read, include, &path).is_some() {
            st.load_into = None;
        }
    } else if st.loading.is_some() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }
}

/// Paste URL and Load, for the table with this `include`.
fn scope_import_buttons(ui: &mut Ui, st: &mut ScopeTablesUi, include: bool) {
    if ui
        .button("Paste URL")
        .on_hover_text("Add a rule for each URL on the clipboard")
        .clicked()
    {
        st.paste = Some((include, ui.input(|i| i.time)));
        ui.ctx()
            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
    }
    if ui
        .button("Load ...")
        .on_hover_text("Add a rule for each URL in a file, one per line")
        .clicked()
    {
        st.load_into = Some(include);
    }
}

fn scope_table_title(ui: &mut Ui, include: bool) {
    let title = if include {
        "Include in scope"
    } else {
        "Exclude from scope"
    };
    ui.label(RichText::new(title).strong().size(13.0));
}

/// The rule tables of "Use advanced scope control": Burp's "Include in
/// scope" and "Exclude from scope", each with Enabled, Protocol, Host / IP
/// range, Port and File, and Add / Edit / Remove / Paste URL / Load (#953).
fn advanced_scope_editor(app: &mut App, ui: &mut Ui) {
    let state_id = egui::Id::unique("scope_adv_tables");
    let mut st: ScopeTablesUi = ui.data(|d| d.get_temp(state_id)).unwrap_or_default();
    scope_imports(ui, &app.shared, &mut st);
    let saved = app.shared.scope.lock().advanced_rules().to_vec();
    let mut rules = saved.clone();
    for include in [true, false] {
        scope_table(ui, &mut rules, &mut st, include);
        ui.add_space(8.0);
    }
    scope_rule_dialog(ui.ctx(), &app.shared, &mut st);
    scope_load_window(ui.ctx(), &mut st);
    ui.data_mut(|d| d.insert_temp(state_id, st));
    // An invalid expression never matches: say so, or the rule silently
    // selects nothing.
    for (i, rule) in rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        for (name, text) in [
            ("host", &rule.host),
            ("port", &rule.port),
            ("file", &rule.file),
        ] {
            if let Err(e) = regex::Regex::new(text) {
                ui.colored_label(
                    theme::accent(),
                    format!(
                        "{} rule {}: invalid {name} expression, {} ({e})",
                        if rule.include { "Include" } else { "Exclude" },
                        rules[..i]
                            .iter()
                            .filter(|r| r.include == rule.include)
                            .count()
                            + 1,
                        if rule.include {
                            "never matches"
                        } else {
                            "matches everything"
                        }
                    ),
                );
            }
        }
    }
    // Recompile only on an actual edit: this runs every frame.
    if rules != saved {
        // The edit was made on `saved`. A rule added meanwhile (an
        // extension, "Add to scope") must not be overwritten: the edit is
        // then dropped and made again on the next frame's copy.
        let mut scope = app.shared.scope.lock();
        if scope.advanced_rules() != saved.as_slice() || !scope.advanced_mode() {
            return;
        }
        *scope = net::ScopeRules::with_advanced(scope.rules().to_vec(), rules, true);
        drop(scope);
        webprobe_core::ext_host::scope_changed(&app.shared);
    }
    hint(
        ui,
        "Every filled part of a rule must match; an empty part matches anything. Host, port and file are regular expressions searched without regard to case; a host may also be an IPv4 range (10.0.0.5, 10.0.0-3.1, 10.0.0.0/24), which selects IP-address hosts only. File is the path with its query string. With no enabled include rule nothing is in scope, as in Burp. A matching exclude rule always wins.",
    );
}

/// One of the two scope tables: the rules with this `include`, edited in
/// place, and the table's buttons.
fn scope_table(
    ui: &mut Ui,
    rules: &mut Vec<net::AdvancedScopeRule>,
    st: &mut ScopeTablesUi,
    include: bool,
) {
    let side = usize::from(!include);
    let rows: Vec<usize> = (0..rules.len())
        .filter(|&i| rules[i].include == include)
        .collect();
    if st.picked[side].is_some_and(|p| !rows.contains(&p)) {
        st.picked[side] = None;
    }
    scope_table_title(ui, include);
    let mut remove = None;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(90.0);
            if ui.button("Add").clicked() {
                rules.push(net::AdvancedScopeRule {
                    enabled: true,
                    include,
                    ..Default::default()
                });
                st.picked[side] = Some(rules.len() - 1);
            }
            let picked = st.picked[side];
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Edit"))
                .clicked()
                && let Some(i) = picked
            {
                st.editing = Some(ScopeEdit {
                    index: i,
                    original: rules[i].clone(),
                    draft: rules[i].clone(),
                });
            }
            if ui
                .add_enabled(picked.is_some(), egui::Button::new("Remove"))
                .clicked()
            {
                remove = picked;
            }
            scope_import_buttons(ui, st, include);
        });
        let field = |ui: &mut Ui, text: &mut String, width: f32, hint: &str| {
            ui.add(
                egui::TextEdit::singleline(text)
                    .desired_width(width)
                    .min_size(egui::vec2(width, 0.0))
                    .hint_text(hint)
                    .font(egui::TextStyle::Monospace),
            );
        };
        let mut menu = RowMenu::new(("scope_adv", include));
        egui::Grid::new(("scope_adv_grid", include))
            .striped(crate::ui_prefs::striped())
            .num_columns(6)
            .show(ui, |ui| {
                for head in ["", "Enabled", "Protocol", "Host / IP range", "Port", "File"] {
                    ui.label(RichText::new(head).size(12.0).color(theme::ink_faint()));
                }
                ui.end_row();
                for &i in &rows {
                    if ui.radio(st.picked[side] == Some(i), "").clicked() {
                        st.picked[side] = Some(i);
                    }
                    let rule = &mut rules[i];
                    ui.checkbox(&mut rule.enabled, "");
                    egui::ComboBox::from_id_salt(("scope_adv_protocol", i))
                        .selected_text(rule.protocol.label())
                        .width(70.0)
                        .show_ui(ui, |ui| {
                            for p in net::ScopeProtocol::ALL {
                                ui.selectable_value(&mut rule.protocol, p, p.label());
                            }
                        });
                    field(ui, &mut rule.host, 170.0, "regex or 10.0.0.0/24");
                    field(ui, &mut rule.port, 60.0, "regex");
                    field(ui, &mut rule.file, 150.0, "regex");
                    menu.row(ui, i, || {
                        [rule.protocol.label(), &rule.host, &rule.port, &rule.file].join("\t")
                    });
                    ui.end_row();
                }
                if rows.is_empty() {
                    ui.label("");
                    ui.label(
                        RichText::new("No rules")
                            .size(12.0)
                            .color(theme::ink_faint()),
                    );
                    ui.end_row();
                }
            });
        if let Some(chosen) = menu.show(ui, rules.len(), RowAct::SWITCHED) {
            chosen.apply(rules, |r| r.enabled = !r.enabled);
            if chosen.act != RowAct::Toggle {
                st.picked = [None, None];
                st.editing = None;
            }
        }
    });
    if let Some(i) = remove {
        rules.remove(i);
        st.picked = [None, None];
        st.editing = None;
    }
}

/// Edit: the picked rule in a window, its side (include or exclude)
/// included; OK writes it to the shared scope if the rule has not changed
/// since the dialog opened.
fn scope_rule_dialog(ctx: &egui::Context, shared: &net::Shared, st: &mut ScopeTablesUi) {
    let Some(mut edit) = st.editing.take() else {
        return;
    };
    let mut open = true;
    let mut done = None;
    crate::dialog::window("Edit scope rule")
        .id(egui::Id::unique("scope_adv_edit"))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            let rule = &mut edit.draft;
            egui::Grid::new("scope_adv_edit_grid")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label("Enabled");
                    ui.checkbox(&mut rule.enabled, "");
                    ui.end_row();
                    ui.label("Table");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut rule.include, true, "Include in scope");
                        ui.radio_value(&mut rule.include, false, "Exclude from scope");
                    });
                    ui.end_row();
                    ui.label("Protocol");
                    egui::ComboBox::from_id_salt("scope_adv_edit_protocol")
                        .selected_text(rule.protocol.label())
                        .show_ui(ui, |ui| {
                            for p in net::ScopeProtocol::ALL {
                                ui.selectable_value(&mut rule.protocol, p, p.label());
                            }
                        });
                    ui.end_row();
                    for (label, text) in [
                        ("Host or IP range", &mut rule.host),
                        ("Port", &mut rule.port),
                        ("File", &mut rule.file),
                    ] {
                        ui.label(label);
                        ui.add(egui::TextEdit::singleline(text).desired_width(260.0));
                        ui.end_row();
                    }
                });
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
    match done {
        Some(true) if !replace_rule(shared, &edit) => {
            crate::feedback::toast(
                crate::feedback::Level::Warn,
                "The rule changed while it was open; the edit was not saved",
            );
        }
        Some(_) => {}
        None if open => st.editing = Some(edit),
        None => {}
    }
}

/// Load: a file of URLs, one per line, into the table it was opened from.
/// The file is read on a worker; Cancel stops waiting for it.
fn scope_load_window(ctx: &egui::Context, st: &mut ScopeTablesUi) {
    let Some(include) = st.load_into else {
        return;
    };
    let mut open = true;
    let mut close = false;
    crate::dialog::window(if include {
        "Load include URLs"
    } else {
        "Load exclude URLs"
    })
    .id(egui::Id::unique("scope_adv_load"))
    .resizable(false)
    .show_dialog(ctx, &mut open, |ui| {
        ui.label("A text file with one URL per line. Lines starting with # are skipped.");
        ui.add_enabled(
            st.loading.is_none(),
            egui::TextEdit::singleline(&mut st.load_path)
                .desired_width(360.0)
                .hint_text("/path/to/scope.txt")
                .font(egui::TextStyle::Monospace),
        );
        ui.horizontal(|ui| {
            let path = st.load_path.trim().to_string();
            if st.loading.is_some() {
                ui.spinner();
                ui.label("Reading ...");
            } else if ui
                .add_enabled(!path.is_empty(), egui::Button::new("Load"))
                .clicked()
            {
                let slot = LoadSlot::default();
                let (out, at) = (slot.clone(), path.clone());
                webprobe_core::util::spawn_contained("scope-load", move || {
                    let r = net::read_url_list(std::path::Path::new(&at));
                    if let Ok(mut g) = out.lock() {
                        *g = Some(r);
                    }
                });
                st.loading = Some((include, path, slot));
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
    });
    if close || !open {
        st.load_into = None;
        st.loading = None;
    }
}

/// The prefix of a rule that is kept as an expression made from it, and
/// whether it includes subdomains (Burp's "Include subdomains").
fn prefix_of(rule: &net::ScopeRule) -> Option<(String, bool)> {
    (rule.is_regex)
        .then(|| webprobe_core::burp_config::burp_prefix_of(rule))
        .flatten()
}

/// Make `rule` one for `prefix`, with the subdomains of its host or not.
fn set_prefix(rule: &mut net::ScopeRule, prefix: &str, subdomains: bool) {
    if subdomains {
        rule.pattern = webprobe_core::burp_config::prefix_pattern(prefix, true);
        rule.is_regex = true;
    } else {
        let made = net::ScopeRule::for_prefix(prefix, rule.include);
        (rule.pattern, rule.is_regex) = (made.pattern, made.is_regex);
    }
}

/// The rules as they go into force. A host typed as a prefix is that host:
/// as plain text it would be in the names of others too. A rule that was
/// there before, and was not edited, stays as it is.
fn hosts_as_prefixes(
    mut rules: Vec<net::ScopeRule>,
    before: &[net::ScopeRule],
) -> Vec<net::ScopeRule> {
    for rule in &mut rules {
        let was = |b: &net::ScopeRule| b.pattern == rule.pattern && !b.is_regex;
        if rule.is_regex || rule.pattern.contains("://") || before.iter().any(was) {
            continue;
        }
        if let Some(made) = net::ScopeRule::typed_prefix(&rule.pattern, rule.include) {
            (rule.pattern, rule.is_regex) = (made.pattern, made.is_regex);
        }
    }
    rules
}

/// The pattern of a rule, and its "Include subdomains" and "regex" switches.
/// The field of a `fresh` rule takes the keyboard.
fn scope_pattern_row(ui: &mut Ui, rule: &mut net::ScopeRule, fresh: bool) {
    const PREFIX_WIDTH: f32 = 320.0;
    let field = |ui: &mut Ui, text: &mut String| {
        let typed = ui.add(
            egui::TextEdit::singleline(text)
                .desired_width(PREFIX_WIDTH)
                // A grid hands on the width of the last frame, which was
                // that of "No rules" before the first rule.
                .min_size(egui::vec2(PREFIX_WIDTH, 0.0))
                .hint_text("https://example.com/path")
                .font(egui::TextStyle::Monospace),
        );
        if fresh {
            typed.request_focus();
        }
        typed.changed()
    };
    // The prefix is shown, not the expression it is kept as.
    match prefix_of(rule) {
        Some((mut prefix, mut subdomains)) => {
            let typed = field(ui, &mut prefix);
            let switched = ui.checkbox(&mut subdomains, "Include subdomains").changed();
            if typed || switched {
                set_prefix(rule, &prefix, subdomains);
            }
            ui.label("");
        }
        None => {
            field(ui, &mut rule.pattern);
            let of_prefix = !rule.is_regex && !rule.pattern.trim().is_empty();
            let mut subdomains = false;
            let switch = egui::Checkbox::new(&mut subdomains, "Include subdomains");
            if ui.add_enabled(of_prefix, switch).changed() {
                let prefix = rule.pattern.trim().to_string();
                set_prefix(rule, &prefix, true);
            }
            let ink = match rule.is_regex {
                true => theme::accent(),
                false => theme::ink_faint(),
            };
            let label = RichText::new("regex").size(12.0).color(ink);
            if ui.selectable_label(rule.is_regex, label).clicked() {
                rule.is_regex = !rule.is_regex;
            }
        }
    }
}

/// One table of the simple scope: the rules with this `include`, edited in
/// place, and the table's buttons.
fn simple_scope_table(
    ui: &mut Ui,
    rules: &mut Vec<net::ScopeRule>,
    st: &mut ScopeTablesUi,
    include: bool,
) {
    let rows: Vec<usize> = (0..rules.len())
        .filter(|&i| rules[i].include == include)
        .collect();
    scope_table_title(ui, include);
    let fresh = st.fresh.take_if(|i| rows.contains(i));
    let mut remove = None;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(90.0);
            if ui.button("Add").clicked() {
                let mut rule = net::ScopeRule::include("", false);
                rule.include = include;
                rules.push(rule);
                st.fresh = Some(rules.len() - 1);
            }
            scope_import_buttons(ui, st, include);
        });
        let mut menu = RowMenu::new(("scope", include));
        egui::Grid::new(("scope_grid", include))
            .striped(crate::ui_prefs::striped())
            .num_columns(5)
            .show(ui, |ui| {
                for head in ["Enabled", "Prefix", "", "", ""] {
                    ui.label(RichText::new(head).size(12.0).color(theme::ink_faint()));
                }
                ui.end_row();
                for &i in &rows {
                    let rule = &mut rules[i];
                    ui.checkbox(&mut rule.enabled, "");
                    scope_pattern_row(ui, rule, fresh == Some(i));
                    if ui.button("x").on_hover_text("Remove").clicked() {
                        remove = Some(i);
                    }
                    menu.row(ui, i, || {
                        prefix_of(rule).map_or_else(|| rule.pattern.clone(), |(prefix, _)| prefix)
                    });
                    ui.end_row();
                }
                if rows.is_empty() {
                    ui.label("");
                    ui.label(
                        RichText::new("No rules")
                            .size(12.0)
                            .color(theme::ink_faint()),
                    );
                    ui.end_row();
                }
            });
        if let Some(chosen) = menu.show(ui, rules.len(), RowAct::SWITCHED) {
            chosen.apply(rules, |r| r.enabled = !r.enabled);
        }
    });
    if let Some(i) = remove {
        rules.remove(i);
    }
    // A blank rule selects nothing and an invalid regex never matches: say
    // so, or the rule silently does nothing.
    let side = if include { "Include" } else { "Exclude" };
    let shown = rules.iter().filter(|r| r.include == include);
    for (i, rule) in shown.enumerate().filter(|(_, r)| r.enabled) {
        let blank = |text: &str| text.trim().is_empty();
        if blank(&rule.pattern) || prefix_of(rule).is_some_and(|(p, _)| blank(&p)) {
            hint(
                ui,
                &format!("{side} rule {}: empty prefix, ignored.", i + 1),
            );
        } else if rule.is_regex
            && let Err(e) = regex::Regex::new(&rule.pattern)
        {
            ui.colored_label(
                theme::accent(),
                format!("{side} rule {}: invalid regex, never matches ({e})", i + 1),
            );
        }
    }
}

/// Burp's scope without the advanced control: "Include in scope" and
/// "Exclude from scope", each a list of URL prefixes with Add, Paste URL
/// and Load.
fn simple_scope_editor(app: &mut App, ui: &mut Ui) {
    let state_id = egui::Id::unique("scope_simple_tables");
    let mut st: ScopeTablesUi = ui.data(|d| d.get_temp(state_id)).unwrap_or_default();
    scope_imports(ui, &app.shared, &mut st);
    let saved = app.shared.scope.lock().rules().to_vec();
    let fields = |ui: &mut Ui, rules: &mut Vec<net::ScopeRule>| {
        for include in [true, false] {
            simple_scope_table(ui, rules, &mut st, include);
            ui.add_space(8.0);
        }
    };
    let (shared, from) = (app.shared.clone(), saved.clone());
    settled(ui, "scope_rules", &saved, fields, move |rules| {
        // As in the advanced editor: never onto a scope that changed
        // since this copy was taken.
        let mut scope = shared.scope.lock();
        if scope.rules() != from.as_slice() || scope.advanced_mode() {
            return;
        }
        let rules = hosts_as_prefixes(rules, &from);
        *scope = net::ScopeRules::with_advanced(rules, scope.advanced_rules().to_vec(), false);
        drop(scope);
        webprobe_core::ext_host::scope_changed(&shared);
    });
    scope_load_window(ui.ctx(), &mut st);
    ui.data_mut(|d| d.insert_temp(state_id, st));
    hint(
        ui,
        "With no include rule nothing is in scope, as in Burp. A matching exclude rule always wins. A host alone, as example.com, is that host on every port and with both protocols; http://host is that host on every port, http://host:3000 only on that one, and http://host/ only on the default port. An exclude rule without a port holds on every port.",
    );
}

// ================= Client TLS certificates =================

/// Burp's Settings > Network > TLS > "Client TLS certificates": the
/// certificate presented when a destination host asks for one.
pub fn client_certificates(app: &mut App, ui: &mut Ui) {
    ui.label(
        RichText::new("Client TLS certificates")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    ui.label(
        RichText::new("Presented when a matching host asks for a client certificate. The first matching entry is used. A saved project keeps the file paths, not the private key: the key is read from its file when the project opens.")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    let mut embed = app.shared.egress.embed_client_keys.load(Ordering::SeqCst);
    if ui
        .checkbox(
            &mut embed,
            "Store private keys in the project file (as a Burp project does)",
        )
        .changed()
    {
        app.shared
            .egress
            .embed_client_keys
            .store(embed, Ordering::SeqCst);
    }
    if embed {
        ui.label(
            RichText::new("Warning: the next save writes the private keys into the project file as cleartext. Project files are shared and attached to reports.")
                .size(12.0)
                .color(theme::accent()),
        );
    }
    let rules = app.shared.egress.client_certs.lock().clone();
    let mut remove = None;
    if !rules.is_empty() {
        let mut menu = RowMenu::new("client_certs");
        egui::Grid::new("client_certs")
            .num_columns(4)
            .striped(crate::ui_prefs::striped())
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                for h in ["Destination host", "Certificate", "SHA-256", ""] {
                    ui.label(RichText::new(h).size(12.0).color(theme::ink_faint()));
                }
                ui.end_row();
                for (i, r) in rules.iter().enumerate() {
                    let (name, fingerprint) = crate::tls::describe_certificate(&r.cert_pem)
                        .unwrap_or_else(|| ("(unreadable certificate)".into(), String::new()));
                    let text = format!("{}\t{name}\t{fingerprint}", r.host_pattern);
                    ui.label(&r.host_pattern);
                    ui.label(name);
                    ui.label(
                        RichText::new(fingerprint.chars().take(23).collect::<String>())
                            .monospace()
                            .size(11.5),
                    )
                    .on_hover_text(fingerprint);
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    menu.row(ui, i, || text);
                    ui.end_row();
                }
            });
        if let Some(chosen) = menu.show(ui, rules.len(), RowAct::PLAIN) {
            remove = Some(chosen.row);
        }
    }
    if let Some(i) = remove {
        let mut certs = app.shared.egress.client_certs.lock();
        if i < certs.len() {
            let removed = certs.remove(i);
            // #1022: the rule's keychain entry goes with it.
            if let Err(e) = removed.release_key_reference(&certs) {
                drop(certs);
                crate::tools::log_orphaned_key(
                    app,
                    &removed.host_pattern,
                    &removed.key_keychain,
                    e,
                );
            }
        }
    }
    let form_id = ui.scope_id().with("client_cert_form");
    let (mut host, mut cert_path, mut key_path, mut password): (String, String, String, String) =
        ui.data_mut(|d| d.get_temp(form_id).unwrap_or_default());
    // #690: the keychain choice is one checkbox above the form, feature
    // builds only; the state lives in its own temp slot.
    #[cfg(feature = "keychain")]
    let keychain_pick: bool = {
        let keychain_id = ui.scope_id().with("client_cert_keychain");
        let mut pick = ui.data_mut(|d| d.get_temp(keychain_id).unwrap_or(false));
        if ui
            .checkbox(
                &mut pick,
                "Keep private keys in the OS keychain (the project stores only a reference)",
            )
            .changed()
        {
            ui.data_mut(|d| d.insert_temp(keychain_id, pick));
        }
        pick
    };
    // #506 QA: the five controls are wider than the Settings dialog;
    // they wrap instead of pushing Add off the right edge.
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut host)
                .hint_text("host or *.example.com")
                .desired_width(170.0),
        );
        crate::file_chooser::path_field(ui, "client_cert_file", &mut cert_path, "certificate.pem or file.p12", 220.0, crate::file_chooser::Mode::Open);
        crate::file_chooser::path_field(ui, "client_cert_key", &mut key_path, "key.pem (blank: in the certificate file)", 260.0, crate::file_chooser::Mode::Open);
        ui.add(
            egui::TextEdit::singleline(&mut password)
                .password(true)
                .hint_text("PKCS#12 password")
                .desired_width(140.0),
        );
        let ready = !host.trim().is_empty() && !cert_path.trim().is_empty();
        if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
            match net::ClientCertRule::from_files(&host, &cert_path, &key_path, &password) {
                Ok(rule) => {
                    // #690: with the keychain feature the user can keep the
                    // private key in the OS keychain; the project then
                    // carries only the reference.
                    #[cfg(feature = "keychain")]
                    let mut rule = rule;
                    #[cfg(feature = "keychain")]
                    if keychain_pick {
                        match crate::tools::move_rule_key_to_key_store(&mut rule) {
                            Ok(()) => crate::feedback::toast(
                                crate::feedback::Level::Success,
                                "Private key kept in the OS keychain; the project stores only its reference",
                            ),
                            Err(reason) => crate::feedback::toast(
                                crate::feedback::Level::Error,
                                format!("OS keychain not written, the file path is used: {reason}"),
                            ),
                        }
                    }
                    // An entry for this host that lost its key is replaced:
                    // the first matching rule wins (#698 h).
                    let added = net::ClientCertRule::add_to(
                        &mut app.shared.egress.client_certs.lock(),
                        rule,
                    );
                    if let Some((reference, e)) = &added.orphaned {
                        crate::tools::log_orphaned_key(app, host.trim(), reference, *e);
                    }
                    let replaced = added.replaced;
                    crate::feedback::toast(
                        crate::feedback::Level::Success,
                        if replaced {
                            format!(
                                "Client certificate for {} replaced the entry that had no key",
                                host.trim()
                            )
                        } else {
                            format!("Client certificate added for {}", host.trim())
                        },
                    );
                    host.clear();
                    cert_path.clear();
                    key_path.clear();
                    password.clear();
                }
                Err(e) => crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Client certificate not added: {e}"),
                ),
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(form_id, (host, cert_path, key_path, password)));
    ui.label(
        RichText::new("PEM files: a certificate (a chain is sent whole, leaf first) and a PKCS#8, RSA or EC private key. A .p12 or .pfx file needs its password, which may be blank.")
            .size(12.0)
            .color(theme::ink_faint()),
    );
}

// ================= Upstream routing =================

/// Burp's Settings > Network > Connections > Timeouts, in seconds as Burp
/// shows them (stored in ms, as `connections.timeouts`). Zero or blank is
/// never. Project-level: saved with the project.
pub fn connection_timeouts(ui: &mut Ui) {
    use webprobe_core::dns;
    ui.label(
        RichText::new("Timeouts")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    hint(
        ui,
        "Values are in seconds. Zero or blank: never time out. The domain name resolution \
         values are how long a successful or failed lookup is reused before it is made again.",
    );
    let fields = |ui: &mut Ui, t: &mut dns::Timeouts| {
        let rows: [(&str, &mut u64); 5] = [
            ("Normal", &mut t.normal_timeout),
            ("Open-ended responses", &mut t.open_ended_response_timeout),
            ("Connect", &mut t.connect_timeout),
            (
                "Domain name resolution",
                &mut t.domain_name_resolution_timeout,
            ),
            (
                "Failed domain name resolution",
                &mut t.failed_domain_name_resolution_timeout,
            ),
        ];
        egui::Grid::new("connection_timeouts")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for (label, ms) in rows {
                    ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
                    let id = egui::Id::unique(("connection_timeout", label));
                    typed(ui, id, ms, timeout_text, parse_timeout_secs, |ui, text| {
                        ui.add(
                            egui::TextEdit::singleline(text)
                                .desired_width(80.0)
                                .font(egui::TextStyle::Monospace),
                        )
                    });
                    ui.end_row();
                }
            });
    };
    settled(
        ui,
        "connection_timeouts",
        &dns::project_timeouts(),
        fields,
        dns::set_project_timeouts,
    );
}

/// Settings > Network > TLS negotiation (`ssl.negotiation`): the
/// protocols and ciphers offered to destination servers, and whether
/// their certificates are verified.
pub fn tls_negotiation(app: &mut App, ui: &mut Ui) {
    use webprobe_core::tls::{NamedRow, TlsNegotiation};
    ui.label(
        RichText::new("TLS negotiation")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    hint(
        ui,
        "How WebProbe negotiates TLS with destination servers. This build speaks TLS 1.3 and 1.2 \
         with the ciphers listed. Servers that speak only TLS 1.0 or 1.1, or only old cipher \
         suites, go on the legacy list below. Changes apply to new connections.",
    );
    let before = webprobe_core::net::tls_negotiation(&app.shared);
    let mut now = before.clone();
    let mut custom = now.custom();
    ui.radio_value(
        &mut custom,
        false,
        "Use all supported protocols and ciphers",
    );
    ui.radio_value(&mut custom, true, "Use custom protocols and ciphers");
    if custom != now.custom() {
        now.tls_negotiation_behavior = if custom {
            "use_custom".to_string()
        } else {
            "use_all_supported".to_string()
        };
    }
    if custom {
        // A list that is empty leaves everything on; the first tick
        // fills it in so the boxes show what is offered.
        let tick = |ui: &mut Ui, rows: &mut Vec<NamedRow>, names: Vec<String>| {
            for name in names {
                let mut on = rows.is_empty() || rows.iter().any(|r| r.enabled && r.name == name);
                if ui.checkbox(&mut on, name.as_str()).changed() {
                    if rows.is_empty() {
                        *rows = TlsNegotiation::supported_protocols()
                            .iter()
                            .map(|p| p.to_string())
                            .chain(TlsNegotiation::supported_ciphers())
                            .filter(|n| n.starts_with("TLSv") == name.starts_with("TLSv"))
                            .map(|n| NamedRow {
                                enabled: true,
                                name: n,
                            })
                            .collect();
                    }
                    match rows.iter_mut().find(|r| r.name == name) {
                        Some(row) => row.enabled = on,
                        None => rows.push(NamedRow { enabled: on, name }),
                    }
                }
            }
        };
        ui.label(
            RichText::new("Protocols")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        tick(
            ui,
            &mut now.enabled_protocols,
            TlsNegotiation::supported_protocols()
                .iter()
                .map(|p| p.to_string())
                .collect(),
        );
        ui.label(RichText::new("Ciphers").size(12.5).color(theme::ink_dim()));
        tick(
            ui,
            &mut now.enabled_ciphers,
            TlsNegotiation::supported_ciphers(),
        );
    }
    ui.checkbox(
        &mut now.enforce_upstream_trust,
        "Verify upstream server certificates",
    );
    ui.checkbox(
        &mut now.disable_ssl_session_resume,
        "Disable TLS session resume",
    );
    ui.checkbox(
        &mut now.disable_sni_extension,
        "Do not send the server name (SNI)",
    )
    .on_hover_text(
        "Shows which site and certificate a server answers with when no name is asked for.",
    );
    for line in now.unsupported() {
        ui.label(
            RichText::new(line)
                .size(12.0)
                .color(theme::issue_colour("Medium")),
        );
    }
    // #1709: hosts reached through the legacy connector.
    ui.add_space(6.0);
    ui.label(
        RichText::new("Legacy TLS hosts")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    hint(ui, &legacy_hosts_hint());
    let fields = |ui: &mut Ui, hosts: &mut Vec<String>| {
        lines_field(ui, "legacy_tls_hosts_text", hosts, |text| {
            egui::TextEdit::multiline(text)
                .desired_rows(3)
                .desired_width(320.0)
                .hint_text("old-appliance.example\n*.plant.example")
                .font(egui::TextStyle::Monospace)
        });
    };
    let shared = app.shared.clone();
    let saved = &before.legacy_tls_hosts;
    settled(ui, "legacy_tls_hosts", saved, fields, move |hosts| {
        let mut now = webprobe_core::net::tls_negotiation(&shared);
        now.legacy_tls_hosts = hosts;
        put_tls_negotiation(&shared, now);
    });
    if now != before {
        put_tls_negotiation(&app.shared, now);
    }
}

/// What the legacy TLS list does in this build, for the text above it.
fn legacy_hosts_hint() -> String {
    use webprobe_core::net::legacy_tls;
    if !legacy_tls::AVAILABLE {
        return "This build cannot speak TLS 1.0 or 1.1: it was built without the legacy-tls \
                feature. Hosts listed here are kept with the project and refused until a build \
                has it."
            .to_string();
    }
    let families = legacy_tls::old_families();
    let old = if families.is_empty() {
        "allowed".to_string()
    } else {
        format!("allowed ({} among them)", families.join(", "))
    };
    format!(
        "One host per line (exact, or *.example.com). Requests to these hosts use TLS 1.0 to 1.2 \
         with old cipher suites {old}, over HTTP/1.1, and the server's certificate is not \
         checked. Those suites are never offered to a host that is not listed."
    )
}

fn put_tls_negotiation(shared: &net::Shared, now: webprobe_core::tls::TlsNegotiation) {
    if let Err(e) = webprobe_core::net::set_tls_negotiation(shared, now) {
        crate::feedback::toast(
            crate::feedback::Level::Error,
            format!("TLS negotiation not changed: {e}"),
        );
    }
}

/// A list with one entry per line; a new line is not eaten while typing.
pub(crate) fn lines_field(
    ui: &mut Ui,
    id: &str,
    lines: &mut Vec<String>,
    field: impl for<'t> FnOnce(&'t mut String) -> egui::TextEdit<'t>,
) {
    typed(
        ui,
        egui::Id::unique(id),
        lines,
        |lines| lines.join("\n"),
        |text| Some(legacy_host_lines(text)),
        |ui, text| ui.add(field(text)),
    );
}

/// The hosts in the legacy TLS box: one per line, blanks dropped.
pub fn legacy_host_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Settings > Network > Connections > Platform authentication: the
/// credentials WebProbe itself presents to destination servers.
pub fn platform_authentication(app: &mut App, ui: &mut Ui) {
    use webprobe_core::net::platform_auth;
    ui.label(
        RichText::new("Platform authentication")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    hint(
        ui,
        "When a server answers 401 and asks for Basic or digest authentication, a request to a \
         matching host (exact, * or *.example.com) is sent again with the row's credential, and \
         later requests to that server carry it from the start. NTLM logs a connection in, \
         which later requests to that server share; the domain and the name of this computer \
         are for NTLM. Passwords are saved in the project file.",
    );
    let fields = |ui: &mut Ui, now: &mut platform_auth::PlatformAuth| {
        ui.checkbox(
            &mut now.do_platform_authentication,
            "Do platform authentication",
        );
        ui.add_enabled(
            now.do_platform_authentication,
            egui::Checkbox::new(
                &mut now.prompt_on_authentication_failure,
                "Prompt for credentials on platform authentication failure",
            ),
        )
        .on_hover_text("When a server answers 401 all the same, a window asks for a username and password for it. The request is not held up: the next one to that server signs in.");
        let mut remove = None;
        let mut menu = RowMenu::new("platform_authentication");
        egui::Grid::new("platform_authentication")
            .num_columns(8)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                for (i, row) in now.credentials.iter_mut().enumerate() {
                    ui.checkbox(&mut row.enabled, "").on_hover_text("Enabled");
                    ui.add(
                        egui::TextEdit::singleline(&mut row.destination_host)
                            .hint_text("destination host")
                            .desired_width(180.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    egui::ComboBox::from_id_salt(("platform_auth_type", i))
                        .width(80.0)
                        .selected_text(row.auth_type.clone())
                        .show_ui(ui, |ui| {
                            for kind in ["basic", "NTLM_V2", "NTLM_V1", "digest"] {
                                ui.selectable_value(&mut row.auth_type, kind.to_string(), kind);
                            }
                        });
                    ui.add(
                        egui::TextEdit::singleline(&mut row.username)
                            .hint_text("username")
                            .desired_width(120.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut row.password)
                            .hint_text("password")
                            .password(true)
                            .desired_width(120.0),
                    );
                    let ntlm = row.auth_type.to_ascii_uppercase().starts_with("NTLM");
                    for (text, hint) in [
                        (&mut row.domain, "domain"),
                        (&mut row.domain_hostname, "computer name"),
                    ] {
                        ui.add_enabled(
                            ntlm,
                            egui::TextEdit::singleline(text)
                                .hint_text(hint)
                                .desired_width(100.0),
                        );
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    // Without the password.
                    menu.row(ui, i, || {
                        [&*row.destination_host, &row.auth_type, &row.username].join("\t")
                    });
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            now.credentials.remove(i);
        }
        if let Some(chosen) = menu.show(ui, now.credentials.len(), RowAct::SWITCHED) {
            chosen.apply(&mut now.credentials, |r| r.enabled = !r.enabled);
        }
        if ui.button("Add").clicked() {
            now.credentials.push(platform_auth::Credential::default());
        }
    };
    let shared = app.shared.clone();
    let saved = platform_auth::settings(&shared);
    settled(ui, "platform_authentication", &saved, fields, move |now| {
        platform_auth::set(&shared, now);
    });
}

/// Settings > Project > Logging: the files each tool's requests and
/// responses are appended to.
pub fn traffic_logging(app: &mut App, ui: &mut Ui) {
    use webprobe_core::traffic_log;
    hint(
        ui,
        "Every request or response a tool sends or receives is appended to the file named for \
         it; \"All tools\" takes every tool's. Leave a field blank to log nothing. The files hold \
         whatever credentials the traffic carries and are created readable by you only.",
    );
    let fields = |ui: &mut Ui, now: &mut traffic_log::TrafficLogging| {
        egui::Grid::new("traffic_logging")
            .num_columns(3)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label("");
                ui.label(RichText::new("Requests").size(12.5).strong());
                ui.label(RichText::new("Responses").size(12.5).strong());
                ui.end_row();
                let (rq, rs) = (&mut now.requests, &mut now.responses);
                let rows: [(&str, &mut String, &mut String); 7] = [
                    ("All tools", &mut rq.all_tools, &mut rs.all_tools),
                    ("Proxy", &mut rq.proxy, &mut rs.proxy),
                    ("Scanner", &mut rq.scanner, &mut rs.scanner),
                    ("Intruder", &mut rq.intruder, &mut rs.intruder),
                    ("Repeater", &mut rq.repeater, &mut rs.repeater),
                    ("Sequencer", &mut rq.sequencer, &mut rs.sequencer),
                    ("Extensions", &mut rq.extender, &mut rs.extender),
                ];
                for (label, request, response) in rows {
                    ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
                    for file in [request, response] {
                        ui.add(
                            egui::TextEdit::singleline(file)
                                .hint_text("/path/to/file.log")
                                .desired_width(240.0)
                                .font(egui::TextStyle::Monospace),
                        );
                    }
                    ui.end_row();
                }
            });
    };
    let shared = app.shared.clone();
    let saved = traffic_log::settings(&shared);
    settled(ui, "traffic_logging", &saved, fields, move |now| {
        traffic_log::set(&shared, now);
    });
}

/// `from` laid over `into`: objects merge key by key, anything else
/// replaces what was there.
fn merge_json(into: &mut serde_json::Value, from: &serde_json::Value) {
    match (into, from) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (k, v) in b {
                merge_json(a.entry(k.clone()).or_insert(serde_json::Value::Null), v);
            }
        }
        (slot, v) => *slot = v.clone(),
    }
}

/// Settings > Network > Connections > Hostname resolution overrides: the
/// rows that send a host to an address of your choosing instead of DNS's.
pub fn hostname_resolution(ui: &mut Ui) {
    use webprobe_core::dns;
    ui.label(
        RichText::new("Hostname resolution overrides")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    hint(
        ui,
        "Requests to a listed hostname connect to its IP address instead of the one DNS gives. \
         A row applies when it is enabled and its address is a valid IPv4 or IPv6 address.",
    );
    let fields = |ui: &mut Ui, rows: &mut Vec<dns::HostnameOverride>| {
        let mut remove = None;
        let mut menu = RowMenu::new("hostname_resolution");
        egui::Grid::new("hostname_resolution")
            .num_columns(4)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                for (i, row) in rows.iter_mut().enumerate() {
                    ui.checkbox(&mut row.enabled, "").on_hover_text("Enabled");
                    ui.add(
                        egui::TextEdit::singleline(&mut row.hostname)
                            .hint_text("hostname")
                            .desired_width(220.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    let valid = row.ip_address.trim().is_empty()
                        || dns::HostnameOverride {
                            enabled: true,
                            hostname: "x".into(),
                            ip_address: row.ip_address.clone(),
                        }
                        .address()
                        .is_some();
                    ui.add(
                        egui::TextEdit::singleline(&mut row.ip_address)
                            .hint_text("IP address")
                            .desired_width(160.0)
                            .font(egui::TextStyle::Monospace)
                            .text_color(if valid {
                                theme::ink()
                            } else {
                                theme::issue_colour("High")
                            }),
                    )
                    .on_hover_text(if valid {
                        "The address requests to this host connect to"
                    } else {
                        "Not an IPv4 or IPv6 address: this row is not applied"
                    });
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    menu.row(ui, i, || format!("{}\t{}", row.hostname, row.ip_address));
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            rows.remove(i);
        }
        if let Some(chosen) = menu.show(ui, rows.len(), RowAct::SWITCHED) {
            chosen.apply(rows, |r| r.enabled = !r.enabled);
        }
        if ui.button("Add").clicked() {
            rows.push(dns::HostnameOverride {
                enabled: true,
                ..Default::default()
            });
        }
    };
    let saved = dns::hostname_overrides();
    settled(
        ui,
        "hostname_resolution",
        &saved,
        fields,
        dns::set_hostname_overrides,
    );
}

/// A timeout in ms as its field shows it: seconds, blank for never.
fn timeout_text(ms: &u64) -> String {
    match *ms {
        0 => String::new(),
        ms if ms % 1000 == 0 => (ms / 1000).to_string(),
        ms => (ms as f64 / 1000.0).to_string(),
    }
}

/// A timeout field: seconds (fractions allowed) to ms; blank is zero
/// (never). None for text that is not a number.
pub(crate) fn parse_timeout_secs(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return Some(0);
    }
    let secs: f64 = text.parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then(|| (secs * 1000.0).round() as u64)
}

/// How the password is shown to an HTTP upstream proxy.
fn proxy_login(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    login: &mut crate::upstream::ProxyLogin,
) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(login.label())
        .show_ui(ui, |ui| {
            for one in crate::upstream::ProxyLogin::ALL {
                ui.selectable_value(login, one, one.label());
            }
        })
        .response
        .on_hover_text(
            "Basic sends the password readable. \"As the proxy asks\" sends nothing before the proxy wants a login, and then takes the strongest it offers. With NTLM or Digest the password is never sent as Basic.",
        );
}

pub fn upstream_options(app: &mut App, ui: &mut Ui) {
    ui.label(
        RichText::new("Upstream routing")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    let fields = |ui: &mut Ui, config: &mut crate::upstream::UpstreamConfig| {
        ui.horizontal(|ui| {
            let kinds = [
                ("direct", UpstreamKind::None),
                ("HTTP proxy", UpstreamKind::Http),
                ("SOCKS5", UpstreamKind::Socks5),
            ];
            for (name, kind) in kinds {
                let sel = config.kind == kind;
                if ui
                    .selectable_label(
                        sel,
                        RichText::new(name).size(12.5).color(if sel {
                            theme::accent()
                        } else {
                            theme::ink_faint()
                        }),
                    )
                    .clicked()
                {
                    config.kind = kind;
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("host").size(12.0).color(theme::ink_faint()));
            ui.add(
                egui::TextEdit::singleline(&mut config.host)
                    .desired_width(180.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.label(RichText::new("port").size(12.0).color(theme::ink_faint()));
            ui.add(
                egui::TextEdit::singleline(&mut config.port)
                    .desired_width(70.0)
                    .font(egui::TextStyle::Monospace),
            );
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("username")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
            ui.add(
                egui::TextEdit::singleline(&mut config.username)
                    .desired_width(130.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.label(
                RichText::new("password")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
            ui.add(
                egui::TextEdit::singleline(&mut config.password)
                    .password(true)
                    .desired_width(130.0)
                    .font(egui::TextStyle::Monospace),
            );
            if config.kind == UpstreamKind::Http {
                proxy_login(ui, "upstream_login", &mut config.login);
            }
        });
        if config.kind == UpstreamKind::Socks5 {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("hosts to bypass")
                        .size(12.0)
                        .color(theme::ink_faint()),
                );
                let mut list = config.bypass.join(",");
                let field = egui::TextEdit::singleline(&mut list)
                    .desired_width(320.0)
                    .hint_text("localhost, *.internal.example")
                    .font(egui::TextStyle::Monospace);
                let field = ui.add(field).on_hover_text(
                    "Reached without the SOCKS proxy. * is any text, ? any character but a dot",
                );
                if field.changed() {
                    // Kept as typed; what reads the list trims it.
                    config.bypass = if list.is_empty() {
                        Vec::new()
                    } else {
                        list.split(',').map(str::to_string).collect()
                    };
                }
            });
        }
    };
    let shared = app.shared.clone();
    let saved = shared.egress.upstream.lock().clone();
    settled(ui, "upstream", &saved, fields, move |config| {
        *shared.egress.upstream.lock() = config;
    });
    hint(
        ui,
        "HTTP routing uses absolute-form requests and CONNECT for TLS; SOCKS5 supports username/password authentication.",
    );
    // Burp's "Upstream proxy servers": per-destination rules, first enabled
    // match wins; hosts no rule matches use the setting above.
    ui.add_space(6.0);
    ui.label(
        RichText::new("Upstream proxy servers (per destination)")
            .color(theme::ink())
            .size(13.0)
            .strong(),
    );
    let fields = |ui: &mut Ui, rules: &mut Vec<crate::upstream::UpstreamRule>| {
        let mut remove = None;
        let mut swap = None;
        let mut menu = RowMenu::new("upstream_rules");
        egui::Grid::new("upstream_rules")
            .num_columns(10)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                for h in [
                    "On",
                    "Destination host",
                    "Type",
                    "Proxy host",
                    "Port",
                    "Username",
                    "Password",
                    "Login",
                    "",
                    "",
                ] {
                    ui.label(RichText::new(h).size(12.0).color(theme::ink_faint()));
                }
                ui.end_row();
                let n = rules.len();
                for (i, r) in rules.iter_mut().enumerate() {
                    ui.checkbox(&mut r.enabled, "");
                    ui.add(
                        egui::TextEdit::singleline(&mut r.destination)
                            .hint_text("*.example.com")
                            .desired_width(150.0),
                    );
                    egui::ComboBox::from_id_salt(("upstream_rule_kind", i))
                        .selected_text(match r.config.kind {
                            UpstreamKind::None => "direct",
                            UpstreamKind::Http => "HTTP",
                            UpstreamKind::Socks5 => "SOCKS5",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut r.config.kind, UpstreamKind::None, "direct");
                            ui.selectable_value(&mut r.config.kind, UpstreamKind::Http, "HTTP");
                            ui.selectable_value(&mut r.config.kind, UpstreamKind::Socks5, "SOCKS5");
                        });
                    ui.add(egui::TextEdit::singleline(&mut r.config.host).desired_width(120.0));
                    ui.add(egui::TextEdit::singleline(&mut r.config.port).desired_width(50.0));
                    ui.add(egui::TextEdit::singleline(&mut r.config.username).desired_width(90.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut r.config.password)
                            .password(true)
                            .desired_width(90.0),
                    );
                    if r.config.kind == UpstreamKind::Http {
                        proxy_login(ui, ("upstream_rule_login", i), &mut r.config.login);
                    } else {
                        ui.label("");
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(i > 0, egui::Button::new("Up").small())
                            .clicked()
                        {
                            swap = Some((i, i - 1));
                        }
                        if ui
                            .add_enabled(i + 1 < n, egui::Button::new("Down").small())
                            .clicked()
                        {
                            swap = Some((i, i + 1));
                        }
                    });
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    // Without the password.
                    menu.row(ui, i, || {
                        let c = &r.config;
                        [&*r.destination, &c.host, &c.port, &c.username].join("\t")
                    });
                    ui.end_row();
                }
            });
        if let Some((a, b)) = swap {
            rules.swap(a, b);
        }
        if let Some(i) = remove {
            rules.remove(i);
        }
        if let Some(chosen) = menu.show(ui, rules.len(), RowAct::RULES) {
            chosen.apply(rules, |r| r.enabled = !r.enabled);
        }
        // Switched off: it would send every host past the proxy above.
        let add = ui.small_button("Add rule");
        if add
            .on_hover_text("Add a rule, switched off until you tick it")
            .clicked()
        {
            rules.push(crate::upstream::UpstreamRule {
                enabled: false,
                destination: "*".into(),
                config: Default::default(),
            });
        }
    };
    let shared = app.shared.clone();
    let saved = shared.egress.rules.lock().clone();
    settled(ui, "upstream_rules", &saved, fields, move |rules| {
        *shared.egress.rules.lock() = rules;
    });
}

// ================= WebSocket history =================

// ================= Appearance (M-05) =================

/// Appearance editor: palette, density and font scale. Changes apply live and
/// persist with the project file.
pub fn appearance_options(ui: &mut Ui) {
    ui.label(
        RichText::new("Appearance")
            .size(12.5)
            .color(theme::ink_faint()),
    );
    let (palette, density, scale) = crate::theme::appearance();
    let mut changed = false;
    let follow = crate::theme::follows_system();
    ui.horizontal(|ui| {
        let system = ui
            .selectable_label(follow, "same as the system")
            .on_hover_text(
                "Light or dark as the desktop is, and it changes when the desktop does. \
                 Where the desktop does not say, the theme chosen last is used.",
            );
        if system.clicked() {
            crate::theme::set_follow_system(true);
        }
        for p in [
            crate::theme::Palette::Dark,
            crate::theme::Palette::Light,
            crate::theme::Palette::HighContrast,
        ] {
            let chosen = !follow && palette == p;
            if ui.selectable_label(chosen, p.label()).clicked() {
                crate::theme::set_follow_system(false);
                crate::theme::set_appearance(p, density, scale);
                changed = true;
            }
        }
    });
    ui.horizontal(|ui| {
        for d in [
            crate::theme::Density::Compact,
            crate::theme::Density::Comfortable,
        ] {
            if ui.selectable_label(density == d, d.label()).clicked() {
                crate::theme::set_appearance(palette, d, scale);
                changed = true;
            }
        }
    });
    let mut font_scale = scale;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Font size")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        if ui
            .add(
                egui::DragValue::new(&mut font_scale)
                    .speed(0.05)
                    .range(0.85..=1.4)
                    .suffix("×"),
            )
            .on_hover_text(
                "Scales the whole interface: all text, icons, rows and spacing. \
                 It multiplies your own zoom (Ctrl+Plus, Ctrl+Minus); Ctrl+0 \
                 returns to this size. Applied when you release the mouse.",
            )
            .changed()
        {
            crate::theme::set_appearance(palette, density, font_scale);
            changed = true;
        }
    });
    let _ = changed;
    // Accent, colours, editor font, tabs, status bar, theme files.
    crate::ui_prefs_ui::settings_ui(ui, &crate::ui_prefs::TAB_NAMES);
}

/// Report finished saves (status line, toasts). Called every frame.
/// Apply what extensions sent to Intruder, Comparer and Decoder (Montoya
/// `sendToIntruder` / `sendToComparer` / `sendToDecoder`). As in Burp, the
/// current tab does not change.
pub fn drain_tool_sends(app: &mut App) {
    let sends = app.shared.ui_events.take_tool_sends();
    for send in sends {
        match send {
            webprobe_core::ext_calls::ToolSend::Intruder {
                request,
                target,
                https,
                tab_name,
            } => {
                // #663: a tab named as the extension asked, else the usual
                // Send to Intruder tab.
                app.intr
                    .tab_for_send(Some(tab_name).filter(|n| !n.trim().is_empty()));
                app.intr
                    .fill_from_traffic(crate::reqfmt::request_for_tools(&request));
                app.intr.https = https;
                if !target.is_empty() {
                    app.intr.target = target;
                    app.intr.keep_other_host_header();
                }
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    "An extension sent a request to Intruder",
                );
            }
            webprobe_core::ext_calls::ToolSend::Comparer(item) => app.comparer.push_bytes(&item),
            webprobe_core::ext_calls::ToolSend::Decoder(data) => app.decoder.input = data,
        }
    }
}

/// Burp's Project options / User options "Save options" / "Load options"
/// (R-15): the same JSON the command line's --config-file /
/// --user-config-file read. Scan-configuration keys load through R-11's
/// configuration library model; the API key is never shown.
pub(crate) fn burp_options_json(app: &mut App, ui: &mut Ui) {
    ui.add_space(6.0);
    ui.label("Imported listener/API connection settings require restarting WebProbe to replace an existing server.");
    let opts_id = egui::Id::unique("burp_options_path");
    let mut opts_path: String = ui
        .data_mut(|d| d.get_temp(opts_id))
        .unwrap_or_else(|| "webprobe-options.json".to_string());
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Options JSON")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        crate::file_chooser::path_field(
            ui,
            "project_options_file",
            &mut opts_path,
            "project options .json",
            360.0,
            crate::file_chooser::Mode::Any,
        );
    });
    ui.horizontal(|ui| {
        if ui.button("Save project options").clicked()
            && crate::export_guard::may_write(ui.ctx(), "project-options", opts_path.trim())
        {
            save_project_options(app, &opts_path);
        }
        if ui
            .add_enabled(
                crate::file_chooser::names_a_file(ui, "project_options_file", &opts_path),
                egui::Button::new("Load project options"),
            )
            .on_disabled_hover_text("Load needs an existing options file")
            .clicked()
        {
            load_project_options(app, &opts_path);
        }
    });
    ui.horizontal(|ui| {
        if ui.button("Save user options").clicked()
            && crate::export_guard::may_write(ui.ctx(), "user-options", opts_path.trim())
        {
            save_user_options(app, &opts_path);
        }
        if ui
            .add_enabled(
                crate::file_chooser::names_a_file(ui, "project_options_file", &opts_path),
                egui::Button::new("Load user options"),
            )
            .on_disabled_hover_text("Load needs an existing options file")
            .clicked()
        {
            load_user_options(app, &opts_path);
        }
    });
    ui.data_mut(|d| d.insert_temp(opts_id, opts_path));
}

/// Save the project settings as Burp's project options JSON. Used by the
/// Settings page and by Project > Project settings.
pub(crate) fn save_project_options(app: &mut App, path: &str) {
    use crate::feedback::{Level, toast};
    let (json, scope_notes) = project_options_of(app);
    // The file holds the REST API keys: private from the first write.
    match webprobe_core::util::write_private_atomic(
        std::path::Path::new(path.trim()),
        webprobe_core::burp_config::burp_json(&json).as_bytes(),
    ) {
        Ok(()) => {
            // The notes describe the file; log them only once the
            // write has succeeded.
            for note in &scope_notes {
                app.shared.log(note);
            }
            toast(
                Level::Success,
                format!("Project options saved to {}", path.trim()),
            )
        }
        Err(e) => toast(Level::Error, format!("Could not save project options: {e}")),
    }
}

/// The project options in force, as "Save project options" writes them, and
/// what the file cannot say of the target scope.
fn project_options_of(app: &App) -> (serde_json::Value, Vec<String>) {
    let listener = webprobe_core::burp_config::ProxyListener::of(&app.shared);
    let http = webprobe_core::scan_config::http_options(&app.shared);
    let mut json = webprobe_core::burp_config::export_project_options(&listener, &http);
    let mut scope_notes = {
        let scope = app.shared.scope.lock();
        webprobe_core::burp_config::add_scope_options(&mut json, &scope);
        webprobe_core::burp_config::scope_export_notes(&scope)
    };
    webprobe_core::burp_config::add_out_of_scope_options(
        &mut json,
        &webprobe_core::net::out_of_scope_requests(&app.shared),
    );
    webprobe_core::burp_config::add_timeouts_options(
        &mut json,
        &webprobe_core::dns::project_timeouts(),
    );
    webprobe_core::burp_config::add_hostname_resolution_options(
        &mut json,
        &webprobe_core::dns::hostname_overrides(),
    );
    webprobe_core::burp_config::add_tls_negotiation_options(
        &mut json,
        &webprobe_core::net::tls_negotiation(&app.shared),
    );
    webprobe_core::burp_config::add_redirections_options(
        &mut json,
        &webprobe_core::net::redirections(&app.shared),
    );
    webprobe_core::burp_config::add_network_options(
        &mut json,
        &webprobe_core::net::network_options(&app.shared),
    );
    webprobe_core::burp_config::add_traffic_logging_options(
        &mut json,
        &webprobe_core::traffic_log::settings(&app.shared),
    );
    webprobe_core::burp_config::add_repeater_options(
        &mut json,
        &crate::repeater_tab_options::common(app),
    );
    webprobe_core::resource_pool::export_from(&app.shared, &mut json);
    {
        let request = app.shared.mr.request.lock().clone();
        let response = app.shared.mr.response.lock().clone();
        webprobe_core::burp_config::add_match_replace_options(
            &mut json,
            request.rules(),
            response.rules(),
        );
    }
    // The Proxy's message handling, as the API export writes it.
    webprobe_core::burp_config::add_streaming_options(&mut json, &app.shared.streaming().lock());
    webprobe_core::burp_config::add_ws_intercept_options(
        &mut json,
        app.shared.ws.intercept_client.load(Ordering::SeqCst),
        app.shared.ws.intercept_server.load(Ordering::SeqCst),
        app.shared.ws.intercept_in_scope.load(Ordering::SeqCst),
    );
    webprobe_core::burp_config::add_proxy_switches(
        &mut json,
        webprobe_core::burp_config::proxy_switches_in_force(&app.shared),
    );
    webprobe_core::burp_config::add_request_intercept_rules(
        &mut json,
        app.shared.intercept.rules.lock().rules(),
    );
    webprobe_core::burp_config::add_response_intercept_options(
        &mut json,
        &app.shared.intercept.response_rules.lock().rules(),
    );
    webprobe_core::burp_config::add_intercept_edit_switches(
        &mut json,
        &webprobe_core::net::incoming_request_edits(&app.shared),
    );
    webprobe_core::burp_config::add_response_modification_options(
        &mut json,
        &webprobe_core::net::response_modification(&app.shared),
    );
    if let Some(proxy) = json
        .get_mut("proxy")
        .and_then(serde_json::Value::as_object_mut)
    {
        let rules = app.shared.ws.rules.lock().rules().to_vec();
        proxy.insert(
            "ws_match_replace_rules".to_string(),
            webprobe_core::burp_config::ws_rules_to_options(&rules),
        );
        proxy.insert(
            "http_history_display_filter".to_string(),
            app.hist.filter.to_burp_options(),
        );
        proxy.insert(
            "web_sockets_history_display_filter".to_string(),
            app.rops.ws_filter.to_burp_options(),
        );
    }
    webprobe_core::burp_config::add_sequencer_options(
        &mut json,
        &app.sequencer.settings,
        app.sequencer.ignore_abnormal,
    );
    scope_notes.extend(webprobe_core::burp_config::add_tls_pass_through_options(
        &mut json,
        &app.shared.egress.tls_bypass.lock(),
        &webprobe_core::net::incoming_request_edits(&app.shared),
    ));
    // After the Sequencer and Repeater sections, whose live capture numbers
    // and default tab group it writes.
    webprobe_core::tool_settings::add_options(
        &mut json,
        &webprobe_core::tool_settings::get(&app.shared),
    );
    if let Some(root) = json.as_object_mut() {
        let target = root
            .entry("target")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(target) = target.as_object_mut() {
            target.insert(
                "filter".to_string(),
                app.target.site_filter.to_burp_options(),
            );
        }
    }
    {
        let macros = app.shared.session.macros.lock().clone();
        let mut sessions =
            serde_json::json!({ "macros": webprobe_core::burp_config::export_macros(&macros) });
        // The cookie jar's tools, in Burp's two shapes, and the session rules.
        let mut jar = serde_json::json!({});
        {
            use webprobe_core::burp_config::session_rules;
            let rules = app.shared.session.rules.lock().clone();
            let j = app.shared.session.cookie_jar.lock();
            webprobe_core::burp_config::add_cookie_jar_options(&mut jar, &j.update_from);
            scope_notes.extend(session_rules::add_session_rules(
                &mut jar,
                &j.apply_to,
                &rules,
            ));
        }
        if let (Some(s), Some(serde_json::Value::Object(j))) = (
            sessions.as_object_mut(),
            jar.get_mut("sessions").map(serde_json::Value::take),
        ) {
            s.extend(j);
        }
        if let Some(po) = json
            .as_object_mut()
            .map(|root| {
                root.entry("project_options")
                    .or_insert_with(|| serde_json::json!({}))
            })
            .and_then(serde_json::Value::as_object_mut)
        {
            po.insert("sessions".to_string(), sessions);
        }
    }
    if let Some(root) = json.as_object_mut() {
        let log = app.log.store.lock();
        let l = &log.logger;
        root.insert(
            "logger".to_string(),
            serde_json::json!({ "capture_filter": {
                "capture_memory_limit_mb": l.memory_limit / (1024 * 1024),
                "limit_request_response_size": {
                    "capture_requests_up_to": crate::logger::size_label(l.request_cap),
                    "capture_responses_up_to": crate::logger::size_label(l.response_cap)
                }
            }, "display_filter": by_method(&app.log.filter.methods) }),
        );
        root.insert(
            "organiser".to_string(),
            serde_json::json!({ "display_filter": by_method(&app.org.by_method) }),
        );
        // The capture rules, in Burp's key names, beside the limits.
        if let (Some(section), Ok(serde_json::Value::Object(rules))) = (
            root.get_mut("logger")
                .and_then(|l| l.get_mut("capture_filter"))
                .and_then(serde_json::Value::as_object_mut),
            serde_json::to_value(&l.capture),
        ) {
            section.extend(rules);
        }
    }
    // Burp's layout and printing (sections under project_options).
    webprobe_core::burp_config::nest_project_options(&mut json);
    (json, scope_notes)
}

/// Load Burp project options JSON into the running session.
pub(crate) fn load_project_options(app: &mut App, path: &str) {
    use crate::feedback::{Level, toast};
    let loaded = std::fs::read_to_string(path.trim())
        .map_err(|e| e.to_string())
        .and_then(|t| {
            serde_json::from_str::<serde_json::Value>(&t)
                .map_err(|e| e.to_string())
                .map(|j| (t, j))
        });
    match loaded {
        Ok((text, json)) => {
            let notes = apply_project_options(app, path.trim(), &text, &json);
            if notes.is_empty() {
                toast(
                    Level::Success,
                    format!(
                        "Project options loaded from {}; restart WebProbe for listener changes",
                        path.trim()
                    ),
                );
            } else {
                for note in &notes {
                    app.shared.log(&format!("Load project options: {note}"));
                }
                toast(
                    Level::Warn,
                    format!(
                        "Project options loaded; restart WebProbe for listener changes. {}",
                        notes_in_short(&notes)
                    ),
                );
            }
        }
        Err(e) => toast(Level::Error, format!("Could not load project options: {e}")),
    }
}

/// The notes of a loaded settings file for a message. Burp writes every
/// setting it has, so a file with nothing but defaults has a long list of
/// settings WebProbe does not have. Those are counted; what is said of a
/// setting that was read comes in full, as far as there is room. The event log
/// has all of them.
fn notes_in_short(notes: &[String]) -> String {
    const SHOWN: usize = 5;
    let absent = |note: &&String| {
        note.starts_with("unsupported setting `")
            || note.starts_with("unsupported section `")
            || note.ends_with(" (not applied by WebProbe)")
    };
    let (absent, read): (Vec<&String>, Vec<&String>) = notes.iter().partition(absent);
    let shown: Vec<&str> = (read.iter().chain(&absent).take(SHOWN))
        .map(|note| note.as_str())
        .collect();
    let more = notes.len() - shown.len();
    let rest = match more {
        0 => String::new(),
        _ => format!("; and {more} more in the event log"),
    };
    format!("Notes: {}{rest}", shown.join("; "))
}

/// Put the project options of a file (`text`, read as `json`) in force; what
/// WebProbe does not take from it, in words.
fn apply_project_options(
    app: &mut App,
    name: &str,
    text: &str,
    json: &serde_json::Value,
) -> Vec<String> {
    let mut listener = webprobe_core::burp_config::ProxyListener::of(&app.shared);
    // What the file does not name stays as it is (#1869).
    let mut http = webprobe_core::scan_config::http_options(&app.shared);
    let mut notes = Vec::new();
    webprobe_core::burp_config::apply_project_options(json, &mut listener, &mut http, &mut notes);
    if let Err(e) = listener.apply(&app.shared) {
        notes.push(format!("proxy listeners not applied: {e}"));
    }
    webprobe_core::scan_config::apply_http_options(&app.shared, &http);
    if let Some(scope) = webprobe_core::burp_config::scope_from_options(json, &mut notes) {
        *app.shared.scope.lock() = scope;
        // Loaded, not the user's first entry.
        app.shell.scope_had_entry = None;
        webprobe_core::ext_host::scope_changed(&app.shared);
    }
    if let Some(oos) = webprobe_core::burp_config::out_of_scope_from_options(json, &mut notes) {
        webprobe_core::net::set_out_of_scope_requests(&app.shared, oos);
    }
    if let Some(t) = webprobe_core::burp_config::timeouts_from_options(json, &mut notes) {
        webprobe_core::dns::set_project_timeouts(t);
    }
    if let Some(rows) =
        webprobe_core::burp_config::hostname_resolution_from_options(json, &mut notes)
    {
        webprobe_core::dns::set_hostname_overrides(rows);
    }
    webprobe_core::burp_config::apply_platform_auth_options(json, &app.shared, &mut notes);
    webprobe_core::burp_config::apply_network_options(json, &app.shared, &mut notes);
    webprobe_core::burp_config::apply_tls_negotiation_options(json, &app.shared, &mut notes);
    if let Some(r) = webprobe_core::burp_config::redirections_from_options(json, &mut notes) {
        webprobe_core::net::set_redirections(&app.shared, r);
    }
    if let Some(logging) =
        webprobe_core::burp_config::traffic_logging_from_options(json, &mut notes)
    {
        webprobe_core::traffic_log::set(&app.shared, logging);
    }
    apply_view_options(app, json, &mut notes);
    if let Some(hosts) = webprobe_core::burp_config::tls_pass_through_from_options(json, &mut notes)
    {
        *app.shared.egress.tls_bypass.lock() = hosts;
    }
    for line in
        webprobe_core::burp_config::apply_proxy_message_options(json, &app.shared, &mut notes)
    {
        app.shared.log(&format!("Load project options: {line}"));
    }
    webprobe_core::resource_pool::apply_to(&app.shared, json, &mut notes);
    if let Ok(mut cfg) = webprobe_core::scan_library::parse_config(name, text.as_bytes(), false) {
        cfg.tree.as_object_mut().map(|m| m.remove("proxy"));
        let refs = [&cfg];
        notes.extend(webprobe_core::scan_library::not_applied_desktop_import(
            &refs,
        ));
        let slot = webprobe_core::scan_config::shared_config(&app.shared);
        let base = slot.lock().clone();
        let applied = webprobe_core::scan_library::apply(
            &refs,
            &base,
            app.shared.scan_cfg.speed.load(Ordering::SeqCst),
            app.shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        );
        *slot.lock() = applied.config;
        app.shared
            .scan_cfg
            .speed
            .store(applied.speed, Ordering::SeqCst);
        app.shared
            .scan_cfg
            .accuracy
            .store(applied.accuracy, Ordering::SeqCst);
    }
    notes
}

/// Save the user settings as Burp's user options JSON.
pub(crate) fn save_user_options(app: &mut App, path: &str) {
    use crate::feedback::{Level, toast};
    let api = webprobe_core::burp_config::api_state(&app.shared)
        .config
        .lock()
        .clone();
    let mut json = webprobe_core::burp_config::export_user_options(&api);
    crate::tool_pages::add_user_options(&mut json, &crate::ui_prefs::with(|p| p.tools.clone()));
    let mut conn_notes = Vec::new();
    let connections = webprobe_core::burp_config::export_connections(
        &app.shared.egress.rules.lock(),
        &app.shared.egress.upstream.lock(),
        &mut conn_notes,
    );
    let mut connections = connections;
    if let Some(c) = connections.as_object_mut() {
        c.insert(
            "platform_authentication".to_string(),
            webprobe_core::burp_config::export_platform_auth(
                &webprobe_core::net::platform_auth::settings(&app.shared),
            ),
        );
    }
    if let Some(user) = json
        .get_mut("user_options")
        .and_then(serde_json::Value::as_object_mut)
    {
        user.insert("connections".to_string(), connections);
        webprobe_core::burp_config::add_user_tls(
            user,
            &webprobe_core::net::tls_negotiation(&app.shared),
        );
        crate::ui_prefs::with(|p| crate::editor_options::put(user, &p.editor));
        user.insert("webprobe".to_string(), crate::ui_prefs::user_options_json());
    }
    for n in conn_notes {
        app.shared.log(&format!("Save user options: {n}"));
    }
    // The file holds the REST API keys and upstream proxy passwords:
    // private from the first write.
    match webprobe_core::util::write_private_atomic(
        std::path::Path::new(path.trim()),
        serde_json::to_string_pretty(&json)
            .unwrap_or_default()
            .as_bytes(),
    ) {
        Ok(()) => toast(
            Level::Success,
            format!("User options saved to {}", path.trim()),
        ),
        Err(e) => toast(Level::Error, format!("Could not save user options: {e}")),
    }
}

/// Load Burp user options JSON into the running session.
pub(crate) fn load_user_options(app: &mut App, path: &str) {
    use crate::feedback::{Level, toast};
    let loaded = std::fs::read_to_string(path.trim())
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).map_err(|e| e.to_string()));
    match loaded {
        Ok(mut json) => {
            let mut editor = crate::ui_prefs::with(|p| p.editor.clone());
            crate::editor_options::take(&mut json, &mut editor);
            crate::ui_prefs::update(|p| p.editor = editor);
            let mut api = webprobe_core::burp_config::api_state(&app.shared)
                .config
                .lock()
                .clone();
            let mut notes = Vec::new();
            webprobe_core::burp_config::apply_user_options(&json, &mut api, &mut notes);
            *webprobe_core::burp_config::api_state(&app.shared)
                .config
                .lock() = api.clone();
            webprobe_core::burp_config::apply_user_connections(&json, &app.shared, &mut notes);
            if let Some(section) = json.pointer("/user_options/webprobe") {
                match crate::ui_prefs::with_user_options(crate::ui_prefs::get(), section) {
                    Ok(prefs) => crate::ui_prefs::update(|p| *p = prefs),
                    Err(e) => notes.push(format!("user_options.webprobe: {e}; ignored")),
                }
            }
            crate::tool_pages::load_user_options(app, &json, &mut notes);
            // Apply a freshly enabled API at once; the server has no
            // shutdown, so disabling takes effect on the next start.
            if api.enabled
                && !webprobe_core::burp_config::api_state(&app.shared)
                    .started
                    .swap(true, Ordering::SeqCst)
            {
                let defs =
                    webprobe_report::report::KnowledgeBase::discover().rest_api_definitions();
                #[cfg(feature = "agent")]
                webprobe_core::agent_access::before_start(&app.shared, &api);
                match webprobe_core::rest_api::start(&app.shared, &api, defs) {
                    Ok(p) => toast(
                        Level::Success,
                        format!(
                            "REST API listening on {}:{p}",
                            api.address.as_deref().unwrap_or(
                                if api.listen_mode == "all_interfaces" {
                                    "0.0.0.0"
                                } else {
                                    "127.0.0.1"
                                }
                            )
                        ),
                    ),
                    Err(e) => {
                        webprobe_core::burp_config::api_state(&app.shared)
                            .started
                            .store(false, Ordering::SeqCst);
                        toast(Level::Error, format!("REST API did not start: {e}"));
                    }
                }
            }
            if notes.is_empty() {
                toast(
                    Level::Success,
                    format!("User options loaded from {}", path.trim()),
                );
            } else {
                for note in &notes {
                    app.shared.log(&format!("Load user options: {note}"));
                }
                toast(
                    Level::Warn,
                    format!(
                        "User options loaded; existing API servers require restart for changes. {}",
                        notes_in_short(&notes)
                    ),
                );
            }
        }
        Err(e) => toast(Level::Error, format!("Could not load user options: {e}")),
    }
}

/// The view and tool settings of a project options tree that live in the
/// desktop app, not the engine: the Proxy history, WebSockets history and
/// site map display filters, the Logger's capture filter and limits, the
/// Sequencer's analysis options and the Repeater's options. For "Load
/// project options" and for `--config-file`.
pub(crate) fn apply_view_options(app: &mut App, json: &serde_json::Value, notes: &mut Vec<String>) {
    apply_display_filters(app, json, notes);
    webprobe_core::burp_config::apply_sequencer_options(
        json,
        &mut app.sequencer.settings,
        &mut app.sequencer.ignore_abnormal,
        notes,
    );
    {
        let cf = json
            .pointer("/logger/capture_filter")
            .or_else(|| json.pointer("/project_options/logger/capture_filter"));
        let mut log = app.log.store.lock();
        let l = &mut log.logger;
        // The capture rules: the keys the file names
        // change, the rest stay as they are.
        if let Some(rules) = cf.and_then(serde_json::Value::as_object) {
            let mut merged = serde_json::to_value(&l.capture).unwrap_or_default();
            merge_json(&mut merged, &serde_json::Value::Object(rules.clone()));
            match serde_json::from_value(merged) {
                Ok(capture) => l.capture = capture,
                Err(e) => notes.push(format!("logger.capture_filter: {e}; rules ignored")),
            }
        }
        if let Some(mb) = cf
            .and_then(|c| c.get("capture_memory_limit_mb"))
            .and_then(serde_json::Value::as_u64)
        {
            l.memory_limit = usize::try_from(mb)
                .unwrap_or(usize::MAX / (1024 * 1024))
                .saturating_mul(1024 * 1024);
        }
        for (key, slot) in [
            ("capture_requests_up_to", &mut l.request_cap),
            ("capture_responses_up_to", &mut l.response_cap),
        ] {
            if let Some(s) = cf
                .and_then(|c| c.pointer(&format!("/limit_request_response_size/{key}")))
                .and_then(serde_json::Value::as_str)
            {
                match crate::logger::parse_size_label(s) {
                    Some(n) => *slot = n,
                    None => notes.push(format!("logger.capture_filter.limit_request_response_size.{key} {s:?} is not a size; ignored")),
                }
            }
        }
    }
    // From the options in force: a key the file lacks stays as it is.
    let mut repeater = crate::repeater_tab_options::common(app);
    if webprobe_core::burp_config::apply_repeater_options(json, &mut repeater, notes) {
        crate::repeater_tab_options::set_common(app, &repeater);
    }
}

/// The Proxy history, WebSockets history and site map display filters of a
/// project options tree.
fn apply_display_filters(app: &mut App, json: &serde_json::Value, notes: &mut Vec<String>) {
    let find = |path: &str| {
        json.pointer(path)
            .or_else(|| json.pointer(&format!("/project_options{path}")))
    };
    if let Some(f) = find("/proxy/http_history_display_filter") {
        app.hist.filter.apply_burp_options(f, notes);
        app.hist.cache.invalidate();
    }
    if let Some(f) = find("/proxy/web_sockets_history_display_filter") {
        app.rops.ws_filter.apply_burp_options(f, notes);
    }
    if let Some(f) = find("/target/filter") {
        app.target.site_filter.apply_burp_options(f, notes);
    }
    if let Some(f) = find("/logger/display_filter") {
        app.log.filter.methods.apply_burp_options(f);
        note_other_than_methods("logger", f, notes);
    }
    if let Some(f) = find("/organiser/display_filter") {
        app.org.by_method.apply_burp_options(f);
        note_other_than_methods("organiser", f, notes);
    }
    crate::script_filters::choose(app, json, notes);
}

/// Say that of the Logger's and the Organizer's display filter only the
/// methods are read, when a file holds more.
fn note_other_than_methods(section: &str, filter: &serde_json::Value, notes: &mut Vec<String>) {
    if filter
        .as_object()
        .is_some_and(|f| f.keys().any(|k| k != "by_method" && k != "filter_mode"))
    {
        notes.push(format!(
            "{section}.display_filter: only by_method is supported; the rest is ignored"
        ));
    }
}

/// The part of Burp's Logger and Organizer display filters that is written:
/// the methods.
fn by_method(filter: &webprobe_core::method_filter::MethodFilter) -> serde_json::Value {
    serde_json::json!({ "by_method": filter.to_burp_options() })
}

/// Once a frame: apply the display filters an extension imported, then show
/// the ones in force to the next export.
pub(crate) fn sync_display_filters(app: &mut App) {
    use webprobe_core::burp_config::shown_options::{DisplayFilters, display_filters};
    let slot = display_filters(&app.shared);
    let imported = slot.imported.lock().take();
    if let Some(json) = imported {
        let mut notes = Vec::new();
        apply_display_filters(app, &json, &mut notes);
        for note in notes {
            app.shared.log(&format!("Project options import: {note}"));
        }
    }
    let mirrored = DisplayFilters {
        http_history: app.hist.filter.to_burp_options(),
        web_sockets_history: app.rops.ws_filter.to_burp_options(),
        site_map: app.target.site_filter.to_burp_options(),
        logger: by_method(&app.log.filter.methods),
        organizer: by_method(&app.org.by_method),
    };
    let mut current = slot.current.lock();
    if current.as_ref() != Some(&mirrored) {
        *current = Some(mirrored);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #633: an extension reads the display filters the window has, in the
    /// shape of Burp's own export, and changes them; likewise Repeater's
    /// streaming timeout and Content-Length switch.
    #[test]
    fn an_extension_reads_and_sets_the_display_filters() {
        use webprobe_core::ext_calls::dispatch;
        let mut app = crate::App::new(net::Shared::in_memory());
        sync_display_filters(&mut app);
        let export = |app: &crate::App| -> serde_json::Value {
            let args = serde_json::json!({});
            let text = dispatch(&app.shared, "x", "suite.project-options", &args).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        let burp: serde_json::Value = serde_json::from_str(include_str!(
            "../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        // What Burp 2026.12.4 added: the methods, in four filters.
        let added: serde_json::Value = serde_json::from_str(include_str!(
            "../../qa/burp-captures-2026-12-25/burp-2026.12.4/project-options-new.json"
        ))
        .unwrap();
        let mut burp = burp;
        merge_json(&mut burp, &added);
        for path in [
            "/proxy/http_history_display_filter",
            "/proxy/web_sockets_history_display_filter",
            "/target/filter",
            "/logger/display_filter/by_method",
            "/organiser/display_filter/by_method",
        ] {
            assert!(burp.pointer(path).is_some(), "{path}");
            assert_eq!(export(&app).pointer(path), burp.pointer(path), "{path}");
        }
        let mut notes = Vec::new();
        apply_view_options(&mut app, &added, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let no_options = serde_json::json!({"by_method": {"show_options": false}});
        let search = |term: &str| serde_json::json!({"by_search": {"term": term}});
        let text = serde_json::json!({
            "proxy": {
                "http_history_display_filter": search("one"),
                "web_sockets_history_display_filter": search("two"),
            },
            "target": {"filter": search("three")},
            "logger": {"display_filter": no_options},
            "organiser": {"display_filter": no_options},
            "repeater": {
                "update_content_length": false,
                "streaming_response_timeout_millis": 2500
            }
        })
        .to_string();
        let args = serde_json::json!({ "json": text });
        dispatch(&app.shared, "x", "suite.import-project-options", &args).unwrap();
        sync_display_filters(&mut app);
        assert_eq!(app.hist.filter.text, "one");
        assert_eq!(app.rops.ws_filter.term, "two");
        assert_eq!(app.target.site_filter.rules.search.term, "three");
        assert!(app.target.site_filter.rules.by_method.is_all());
        for methods in [&app.log.filter.methods, &app.org.by_method] {
            assert!(!methods.show_options && methods.show_get && methods.show_other);
        }
        let mut notes = Vec::new();
        let more = serde_json::json!({"organiser": {"display_filter": search("four")}});
        apply_view_options(&mut app, &more, &mut notes);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("organiser.display_filter: only by_method"));
        assert_eq!(
            export(&app).pointer("/target/filter/by_search/term"),
            Some(&serde_json::json!("three"))
        );
        let slot = webprobe_core::burp_config::repeater_state(&app.shared);
        let imported = slot.imported.lock().take().expect("queued");
        crate::repeater_tab_options::set_common(&mut app, &imported);
        assert!(!app.repeater.update_cl);
        assert_eq!(crate::repeater_tab_options::common(&app), imported);
        assert_eq!(imported.streaming_response_timeout_millis, 2500);
    }

    /// The Timeouts fields take seconds as Burp shows them; blank is never.
    #[test]
    fn timeout_fields_are_seconds_and_blank_is_never() {
        assert_eq!(parse_timeout_secs("120"), Some(120_000));
        assert_eq!(parse_timeout_secs(" 2.5 "), Some(2_500));
        assert_eq!(parse_timeout_secs(""), Some(0));
        assert_eq!(parse_timeout_secs("0"), Some(0));
        assert_eq!(parse_timeout_secs("-1"), None);
        assert_eq!(parse_timeout_secs("soon"), None);
    }

    /// AR-09: an item an extension sends to Comparer keeps its bytes, so the
    /// comparison and the length use the real data, not the lossy text.
    #[test]
    fn extension_comparer_sends_keep_their_bytes() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let raw = vec![0xff, 0x00, b'a', 0xfe];
        app.shared
            .ui_events
            .push(webprobe_core::ext_calls::ToolSend::Comparer(raw.clone()));
        app.shared
            .ui_events
            .push(webprobe_core::ext_calls::ToolSend::Comparer(
                b"plain".to_vec(),
            ));
        drain_tool_sends(&mut app);
        assert_eq!(app.comparer.items.len(), 2);
        assert_eq!(app.comparer.bytes_of(0), raw);
        assert_eq!(app.comparer.len_of(0), 4);
        assert_eq!(app.comparer.bytes_of(1), b"plain");
    }

    /// #248: the user options file holds the REST API keys, so the save path
    /// must create it owner-only even when it did not exist before.
    #[cfg(unix)]
    #[test]
    fn saved_user_options_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wp-user-options-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("user-options.json");
        let api = webprobe_core::burp_config::ApiConfig {
            enabled: true,
            keys: vec!["secret-api-key".to_string()],
            ..Default::default()
        };
        let json = webprobe_core::burp_config::export_user_options(&api);
        webprobe_core::util::write_private_atomic(
            &path,
            serde_json::to_string_pretty(&json).unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "an options file with API keys must be owner-only from its first write"
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("secret-api-key"),
            "the keys are what makes the file sensitive"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod save_restore_tests {
    use super::*;
    use crate::project;
    use crate::project_io::{apply_project, project_snapshot, restore_project, save_project};

    /// Review finding 12: Settings > Restore defaults changes settings only.
    /// Traffic recorded after the snapshot was taken survives, and no file is
    /// written.
    #[test]
    fn settings_restore_keeps_traffic_and_writes_nothing() {
        let mut app = crate::App::new(net::Shared::in_memory());
        app.proj.path = "/nonexistent/should-not-be-written.json".into();
        app.shared.scan_cfg.speed.store(2, Ordering::SeqCst);
        let snap = crate::settings_dialog::snapshot(&mut app).unwrap();
        app.shared.push_history(net::HistEntry {
            id: 77,
            host: "late.test".into(),
            ..Default::default()
        });
        app.shared.issues.lock().push(crate::scan::ScanIssue {
            id: 78,
            name: "late".into(),
            ..Default::default()
        });
        crate::settings_dialog::install(
            &mut app,
            &project::with_section_defaults(&snap, project::SettingsSection::Tasks),
        )
        .unwrap();
        assert!(
            app.shared.history.snapshot().iter().any(|e| e.id == 77),
            "history kept"
        );
        assert!(
            app.shared.issues.lock().iter().any(|i| i.id == 78),
            "issues kept"
        );
        assert!(!std::path::Path::new("/nonexistent/should-not-be-written.json").exists());
    }

    /// Older project files numbered history, crawl items and issues from one
    /// shared counter (ids 5,6 / 7 / 8 here). Loading one gives each list its
    /// own next id, taken from that list alone, and keeps the stored ids.
    #[test]
    fn old_shared_counter_project_loads_with_per_list_counters() {
        let mut old = crate::App::new(net::Shared::in_memory());
        for id in [5, 6] {
            old.shared.push_history(net::HistEntry {
                id,
                host: "h.test".into(),
                ..Default::default()
            });
        }
        old.shared.add_crawl_items([net::HistEntry {
            id: 7,
            host: "c.test".into(),
            ..Default::default()
        }]);
        old.shared.issues.lock().push(crate::scan::ScanIssue {
            id: 8,
            name: "old".into(),
            ..Default::default()
        });
        let data = project_snapshot(&mut old);

        let mut app = crate::App::new(net::Shared::in_memory());
        apply_project(&mut app, &data, true);
        assert_eq!(app.shared.ids.next_id.load(Ordering::SeqCst), 7, "history");
        assert_eq!(app.shared.ids.next_crawl.load(Ordering::SeqCst), 8, "crawl");
        assert_eq!(
            app.shared.ids.next_issue.load(Ordering::SeqCst),
            9,
            "issues"
        );
        let ids: Vec<u64> = app.shared.history.snapshot().iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![5, 6]);
        assert_eq!(app.shared.crawl.items.snapshot()[0].id, 7);
    }

    /// Saving must not deadlock (two locks of one mutex in a single statement
    /// hung every save) and must round-trip what it wrote.
    #[test]
    fn project_save_completes_and_restores() {
        let dir = std::env::temp_dir().join(format!("wp-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = p2;
            webprobe_core::scan_config::shared_config(&app.shared)
                .lock()
                .disabled_checks
                .insert("xss".into());
            webprobe_core::scan_config::shared_config(&app.shared)
                .lock()
                .disabled_insertion
                .insert("cookie".into());
            app.collab_state.lock().set_poll_secs(9);
            save_project(&mut app, true).unwrap();
            let saved = project::load(std::path::Path::new(&app.proj.path)).unwrap();
            assert_eq!(
                saved.ca_fingerprint.as_deref(),
                Some(app.shared.mitm.ca_fingerprint().as_str()),
                "CA recorded"
            );
            assert_eq!(
                app.shared.mitm.ca_fingerprint().len(),
                95,
                "SHA-256 as AA:BB:..."
            );
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            let cfg = webprobe_core::scan_config::shared_config(&fresh.shared)
                .lock()
                .clone();
            let _ = tx.send((
                cfg.disabled_checks.contains("xss"),
                cfg.disabled_insertion.contains("cookie"),
                fresh.collab_state.lock().poll_secs(),
                fresh.proj.status.clone(),
            ));
        });
        let (checks, points, poll, status) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished (no deadlock)");
        assert!(checks && points, "scanner settings restored ({status})");
        assert_eq!(poll, 9, "Collaborator poll interval restored");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S-05: Burp's upstream HTTP/2 setting is saved with the project and
    /// restored with it.
    #[test]
    fn project_http2_setting_round_trips() {
        let dir = std::env::temp_dir().join(format!("wp-http2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = p2;
            app.shared
                .conn
                .http2
                .store(false, std::sync::atomic::Ordering::SeqCst);
            save_project(&mut app, true).expect("project saves");
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            let _ = tx.send((
                fresh
                    .shared
                    .conn
                    .http2
                    .load(std::sync::atomic::Ordering::SeqCst),
                fresh.proj.status.clone(),
            ));
        });
        let (on, status) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished");
        assert!(!on, "http.http2.enable_http2 restored off ({status})");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Intruder's payload types and attack settings, and a match and
    /// replace rule's type, come back as they were saved.
    #[test]
    fn intruder_settings_and_rule_types_round_trip() {
        use webprobe_core::intruder::PayloadSource;
        use webprobe_core::rules::{CompiledMrRules, MrRule, MrScope};
        let dir = std::env::temp_dir().join(format!("wp-intr-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = path;
            app.intr.sets = vec![String::new()];
            app.intr.sources = vec![PayloadSource::NullPayloads {
                count: 7,
                indefinite: false,
            }];
            // #891: the set's processing rules, one of them off.
            app.intr.rules = vec![vec![
                webprobe_core::intruder::ProcessingRule {
                    enabled: false,
                    rule: webprobe_core::intruder::Processor::AddPrefix("p".into()),
                },
                webprobe_core::intruder::ProcessingRule::new(
                    webprobe_core::intruder::Processor::Md5,
                ),
            ]];
            let rules = app.intr.rules.clone();
            app.intr.x.settings.pool.max_concurrent = 2;
            app.intr.x.settings.grep_match.enabled = true;
            app.intr.update_host = false;
            let rule = MrRule {
                match_: "a".into(),
                replacement: "b".into(),
                ..MrRule::new(MrScope::RequestBody)
            };
            *app.shared.mr.request.lock() = std::sync::Arc::new(CompiledMrRules::new(vec![rule]));
            save_project(&mut app, true).expect("project saves");
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            assert_eq!(fresh.intr.rules, rules, "processing rules saved");
            let scope = fresh
                .shared
                .mr
                .request
                .lock()
                .rules()
                .first()
                .map(|r| r.scope);
            let _ = tx.send((
                fresh.intr.sources.clone(),
                fresh.intr.x.settings.clone(),
                fresh.intr.update_host,
                scope,
                fresh.proj.status.clone(),
            ));
        });
        let (sources, settings, update_host, scope, status) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished");
        assert_eq!(
            sources,
            [PayloadSource::NullPayloads {
                count: 7,
                indefinite: false
            }],
            "{status}"
        );
        assert_eq!(settings.pool.max_concurrent, 2);
        assert!(settings.grep_match.enabled);
        assert!(!update_host);
        assert_eq!(scope, Some(MrScope::RequestBody));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sequencer's requests and token location are in the project; the
    /// tokens captured from them are not.
    #[test]
    fn sequencer_requests_and_token_location_round_trip() {
        let dir = std::env::temp_dir().join(format!("wp-seq-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = path;
            app.sequencer.requests = vec![net::HistEntry {
                id: 4,
                method: "GET".into(),
                host: "seq.test".into(),
                port: 443,
                https: true,
                path: "/login".into(),
                req_raw: b"GET /login HTTP/1.1\r\nHost: seq.test\r\n\r\n"
                    .to_vec()
                    .into(),
                resp_raw: Some(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc\r\n\r\n"
                        .to_vec()
                        .into(),
                ),
                ..Default::default()
            }];
            app.sequencer.req_sel = Some(0);
            app.sequencer.loc = 2;
            app.sequencer.custom = crate::extract_form::ExtractForm {
                start_expr: "token=".into(),
                end_len: 7,
                ..crate::extract_form::ExtractForm::of_regex("token=(\\w+)")
            };
            app.sequencer.samples = vec![b"abc".to_vec()];
            save_project(&mut app, true).expect("project saves");
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            let seq = &fresh.sequencer;
            let _ = tx.send((
                seq.requests
                    .iter()
                    .map(|e| {
                        (
                            e.host.clone(),
                            e.path.clone(),
                            e.https,
                            e.resp_raw.is_some(),
                        )
                    })
                    .collect::<Vec<_>>(),
                seq.req_sel,
                seq.loc,
                seq.custom.clone(),
                seq.samples.len(),
                fresh.proj.status.clone(),
            ));
        });
        let (requests, sel, loc, custom, samples, status) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished");
        assert_eq!(
            requests,
            [("seq.test".to_string(), "/login".to_string(), true, true)],
            "{status}"
        );
        assert_eq!(
            (sel, loc, custom.regex.as_str(), samples),
            (Some(0), 2, "token=(\\w+)", 0)
        );
        assert_eq!((custom.start_expr.as_str(), custom.end_len), ("token=", 7));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #508: a save/restore round trip keeps the Repeater tab's
    /// < > history, the Logger rows' tool and history link, the Decoder's
    /// conversion stages, the Intruder attack's rows and Repeater's send
    /// options.
    #[test]
    fn a_burp_logger_capture_section_lays_over_the_capture_rules() {
        use crate::logger::CaptureFilter;
        let mut current = CaptureFilter::default();
        current.by_status_code.capture_5xx = false;
        // Burp 2026.11.3's section carries keys beside the rules (limits,
        // filter mode); they are read elsewhere and ignored here.
        let burp = serde_json::json!({
            "by_request_type": {"capture_only_in_scope_items": true},
            "by_tool": {"dropped": ["Scanner"]},
            "capture_memory_limit_mb": 100,
            "limit_request_response_size": {"capture_requests_up_to": "1MB"},
            "filter_mode": "SETTINGS"
        });
        let mut merged = serde_json::to_value(&current).unwrap();
        merge_json(&mut merged, &burp);
        let read: CaptureFilter = serde_json::from_value(merged).unwrap();
        assert!(read.by_request_type.capture_only_in_scope_items);
        assert_eq!(read.by_tool.dropped, vec!["Scanner"]);
        assert!(!read.by_status_code.capture_5xx, "an unnamed key stays");
        assert!(read.by_status_code.capture_2xx && read.capture_enabled);
    }

    #[test]
    fn repeater_history_logger_source_decoder_and_intruder_rows_round_trip() {
        use std::sync::Arc;
        use webprobe_core::intruder::AttackType;
        let mut app = crate::App::new(net::Shared::in_memory());
        app.shared.repeaters.lock().clear();
        app.shared.repeaters.lock().push(net::RepTab {
            id: 1,
            name: "tab".into(),
            host: "h.test".into(),
            port: 80,
            https: false,
            request: "GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".into(),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            result_line: "200 OK".into(),
            history: vec![
                net::RepHistoryEntry {
                    request: "GET /1 HTTP/1.1\r\n\r\n".into(),
                    response: net::RepHistoryEntry::kept(Some(b"HTTP/1.1 200\r\n\r\n")),
                    status: "200".into(),
                    request_body: None,
                }
                .into(),
                net::RepHistoryEntry {
                    request: "GET /2 HTTP/1.1\r\n\r\n".into(),
                    response: None,
                    status: "000".into(),
                    request_body: None,
                }
                .into(),
            ],
            hist_pos: 2,
            response_sources: Vec::new(),
            ws: None,
        });
        app.shared.push_history(net::HistEntry {
            id: 5,
            host: "h.test".into(),
            ..Default::default()
        });
        app.log.store.lock().logger.push(crate::logger::LogEntry {
            tool: "Proxy".into(),
            source: "proxy".into(),
            hist_id: Some(5),
            host: "h.test".into(),
            ..Default::default()
        });
        app.log.store.lock().logger.push(crate::logger::LogEntry {
            tool: "Repeater".into(),
            host: "h.test".into(),
            ..Default::default()
        });
        app.shared.ws.annotate(5, |a| a.highlight = Some(4));
        app.decoder.input = "a".into();
        let stages = vec![
            crate::tool_state::DecoderStage {
                bytes: b"b".to_vec(),
                hex: true,
                step: None,
                part: None,
            },
            crate::tool_state::DecoderStage {
                bytes: b"c".to_vec(),
                hex: false,
                step: Some(webprobe_core::steps::Step::plain("rot13")),
                part: Some((0, 1)),
            },
        ];
        app.decoder.chain = stages.clone();
        // A finished attack's one row, as the results window would show it.
        let run = webprobe_core::intruder_run::RunState::restored(
            webprobe_core::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\n\r\n").unwrap(),
            AttackType::Sniper,
            ("h.test".into(), 80, false),
            Default::default(),
            Vec::new(),
        );
        run.rows
            .lock()
            .push(Arc::new(webprobe_core::intruder_run::ResultRow {
                number: 1,
                payloads: vec![Some("x".into())],
                status: "200".into(),
                length: 21,
                ms: 5,
                error: false,
                attempts: 1,
                request: b"GET /?p=x HTTP/1.1\r\n\r\n".to_vec(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
                matches: vec![2],
                extracts: vec![None],
                reflected: vec![0],
                ..Default::default()
            }));
        app.intr.x.run = Some(run);
        app.intr.target = "http://h.test:80".into();
        app.repeater.update_cl = false;
        app.rops.follow = crate::repeater_ops::FollowMode::Always;
        app.rops.process_cookies = true;

        let data = project_snapshot(&mut app);
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);

        let reps = fresh.shared.repeaters.lock();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].history.len(), 2, "tab history restored");
        assert_eq!(reps[0].hist_pos, 2, "the live item is shown");
        assert_eq!(reps[0].history[0].request, "GET /1 HTTP/1.1\r\n\r\n");
        assert_eq!(
            reps[0].history[0].response.as_deref(),
            Some(&b"HTTP/1.1 200\r\n\r\n"[..])
        );
        assert!(reps[0].history[1].response.is_none());
        drop(reps);
        let logger = net::logger_rows(&fresh.shared);
        assert_eq!(logger[0].source, "proxy");
        assert_eq!(logger[0].hist_id, Some(5));
        assert_eq!(logger[1].source, "repeater", "derived from the tool");
        assert_eq!(fresh.decoder.chain, stages);
        assert_eq!(fresh.shared.ws.annotation(5).highlight, Some(4));
        let run = fresh
            .intr
            .x
            .run
            .as_ref()
            .expect("saved attack results restored");
        assert!(!run.is_running(), "the restored attack is finished");
        let rows = run.snapshot_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].payload_text(), "x");
        assert_eq!(rows[0].status, "200");
        assert_eq!(
            rows[0].response.as_deref(),
            Some(&b"HTTP/1.1 200 OK\r\n\r\n"[..])
        );
        assert!(!fresh.repeater.update_cl);
        assert_eq!(fresh.rops.follow, crate::repeater_ops::FollowMode::Always);
        assert!(fresh.rops.process_cookies);
    }

    /// Issue #518: an older project, or Restore defaults, carries no Repeater
    /// send options. Opening it must put follow mode and cookie processing
    /// back to the new-app defaults instead of keeping the previous project.
    #[test]
    fn legacy_project_resets_repeater_follow_and_cookies() {
        let mut app = crate::App::new(net::Shared::in_memory());
        app.repeater.update_cl = false;
        app.rops.follow = crate::repeater_ops::FollowMode::Always;
        app.rops.process_cookies = true;

        let mut legacy = project_snapshot(&mut app);
        legacy.repeater_options = None;
        apply_project(&mut app, &legacy, true);
        assert!(app.repeater.update_cl);
        assert_eq!(app.rops.follow, crate::repeater_ops::FollowMode::default(),);
        assert!(!app.rops.process_cookies);

        app.repeater.update_cl = false;
        app.rops.follow = crate::repeater_ops::FollowMode::Always;
        app.rops.process_cookies = true;
        let current = project_snapshot(&mut app);
        let reset = crate::project::with_default_settings(&current);
        assert!(reset.repeater_options.is_none());
        apply_project(&mut app, &reset, false);
        assert!(app.repeater.update_cl);
        assert_eq!(app.rops.follow, crate::repeater_ops::FollowMode::default(),);
        assert!(!app.rops.process_cookies);
    }

    /// #802: the three Repeater protocol flags survive a save and a restore,
    /// and an older project (no repeater options) puts them back to the
    /// defaults.
    #[test]
    fn repeater_protocol_flags_round_trip_and_reset() {
        let mut app = crate::App::new(net::Shared::in_memory());
        assert!(!app.rops.h2_alpn_override);
        assert!(app.rops.normalize_line_endings);
        assert!(!app.rops.enforce_protocol_in_redirections);
        app.rops.h2_alpn_override = true;
        app.rops.normalize_line_endings = false;
        app.rops.enforce_protocol_in_redirections = true;
        app.rops.unpack_responses = false;
        let saved = project_snapshot(&mut app);

        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &saved, false);
        assert!(fresh.rops.h2_alpn_override);
        assert!(!fresh.rops.normalize_line_endings && !fresh.rops.unpack_responses);
        assert!(fresh.rops.enforce_protocol_in_redirections);

        let mut legacy = saved.clone();
        legacy.repeater_options = None;
        apply_project(&mut fresh, &legacy, false);
        assert!(!fresh.rops.h2_alpn_override);
        assert!(fresh.rops.normalize_line_endings && fresh.rops.unpack_responses);
        assert!(!fresh.rops.enforce_protocol_in_redirections);
    }

    /// Issue #518: saved Intruder rows whose target no longer parses are
    /// left out with a log line, the same as an unparseable template.
    #[test]
    fn unparseable_intruder_target_logs_skipped_results() {
        use std::sync::Arc;
        use webprobe_core::intruder::AttackType;
        let mut app = crate::App::new(net::Shared::in_memory());
        let run = webprobe_core::intruder_run::RunState::restored(
            webprobe_core::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\n\r\n").unwrap(),
            AttackType::Sniper,
            ("h.test".into(), 80, false),
            Default::default(),
            Vec::new(),
        );
        run.rows
            .lock()
            .push(Arc::new(webprobe_core::intruder_run::ResultRow {
                number: 1,
                payloads: vec![Some("x".into())],
                status: "200".into(),
                length: 21,
                ms: 5,
                error: false,
                attempts: 1,
                request: b"GET /?p=x HTTP/1.1\r\n\r\n".to_vec(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
                matches: vec![2],
                extracts: vec![None],
                reflected: vec![0],
                ..Default::default()
            }));
        app.intr.x.run = Some(run);
        app.intr.target = "http://h.test:80".into();
        app.intr.req = "GET /?p=§1§ HTTP/1.1\r\n\r\n".into();
        let mut data = project_snapshot(&mut app);
        assert!(
            !data.intruder.results.is_empty(),
            "the finished attack's row was saved"
        );
        data.editors.intruder_target = "http://".into();
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        assert!(
            fresh.intr.x.run.is_none(),
            "an unparseable target does not restore the rows"
        );
        let logged = fresh.shared.events.lock().iter().any(|line| {
            line.contains("Saved Intruder results not restored") && line.contains("http://")
        });
        assert!(logged, "the skip is written to the event log");
    }

    /// Issue #518: a binary request in a Repeater tab's < > history survives
    /// a save and comes back as the exact bytes, not the lossy U+FFFD text.
    #[test]
    fn binary_repeater_history_preserves_raw_bytes() {
        let body = [0x00, 0xff, 0xfe, 0x41];
        let head = "POST /issue-518-hist HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let raw = [head.as_bytes(), &body].concat();
        webprobe_core::util::remember_binary_body(&raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.contains('\u{fffd}'));

        let mut app = crate::App::new(net::Shared::in_memory());
        app.shared.repeaters.lock().clear();
        app.shared.repeaters.lock().push(net::RepTab {
            id: 1,
            name: "tab".into(),
            host: "h.test".into(),
            port: 80,
            https: false,
            request: "GET /live HTTP/1.1\r\nHost: h.test\r\n\r\n".into(),
            response: None,
            result_line: String::new(),
            history: vec![
                net::RepHistoryEntry {
                    request: text.clone(),
                    response: net::RepHistoryEntry::kept(Some(b"HTTP/1.1 200 OK\r\n\r\n")),
                    status: "200".into(),
                    request_body: None,
                }
                .into(),
            ],
            hist_pos: 1,
            response_sources: Vec::new(),
            ws: None,
        });
        let data = project_snapshot(&mut app);
        let saved = data.repeaters[0].history[0]
            .request_body_b64
            .as_deref()
            .and_then(|b| webprobe_core::util::b64_decode(b).ok());
        assert_eq!(saved.as_deref(), Some(body.as_slice()));

        // A second body with the same lossy text takes the registry slot,
        // as a restart would have emptied it.
        let other = [head.as_bytes(), &[0x00, 0xfd, 0xfc, 0x41]].concat();
        assert_eq!(String::from_utf8_lossy(&other), text);
        webprobe_core::util::remember_binary_body(&other);
        assert_eq!(
            webprobe_core::util::restore_binary_body(text.as_bytes()),
            other
        );

        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        {
            let mut reps = fresh.shared.repeaters.lock();
            let req = reps[0].history[0].request.clone();
            reps[0].request = req;
            reps[0].hist_pos = 0;
        }
        let (id, req) = {
            let reps = fresh.shared.repeaters.lock();
            (reps[0].id, reps[0].request.clone())
        };
        fresh.repeater.sync_body(id, &req);
        assert_eq!(fresh.repeater.wire(id, &req), raw);
        assert_eq!(
            webprobe_core::util::restore_binary_body(req.as_bytes()),
            raw
        );
    }

    /// CodeRabbit review of #511: two history entries can read the same
    /// lossy text and hold different binary bodies; a save must keep each
    /// entry's own bytes, and the selected entry must replay its own, not
    /// the other's.
    #[test]
    fn colliding_history_bodies_keep_their_own_bytes() {
        let head = "POST /collide HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let raw1 = [head.as_bytes(), &[0x00, 0xff, 0xfe, 0x41]].concat();
        let raw2 = [head.as_bytes(), &[0x00, 0xfd, 0xfc, 0x41]].concat();
        let text = String::from_utf8_lossy(&raw1).into_owned();
        assert_eq!(String::from_utf8_lossy(&raw2), text);
        assert!(text.contains('\u{fffd}'));

        let mut app = crate::App::new(net::Shared::in_memory());
        app.shared.repeaters.lock().clear();
        app.shared.repeaters.lock().push(net::RepTab {
            id: 1,
            name: "tab".into(),
            host: "h.test".into(),
            port: 80,
            https: false,
            request: "GET /live HTTP/1.1\r\nHost: h.test\r\n\r\n".into(),
            response: None,
            result_line: String::new(),
            history: vec![
                net::RepHistoryEntry {
                    request: text.clone(),
                    response: None,
                    status: "200".into(),
                    request_body: Some(raw1[head.len()..].to_vec()),
                }
                .into(),
                net::RepHistoryEntry {
                    request: text.clone(),
                    response: None,
                    status: "201".into(),
                    request_body: Some(raw2[head.len()..].to_vec()),
                }
                .into(),
            ],
            hist_pos: 2,
            response_sources: Vec::new(),
            ws: None,
        });
        let data = project_snapshot(&mut app);
        let saved: Vec<Option<Vec<u8>>> = data.repeaters[0]
            .history
            .iter()
            .map(|h| {
                h.request_body_b64
                    .as_deref()
                    .and_then(|b| webprobe_core::util::b64_decode(b).ok())
            })
            .collect();
        assert_eq!(saved[0].as_deref(), Some(&raw1[head.len()..]));
        assert_eq!(saved[1].as_deref(), Some(&raw2[head.len()..]));

        // On restore each entry still holds its own bytes, and selecting
        // an entry (what the < > buttons do) sends exactly those.
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        let (id, bodies) = {
            let reps = fresh.shared.repeaters.lock();
            (
                reps[0].id,
                [
                    reps[0].history[0].request_body.clone(),
                    reps[0].history[1].request_body.clone(),
                ],
            )
        };
        assert_eq!(bodies[0].as_deref(), Some(&raw1[head.len()..]));
        assert_eq!(bodies[1].as_deref(), Some(&raw2[head.len()..]));
        for (entry, raw) in bodies.iter().zip([&raw1, &raw2]) {
            fresh.repeater.bodies.insert(id, entry.clone().unwrap());
            fresh.repeater.sync_body(id, &text);
            assert_eq!(fresh.repeater.wire(id, &text), *raw);
        }
    }

    /// Issue #518: editing Grep - Match after an attack finishes must not
    /// relabel the restored rows. The editor settings stay editable.
    #[test]
    fn edited_intruder_grep_settings_do_not_relabel_restored_rows() {
        use std::sync::Arc;
        use webprobe_core::intruder::AttackType;
        use webprobe_core::intruder_run::{AttackSettings, result_columns};
        let mut captured = AttackSettings::default();
        captured.grep_match.enabled = true;
        captured.grep_match.items = vec!["error".into()];
        let mut editor = AttackSettings::default();
        editor.grep_match.enabled = true;
        editor.grep_match.items = vec!["welcome".into()];

        let mut app = crate::App::new(net::Shared::in_memory());
        let run = webprobe_core::intruder_run::RunState::restored(
            webprobe_core::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\n\r\n").unwrap(),
            AttackType::Sniper,
            ("h.test".into(), 80, false),
            captured.clone(),
            Vec::new(),
        );
        run.rows
            .lock()
            .push(Arc::new(webprobe_core::intruder_run::ResultRow {
                number: 1,
                payloads: vec![Some("x".into())],
                status: "200".into(),
                length: 21,
                ms: 5,
                error: false,
                attempts: 1,
                request: b"GET /?p=x HTTP/1.1\r\n\r\n".to_vec(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\nerror".to_vec()),
                matches: vec![2],
                first_byte_ms: Some(3),
                why: "said".into(),
                comment: "look again".into(),
                highlight: Some(4),
                redirects: vec![webprobe_core::intruder_run::Redirected {
                    response: b"HTTP/1.1 302 Found\r\n\r\n\xff".to_vec(),
                    to: ("other.test".into(), 8443, true),
                    request: b"GET /next HTTP/1.1\r\n\r\n".to_vec(),
                }],
                ..Default::default()
            }));
        let before = run.snapshot_rows()[0].clone();
        app.intr.x.run = Some(run);
        app.intr.x.settings = editor.clone();
        app.intr.target = "http://h.test:80".into();
        app.intr.req = "GET /?p=§1§ HTTP/1.1\r\n\r\n".into();

        let data = project_snapshot(&mut app);
        assert_eq!(
            data.intruder
                .run_settings
                .as_ref()
                .map(|s| s.grep_match.items.clone()),
            Some(vec!["error".into()])
        );
        assert_eq!(
            data.intruder
                .settings
                .as_ref()
                .map(|s| s.grep_match.items.clone()),
            Some(vec!["welcome".into()])
        );

        let mut fresh = crate::App::new(net::Shared::in_memory());
        fresh.intr.x.settings.grep_match.items = vec!["nope".into()];
        apply_project(&mut fresh, &data, true);
        assert_eq!(fresh.intr.x.settings.grep_match.items, ["welcome"]);
        let restored = fresh
            .intr
            .x
            .run
            .as_ref()
            .expect("saved attack results restored");
        assert_eq!(restored.settings.grep_match.items, ["error"]);
        let after = restored.snapshot_rows()[0].clone();
        assert_eq!(after.redirects, before.redirects);
        assert_eq!((after.first_byte_ms, &after.why), (Some(3), &before.why));
        assert_eq!(
            (&after.comment[..], after.highlight),
            ("look again", Some(4))
        );
        let cols = result_columns(restored.shape(), &restored.settings);
        let cells = restored.snapshot_rows()[0].cells(restored.shape(), &restored.settings);
        let at = cols
            .iter()
            .position(|c| c == "error")
            .expect("error column");
        assert_eq!(cells[at], "2");
        assert!(!cols.iter().any(|c| c == "welcome"));

        // An older file has no captured settings: rows use the editor's.
        let mut older = data.clone();
        older.intruder.run_settings = None;
        let mut legacy = crate::App::new(net::Shared::in_memory());
        apply_project(&mut legacy, &older, true);
        let legacy_run = legacy.intr.x.run.as_ref().expect("rows still restore");
        assert_eq!(legacy_run.settings.grep_match.items, ["welcome"]);
        let legacy_cols = result_columns(legacy_run.shape(), &legacy_run.settings);
        assert!(legacy_cols.iter().any(|c| c == "welcome"));
        assert!(!legacy_cols.iter().any(|c| c == "error"));
    }

    /// Issue #506: the Settings page's client TLS certificate list survives
    /// a save/restore round trip, order and PEMs intact.
    #[test]
    fn client_certificate_list_round_trips() {
        use webprobe_core::net::ClientCertRule;
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        // #571: keys are saved only when the project opts in.
        app.shared
            .egress
            .embed_client_keys
            .store(true, Ordering::SeqCst);
        *app.shared.egress.client_certs.lock() = vec![
            ClientCertRule {
                host_pattern: "*.mtls.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                ..Default::default()
            },
            ClientCertRule {
                host_pattern: "exact.mtls.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: String::new(),
                ..Default::default()
            },
        ];
        let data = project_snapshot(&mut app);
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        let certs = fresh.shared.egress.client_certs.lock().clone();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].host_pattern, "*.mtls.test");
        assert_eq!(certs[0].cert_pem, cert_pem);
        assert_eq!(certs[0].key_pem, key_pem);
        assert_eq!(certs[1].host_pattern, "exact.mtls.test");
        assert!(certs[1].key_pem.is_empty(), "no key file: key in the cert");
        // And a settings-only restore clears the list with the page's own
        // defaults (Network section owns the certificates).
        let mut app2 = crate::App::new(net::Shared::in_memory());
        app2.shared.egress.client_certs.lock().push(ClientCertRule {
            host_pattern: "x.test".into(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            ..Default::default()
        });
        let snap = crate::settings_dialog::snapshot(&mut app2).unwrap();
        let defaults = project::with_section_defaults(&snap, project::SettingsSection::Network);
        assert!(defaults.proxy.client_certificates.is_empty());
    }

    /// Issue #571: by default a project saves the key's file path and not the
    /// key; the key comes back from the file. With the opt-in it is embedded,
    /// and a project from before (a key in the file, no opt-in) still loads.
    /// Throwaway keys only: generated by the test's own CA.
    #[test]
    fn client_certificate_keys_stay_out_of_the_project_by_default() {
        use webprobe_core::net::ClientCertRule;
        let dir = std::env::temp_dir().join(format!(
            "wp-571-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let key_file = dir.join("client.key");
        std::fs::write(&key_file, &key_pem).unwrap();
        let key_path = key_file.to_str().unwrap().to_string();
        *app.shared.egress.client_certs.lock() = vec![ClientCertRule {
            host_pattern: "mtls.test".into(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            cert_path: "/somewhere/client.pem".into(),
            key_path: key_path.clone(),
            key_from_project_path: false,
            key_keychain: String::new(),
        }];

        // Default: no key in the saved text, the paths are there.
        assert!(!app.shared.egress.embed_client_keys.load(Ordering::SeqCst));
        let data = project_snapshot(&mut app);
        let text = serde_json::to_string(&data).unwrap();
        assert!(!text.contains("PRIVATE KEY"), "key text in the project");
        assert!(data.proxy.client_certificates[0].key_pem.is_empty());
        assert_eq!(data.proxy.client_certificates[0].key_path, key_path);
        assert!(!data.proxy.embed_client_keys);
        assert!(project::client_certificate_notes(&data).is_empty());

        // Opening it reads the key from the file again.
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        assert_eq!(fresh.shared.egress.client_certs.lock()[0].key_pem, key_pem);

        // The key file is gone: the rule has no key and the user is told.
        std::fs::remove_file(&key_file).unwrap();
        let notes = project::client_certificate_notes(&data);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("mtls.test"));
        let mut gone = crate::App::new(net::Shared::in_memory());
        apply_project(&mut gone, &data, true);
        assert!(gone.shared.egress.client_certs.lock()[0].key_pem.is_empty());

        // Opt in: the key is embedded and the project holds it.
        app.shared
            .egress
            .embed_client_keys
            .store(true, Ordering::SeqCst);
        let embedded = project_snapshot(&mut app);
        assert!(embedded.proxy.embed_client_keys);
        assert_eq!(embedded.proxy.client_certificates[0].key_pem, key_pem);
        assert!(project::client_certificate_notes(&embedded).is_empty());
        let mut opted = crate::App::new(net::Shared::in_memory());
        apply_project(&mut opted, &embedded, true);
        assert!(opted.shared.egress.embed_client_keys.load(Ordering::SeqCst));
        assert_eq!(opted.shared.egress.client_certs.lock()[0].key_pem, key_pem);

        // A project from before: a cleartext key, no opt-in, no paths. It
        // still loads and works, with one warning about the cleartext key.
        let mut old = embedded.clone();
        old.proxy.embed_client_keys = false;
        old.proxy.client_certificates[0].key_path.clear();
        old.proxy.client_certificates[0].cert_path.clear();
        let notes = project::client_certificate_notes(&old);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("cleartext"));
        let mut loaded = crate::App::new(net::Shared::in_memory());
        apply_project(&mut loaded, &old, true);
        assert_eq!(loaded.shared.egress.client_certs.lock()[0].key_pem, key_pem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #698 b: opening someone else's project and saving it again must not
    /// copy a local key file into the saved project. A key re-read from a
    /// path the project named is never re-embedded, opt-in or not; the
    /// saved entry keeps the path, so the key loads again on the machine
    /// that has the file. A key the project itself carried round-trips.
    #[test]
    fn a_project_named_key_file_is_not_reembedded_on_save() {
        let dir = std::env::temp_dir().join(format!(
            "wp-698b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let key_file = dir.join("client.key");
        std::fs::write(&key_file, &key_pem).unwrap();
        let key_path = key_file.to_str().unwrap().to_string();

        // The incoming project: one entry naming the local key file, one
        // carrying its own key, opt-in on.
        let mut data = project_snapshot(&mut app);
        data.proxy.embed_client_keys = true;
        data.proxy.client_certificates = vec![
            project::ProjectClientCertificate {
                host: "named.test".into(),
                certificate_pem: cert_pem.clone(),
                key_pem: String::new(),
                cert_path: String::new(),
                key_path: key_path.clone(),
                key_keychain: String::new(),
            },
            project::ProjectClientCertificate {
                host: "own.test".into(),
                certificate_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                cert_path: String::new(),
                key_path: String::new(),
                key_keychain: String::new(),
            },
        ];
        let mut opened = crate::App::new(net::Shared::in_memory());
        apply_project(&mut opened, &data, true);
        assert_eq!(
            opened.shared.egress.client_certs.lock()[0].key_pem,
            key_pem,
            "the named file is read on open"
        );

        // Saving the opened project embeds nothing the file named.
        let saved = project_snapshot(&mut opened);
        assert!(saved.proxy.embed_client_keys);
        let named = &saved.proxy.client_certificates[0];
        assert!(
            named.key_pem.is_empty(),
            "a project-named key file was embedded"
        );
        assert!(!crate::project::has_private_key(&named.certificate_pem));
        assert_eq!(named.key_path, key_path);
        let own = &saved.proxy.client_certificates[1];
        assert_eq!(
            own.key_pem, key_pem,
            "the project's own key must round-trip"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #698 j: saving a project whose written snapshot holds client
    /// certificate keys raises the cleartext-keys warning (#698 f: from
    /// the snapshot, not the toggle), and the saved file round trips
    /// through disk - opening it brings the keys back.
    #[test]
    fn the_keys_save_warning_fires_and_the_saved_file_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "wp-698j-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("saved.burp");
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        app.shared
            .egress
            .client_certs
            .lock()
            .push(net::ClientCertRule {
                host_pattern: "mtls.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                ..Default::default()
            });
        app.shared
            .egress
            .embed_client_keys
            .store(true, Ordering::SeqCst);
        app.proj.path = path.to_str().unwrap().to_string();
        let _ = webprobe_core::notice::take_queued();
        save_project(&mut app, true).unwrap();
        let notices = webprobe_core::notice::take_queued();
        assert!(
            notices
                .iter()
                .any(|(level, text)| *level == webprobe_core::notice::Level::Warn
                    && text.contains("private keys as cleartext")),
            "save warning not raised: {notices:?}"
        );
        // The file on disk holds the key, and opening it brings it back.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("PRIVATE KEY"), "key not in the saved file");
        let loaded = project::load(&path).unwrap();
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &loaded, true);
        assert_eq!(fresh.shared.egress.client_certs.lock()[0].key_pem, key_pem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #690: a keychain-backed rule saves the keychain reference, never
    /// the secret, opt-in or not; opening the project resolves the
    /// reference through the machine's key store.
    #[test]
    fn a_keychain_backed_key_saves_the_reference_not_the_secret() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let reference =
            webprobe_core::keystore::new_client_cert_key_reference("kc.test", &cert_pem).unwrap();
        webprobe_core::keystore::key_store()
            .set(&reference, &key_pem)
            .unwrap();
        app.shared
            .egress
            .embed_client_keys
            .store(true, Ordering::SeqCst);
        app.shared
            .egress
            .client_certs
            .lock()
            .push(net::ClientCertRule {
                host_pattern: "kc.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                key_keychain: reference.clone(),
                ..Default::default()
            });
        let data = project_snapshot(&mut app);
        let entry = &data.proxy.client_certificates[0];
        assert_eq!(entry.key_keychain, reference);
        assert!(entry.key_pem.is_empty(), "keychain-backed key embedded");
        assert!(!crate::project::has_private_key(&entry.certificate_pem));
        let text = serde_json::to_string(&data).unwrap();
        assert!(!text.contains("PRIVATE KEY"), "secret in the project text");
        // Opening the saved text resolves the reference through the store
        // again (#1025: the text, re-parsed, not the in-memory snapshot).
        let reparsed: project::ProjectData = serde_json::from_str(&text).unwrap();
        assert_eq!(
            reparsed.proxy.client_certificates[0].key_keychain,
            reference
        );
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &reparsed, true);
        assert_eq!(fresh.shared.egress.client_certs.lock()[0].key_pem, key_pem);
    }

    /// Issue #571, the combined file: a certificate file that also holds the
    /// key. Without the opt-in the saved project has no private key block,
    /// and reopening reads the key back from the certificate path. Throwaway
    /// keys only.
    #[test]
    fn a_combined_certificate_and_key_file_does_not_leak_the_key() {
        let dir = std::env::temp_dir().join(format!(
            "wp-571b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let combined = format!("{cert_pem}\n{key_pem}");
        assert!(crate::project::has_private_key(&combined));
        let file = dir.join("both.pem");
        std::fs::write(&file, &combined).unwrap();
        let rule = net::ClientCertRule::from_files("mtls.test", file.to_str().unwrap(), "", "")
            .expect("a combined file loads");
        assert!(rule.key_pem.is_empty() && rule.key_path.is_empty());
        assert!(crate::project::has_private_key(&rule.cert_pem));
        *app.shared.egress.client_certs.lock() = vec![rule];

        // Default: the saved project has no private key block anywhere.
        let data = project_snapshot(&mut app);
        let text = serde_json::to_string(&data).unwrap();
        assert!(!text.contains("PRIVATE KEY"), "key text in the project");
        let saved = &data.proxy.client_certificates[0];
        assert!(saved.certificate_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(saved.cert_path, file.to_str().unwrap());
        assert!(project::client_certificate_notes(&data).is_empty());

        // Reopening reads the key back from the certificate path.
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        let back = fresh.shared.egress.client_certs.lock()[0].cert_pem.clone();
        assert_eq!(back, combined);
        assert!(webprobe_core::tls::client_identity(&back, "").is_ok());

        // The file is gone: no key, and the user is told.
        std::fs::remove_file(&file).unwrap();
        let notes = project::client_certificate_notes(&data);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("mtls.test"));

        // Opt-in embeds the whole text.
        app.shared
            .egress
            .embed_client_keys
            .store(true, Ordering::SeqCst);
        let embedded = project_snapshot(&mut app);
        assert!(crate::project::has_private_key(
            &embedded.proxy.client_certificates[0].certificate_pem
        ));

        // A project from before: the key in the certificate text, no path.
        let mut old = embedded.clone();
        old.proxy.embed_client_keys = false;
        old.proxy.client_certificates[0].cert_path.clear();
        let notes = project::client_certificate_notes(&old);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("cleartext"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #690: the add-certificate keychain option moves the key into the
    /// key store, marks the rule with the reference and drops the file
    /// path; the saved project then carries the reference, not the secret.
    #[test]
    fn add_certificate_keychain_option_moves_the_key_to_the_store() {
        let app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let mut rule = net::ClientCertRule {
            host_pattern: "mtls.test".into(),
            cert_pem,
            key_pem: key_pem.clone(),
            cert_path: "/c/cert.pem".into(),
            key_path: "/c/key.pem".into(),
            key_from_project_path: false,
            key_keychain: String::new(),
        };
        crate::tools::move_rule_key_to_key_store(&mut rule).unwrap();
        assert!(rule.key_path.is_empty());
        assert!(webprobe_core::keystore::client_cert_key_reference_matches(
            &rule.key_keychain,
            "mtls.test",
            &rule.cert_pem
        ));
        // The store holds the secret; the in-memory rule keeps its copy.
        assert_eq!(
            webprobe_core::keystore::key_store()
                .get(&rule.key_keychain)
                .as_deref(),
            Some(key_pem.as_str())
        );
        assert_eq!(rule.key_pem, key_pem);
    }

    /// #1021: a combined PEM (certificate and key in one file) is split:
    /// the key goes to the store, the rule keeps only the certificate, and
    /// a saved project carries neither key block nor secret.
    #[test]
    fn a_combined_pem_moves_its_key_to_the_store() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let mut rule = net::ClientCertRule {
            host_pattern: "combined.test".into(),
            cert_pem: format!("{cert_pem}\n{key_pem}"),
            cert_path: "/c/combined.pem".into(),
            ..Default::default()
        };
        crate::tools::move_rule_key_to_key_store(&mut rule).unwrap();
        assert!(!crate::project::has_private_key(&rule.cert_pem));
        assert!(crate::project::has_private_key(&rule.key_pem));
        let stored = webprobe_core::keystore::key_store()
            .get(&rule.key_keychain)
            .expect("key stored");
        assert!(crate::tls::client_identity(&rule.cert_pem, &stored).is_ok());
        app.shared.egress.client_certs.lock().push(rule.clone());
        let data = project_snapshot(&mut app);
        let text = serde_json::to_string(&data).unwrap();
        assert!(!text.contains("PRIVATE KEY"), "secret in the project text");
        let reparsed: project::ProjectData = serde_json::from_str(&text).unwrap();
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &reparsed, false);
        let back = fresh.shared.egress.client_certs.lock()[0].clone();
        assert!(crate::tls::client_identity(&back.cert_pem, &back.key_pem).is_ok());
        // An entry with no key at all is refused.
        let mut keyless = net::ClientCertRule {
            host_pattern: "nokey.test".into(),
            cert_pem,
            ..Default::default()
        };
        assert_eq!(
            crate::tools::move_rule_key_to_key_store(&mut keyless),
            Err(webprobe_core::keystore::KeyStoreError::NoSecret)
        );
    }

    /// #690: a PKCS#12 archive's key moves to the key store, so the project
    /// opens again with the archive gone and no password asked: the saved
    /// file carries the certificate and the reference, never the key or the
    /// archive password.
    #[test]
    fn a_pkcs12_key_in_the_store_reopens_without_the_archive_or_its_password() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let dir = std::env::temp_dir().join(format!("wp-690-p12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The key and certificate come from openssl itself, as in the engine's
        // PKCS#12 test: an older openssl (CI's) cannot read every PKCS#8 shape
        // the CA helper writes.
        let openssl = |args: &[&str]| {
            let out = std::process::Command::new("openssl")
                .current_dir(&dir)
                .args(args)
                .output()
                .expect("openssl runs");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=p12.test",
        ]);
        openssl(&[
            "pkcs12",
            "-export",
            "-inkey",
            "key.pem",
            "-in",
            "cert.pem",
            "-out",
            "client.p12",
            "-passout",
            "pass:p12-archive-pass",
        ]);
        let p12 = dir.join("client.p12");
        let mut rule = net::ClientCertRule::from_files(
            "p12.test",
            p12.to_str().unwrap(),
            "",
            "p12-archive-pass",
        )
        .unwrap();
        crate::tools::move_rule_key_to_key_store(&mut rule).unwrap();
        app.shared.egress.client_certs.lock().push(rule);
        let text = serde_json::to_string(&project_snapshot(&mut app)).unwrap();
        assert!(!text.contains("PRIVATE KEY"), "key in the project text");
        assert!(
            !text.contains("p12-archive-pass"),
            "password in the project text"
        );
        // The archive is gone; the store still has the key.
        std::fs::remove_dir_all(&dir).unwrap();
        let reparsed: project::ProjectData = serde_json::from_str(&text).unwrap();
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &reparsed, false);
        let back = fresh.shared.egress.client_certs.lock()[0].clone();
        assert_eq!(back.host_pattern, "p12.test");
        assert!(crate::tls::client_identity(&back.cert_pem, &back.key_pem).is_ok());
    }

    /// #886 items 5 and 7: a reset that left the rules in place (another
    /// page's) adds no copy of a kept rule, and a key the user picked stays
    /// user-picked after the reset re-read it.
    #[test]
    fn restoring_kept_keys_adds_no_copy_and_keeps_the_key_source() {
        let app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        {
            let mut rules = app.shared.egress.client_certs.lock();
            rules.push(net::ClientCertRule {
                host_pattern: "p12.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                cert_path: "/c/client.p12".into(),
                ..Default::default()
            });
            rules.push(net::ClientCertRule {
                host_pattern: "picked.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                key_path: "/c/picked-key.pem".into(),
                key_from_project_path: false,
                ..Default::default()
            });
        }
        let (other_cert, _) = app.shared.mitm.client_certificate("other").unwrap();
        {
            let mut rules = app.shared.egress.client_certs.lock();
            // #1107 review: a user-picked certificate file that carries its key.
            rules.push(net::ClientCertRule {
                host_pattern: "both.test".into(),
                cert_pem: format!("{cert_pem}\n{key_pem}"),
                cert_path: "/c/both.pem".into(),
                ..Default::default()
            });
            // Same host and key path, another certificate, from the project.
            rules.push(net::ClientCertRule {
                host_pattern: "picked.test".into(),
                cert_pem: other_cert.clone(),
                key_pem: key_pem.clone(),
                key_path: "/c/picked-key.pem".into(),
                key_from_project_path: true,
                ..Default::default()
            });
        }
        let kept = crate::project_io::keep_unrecoverable_client_keys(&app);
        // The reset re-read the picked keys through the project path.
        app.shared.egress.client_certs.lock()[1].key_from_project_path = true;
        app.shared.egress.client_certs.lock()[2].key_from_project_path = true;
        for _ in 0..2 {
            let again = crate::project_io::keep_unrecoverable_client_keys(&app);
            assert_eq!(crate::project_io::restore_kept_client_keys(&app, again), 0);
        }
        assert_eq!(crate::project_io::restore_kept_client_keys(&app, kept), 0);
        let rules = app.shared.egress.client_certs.lock();
        assert_eq!(rules.len(), 4, "no copies after repeated resets");
        assert!(
            !rules[1].key_from_project_path,
            "the picked key stays user-picked"
        );
        assert!(
            !rules[2].key_from_project_path,
            "a picked certificate file with its key stays user-picked"
        );
        assert!(
            rules[3].key_from_project_path,
            "another certificate with the same host and key path stays the project's"
        );
    }

    /// #1024: a keychain-backed rule survives a settings reset with its
    /// reference, and putting it back never replaces a keyless rule for the
    /// same host that has another certificate (#1107 review).
    #[test]
    fn restore_defaults_keeps_a_keychain_rule_and_other_certificates() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let (other_cert, _) = app.shared.mitm.client_certificate("other").unwrap();
        let reference = "keychain:client-cert-key/kc.test/ab/cd".to_string();
        app.shared
            .egress
            .client_certs
            .lock()
            .push(net::ClientCertRule {
                host_pattern: "kc.test".into(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                key_keychain: reference.clone(),
                ..Default::default()
            });
        let kept = crate::project_io::keep_unrecoverable_client_keys(&app);
        assert_eq!(kept.len(), 1);
        let current = crate::project_io::project_snapshot(&mut app);
        let reset = crate::project::with_section_defaults(
            &current,
            crate::project::SettingsSection::Network,
        );
        crate::project_io::apply_project(&mut app, &reset, false);
        // A keyless rule for the same host with another certificate, as a
        // config file installs.
        app.shared
            .egress
            .client_certs
            .lock()
            .push(net::ClientCertRule {
                host_pattern: "KC.test".into(),
                cert_pem: other_cert.clone(),
                ..Default::default()
            });
        assert_eq!(crate::project_io::restore_kept_client_keys(&app, kept), 1);
        let rules = app.shared.egress.client_certs.lock();
        assert_eq!(rules.len(), 2, "{} rules", rules.len());
        assert!(
            rules.iter().any(|r| r.cert_pem == other_cert),
            "the other certificate stays"
        );
        let back = rules.iter().find(|r| r.cert_pem == cert_pem).unwrap();
        assert_eq!(back.key_keychain, reference);
        assert!(!back.key_pem.is_empty());
    }

    /// #1112: a reset publishes the certificate list with the kept rules
    /// already in it: a connection looking the host up while resets run
    /// always finds the kept key.
    #[test]
    fn a_reset_never_publishes_the_list_without_the_kept_keys() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        // No file to come back from: kept across a reset.
        app.shared
            .egress
            .client_certs
            .lock()
            .push(net::ClientCertRule {
                host_pattern: "kept.test".into(),
                cert_pem,
                key_pem,
                ..Default::default()
            });
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let (looks, misses) = (
            std::sync::Arc::new(AtomicUsize::new(0)),
            std::sync::Arc::new(AtomicUsize::new(0)),
        );
        let looking = std::sync::Arc::new(AtomicBool::new(false));
        let reader = {
            let (shared, stop, looks, misses, looking) = (
                app.shared.clone(),
                stop.clone(),
                looks.clone(),
                misses.clone(),
                looking.clone(),
            );
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    looking.store(true, Ordering::SeqCst);
                    let rule = net::client_cert_rule_for(&shared, "kept.test");
                    looking.store(false, Ordering::SeqCst);
                    if rule.is_none_or(|r| r.key_pem.is_empty()) {
                        misses.fetch_add(1, Ordering::SeqCst);
                    }
                    looks.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        // Review: every reset holds its window open until the reader is in a
        // lookup, so each window is sampled (with the gate the lookup waits
        // for the reset; without it, it runs and sees the reset list).
        let reader_in_a_lookup = || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !looking.load(Ordering::SeqCst) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the reader never looked"
                );
                std::thread::yield_now();
            }
        };
        for _ in 0..25 {
            let n = crate::project_io::reset_keeping_client_keys(&mut app, |app| {
                let current = crate::project_io::project_snapshot(app);
                let reset = crate::project::with_section_defaults(
                    &current,
                    crate::project::SettingsSection::Network,
                );
                crate::project_io::apply_project(app, &reset, false);
                reader_in_a_lookup();
                std::thread::sleep(std::time::Duration::from_millis(5));
                Ok(())
            })
            .unwrap();
            assert_eq!(n, 1, "the key is put back each time");
        }
        stop.store(true, Ordering::SeqCst);
        reader.join().unwrap();
        assert!(looks.load(Ordering::SeqCst) > 0);
        assert_eq!(
            misses.load(Ordering::SeqCst),
            0,
            "a lookup saw the list without the kept key"
        );
    }

    /// #698 c: Restore defaults keeps the in-memory client-certificate keys
    /// that have no file to come back from (PKCS#12 archives, legacy
    /// file-less entries); keys that reload from a file are not kept.
    #[test]
    fn restore_defaults_keeps_unrecoverable_client_keys() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let rule = |host: &str, cert_path: &str, key_path: &str| net::ClientCertRule {
            host_pattern: host.into(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            key_from_project_path: false,
            key_keychain: String::new(),
        };
        {
            let mut rules = app.shared.egress.client_certs.lock();
            rules.push(rule("p12.test", "/c/client.p12", ""));
            // #886 item 1: a key file that is there and holds the key.
            let dir = std::env::temp_dir().join(format!("wp-reset-keys-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let key_file = dir.join("key.pem");
            std::fs::write(&key_file, &key_pem).unwrap();
            rules.push(rule("file.test", "/c/cert.pem", key_file.to_str().unwrap()));
        }
        let kept = crate::project_io::keep_unrecoverable_client_keys(&app);
        assert_eq!(kept.len(), 1);
        // A Network-page reset clears the certificate list...
        let current = crate::project_io::project_snapshot(&mut app);
        let reset = crate::project::with_section_defaults(
            &current,
            crate::project::SettingsSection::Network,
        );
        crate::project_io::apply_project(&mut app, &reset, false);
        assert!(app.shared.egress.client_certs.lock().is_empty());
        // ...and the kept key comes back with its material.
        let n = crate::project_io::restore_kept_client_keys(&app, kept);
        assert_eq!(n, 1);
        let rules = app.shared.egress.client_certs.lock();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].host_pattern, "p12.test");
        assert!(!rules[0].key_pem.is_empty());
    }

    /// Issue #519: `--config-file` client certificates stay in front of the
    /// project's when a project is restored or applied, and a second pass
    /// does not stack another copy. Covers `restore_project` (startup, the
    /// recovery prompt, Settings > Restore project) and `apply_project`
    /// (Open, New project, settings import), including a project file that
    /// already contains the config-file rules.
    #[test]
    fn config_file_message_options_survive_opening_a_project() {
        // A project with Burp's defaults for the interception switches.
        let mut other = crate::App::new(net::Shared::in_memory());
        let data = project_snapshot(&mut other);

        let mut app = crate::App::new(net::Shared::in_memory());
        app.proj.config_trees = vec![serde_json::json!({"proxy": {
            "intercept_client_requests": {
                "do_intercept": false,
                "automatically_update_content_length_header_when_the_request_is_edited": false
            }
        }, "logger": {"capture_filter": {"capture_memory_limit_mb": 7}}})];
        // Open, New project and the start chooser all end in apply_project.
        apply_project(&mut app, &data, true);
        let edits = net::incoming_request_edits(&app.shared);
        assert!(!edits.intercept_requests && !edits.update_request_length);
        assert!(edits.update_response_length, "a key the file lacks stays");
        // The view settings of the file are put back too.
        assert_eq!(app.log.store.lock().logger.memory_limit, 7 * 1024 * 1024);
        assert_eq!(app.proj.config_trees.len(), 1, "kept for the next open");
    }

    #[test]
    fn config_client_certs_survive_project_restore() {
        use webprobe_core::net::ClientCertRule;
        let dir = std::env::temp_dir().join(format!(
            "wp-cfg-certs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json");

        let mut app = crate::App::new(net::Shared::in_memory());
        let (cert_pem, key_pem) = app.shared.mitm.client_certificate("client").unwrap();
        let rule = |host: &str| ClientCertRule {
            host_pattern: host.into(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            ..Default::default()
        };
        let from_config = vec![rule("*.from-config.test"), rule("api.from-config.test")];
        let project_rule = rule("project.mtls.test");
        *app.shared.egress.client_certs.lock() = vec![project_rule.clone()];
        let data = project_snapshot(&mut app);
        project::save(&path, &data).unwrap();

        let mut fresh = crate::App::new(net::Shared::in_memory());
        fresh.proj.path = path.to_string_lossy().into_owned();
        fresh.proj.config_client_certs = from_config.clone();
        fresh
            .shared
            .egress
            .client_certs
            .lock()
            .push(rule("stale.test"));

        let hosts = |app: &crate::App| -> Vec<String> {
            app.shared
                .egress
                .client_certs
                .lock()
                .iter()
                .map(|c| c.host_pattern.clone())
                .collect()
        };
        let expect = vec![
            "*.from-config.test".to_string(),
            "api.from-config.test".to_string(),
            "project.mtls.test".to_string(),
        ];
        restore_project(&mut fresh, true);
        assert_eq!(hosts(&fresh), expect, "restore keeps config certs first");
        assert_eq!(
            fresh.shared.egress.client_certs.lock()[0].cert_pem,
            cert_pem
        );
        restore_project(&mut fresh, true);
        assert_eq!(
            hosts(&fresh),
            expect,
            "a second restore does not duplicate config certs"
        );

        let mut other = crate::App::new(net::Shared::in_memory());
        *other.shared.egress.client_certs.lock() = vec![rule("other.mtls.test")];
        let other_data = project_snapshot(&mut other);
        let other_expect = vec![
            "*.from-config.test".to_string(),
            "api.from-config.test".to_string(),
            "other.mtls.test".to_string(),
        ];
        apply_project(&mut fresh, &other_data, true);
        apply_project(&mut fresh, &other_data, true);
        assert_eq!(
            hosts(&fresh),
            other_expect,
            "apply_project (open / new) keeps one config-file copy in front"
        );
        apply_project(&mut fresh, &other_data, false);
        assert_eq!(
            hosts(&fresh),
            other_expect,
            "a settings-only apply keeps the config-file certificates"
        );

        let mut baked = crate::App::new(net::Shared::in_memory());
        let mut absorbed = from_config.clone();
        absorbed.push(project_rule);
        *baked.shared.egress.client_certs.lock() = absorbed;
        let baked_data = project_snapshot(&mut baked);
        apply_project(&mut fresh, &baked_data, true);
        apply_project(&mut fresh, &baked_data, true);
        assert_eq!(
            hosts(&fresh),
            expect,
            "config rules already stored in the project stay a single leading copy"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #508: the display filters and the Organizer / Comparer view
    /// survive a save. The Organizer status menu is egui memory (issue #271)
    /// and is not part of this.
    #[test]
    fn display_filters_and_organizer_comparer_view_round_trip() {
        let mut app = crate::App::new(net::Shared::in_memory());
        let f = &mut app.hist.filter;
        f.text = "admin".into();
        f.regex = true;
        f.case_sensitive = true;
        f.negative = true;
        f.method = "POST".into();
        f.status = "500".into();
        f.mime = "JSON".into();
        f.in_scope_only = true;
        f.enabled = false;
        f.show_css = true;
        f.show_images = true;
        f.hide_specific = false;
        f.hide_items = "php".into();
        f.hide_without_response = true;
        f.only_parameterized = true;
        f.show_status = [false, true, false, true];
        // #1666: the source boxes (Proxy, Scanner, Crawler).
        f.show_sources = [true, false, true];
        f.by_method.show_options = false;
        f.open = true;
        app.log.filter.methods.show_head = false;
        app.target.site_filter.rules.by_method.show_put = false;
        app.org.by_method.show_other = false;
        app.log.filter.text = "api".into();
        app.log.filter.tool = Some("Repeater".into());
        app.log.filter.status_class = Some(4);
        app.log.filter.mime = "json".into();
        app.log.filter.ticks.in_scope_only = true;
        app.log.filter.ticks.only_notes = true;
        app.log.store.lock().on = false;
        app.target.site_filter.text = "shop".into();
        app.target.site_filter.in_scope_only = true;
        app.target.site_filter.hide_unrequested = true;
        {
            let organizer_slot = app.shared.organizer();
            let mut org = organizer_slot.lock();
            let cid = org.add_collection("Later");
            let id = org.add("Saved", "", "GET /login HTTP/1.1\r\n\r\n", "", 1);
            if let Some(item) = org.items.iter_mut().find(|i| i.id == id) {
                item.collection = cid;
            }
            drop(org);
            app.org.coll = cid;
            app.org.sel = Some(id);
            app.org.search = "login".into();
            app.org.tab = 1;
        }
        app.comparer.items = vec!["left".into(), "right".into()];
        app.comparer.sel1 = Some(0);
        app.comparer.sel2 = Some(1);
        app.comparer.sync = true;
        app.comparer.hex = false;
        app.comparer.unit_label = "Characters";
        app.comparer.window = Some((0, 1, false));

        let data = project_snapshot(&mut app);
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);

        let g = &fresh.hist.filter;
        assert_eq!(g.text, "admin");
        assert!(g.regex && g.in_scope_only && !g.enabled);
        assert!(g.case_sensitive && g.negative);
        assert_eq!(
            (g.method.as_str(), g.status.as_str(), g.mime.as_str()),
            ("POST", "500", "JSON")
        );
        assert!(g.show_css && g.show_images && !g.hide_specific);
        assert_eq!(g.hide_items, "php");
        assert!(g.hide_without_response && g.only_parameterized);
        assert_eq!(g.show_status, [false, true, false, true]);
        assert_eq!(g.show_sources, [true, false, true]);
        assert!(!g.by_method.show_options && g.by_method.show_get);
        assert_eq!(fresh.log.filter.methods, app.log.filter.methods);
        assert_eq!(fresh.target.site_filter.rules, app.target.site_filter.rules);
        assert_eq!(fresh.org.by_method, app.org.by_method);
        assert!(!g.open, "the settings popup is not a saved view");
        assert_eq!(fresh.log.filter.text, "api");
        assert_eq!(fresh.log.filter.tool.as_deref(), Some("Repeater"));
        assert_eq!(fresh.log.filter.status_class, Some(4));
        assert_eq!(fresh.log.filter.mime, "json");
        assert_eq!(fresh.log.filter.ticks, app.log.filter.ticks);
        assert!(!fresh.log.store.lock().on, "Logging on is part of that bar");
        assert_eq!(fresh.target.site_filter.text, "shop");
        assert!(
            fresh.target.site_filter.in_scope_only && fresh.target.site_filter.hide_unrequested
        );
        assert_eq!(fresh.org.search, "login");
        assert_eq!(fresh.org.tab, 1);
        assert_eq!(
            fresh.org.tab_coll, fresh.org.coll,
            "the restored tab stays with the restored collection"
        );
        assert_eq!(fresh.org.sel, Some(1), "the saved item stays selected");
        let name = fresh
            .shared
            .organizer()
            .lock()
            .collections
            .iter()
            .find(|c| c.id == fresh.org.coll)
            .map(|c| c.name.clone());
        assert_eq!(name.as_deref(), Some("Later"));
        assert_eq!(fresh.comparer.items, ["left", "right"]);
        assert_eq!(
            (fresh.comparer.sel1, fresh.comparer.sel2),
            (Some(0), Some(1))
        );
        assert!(fresh.comparer.sync);
        assert_eq!(fresh.comparer.unit_label, "Characters");
        assert!(!fresh.comparer.hex);
        assert_eq!(fresh.comparer.window, Some((0, 1, false)));
        assert!(
            fresh.comparer.result.is_none() && !fresh.comparer.is_comparing(),
            "opening a project does not wait for the comparison"
        );
        assert!(
            project_snapshot(&mut fresh).comparer_view.window_open,
            "a save before the Comparer is looked at keeps the window"
        );
        fresh
            .comparer
            .compare_reopened(&eframe::egui::Context::default());
        crate::background_job::tests::wait_for(|| {
            fresh.comparer.take_compared();
            fresh.comparer.result.as_ref().map(|_| ())
        });
        assert_eq!(fresh.comparer.window, Some((0, 1, false)));
        assert!(
            fresh.comparer.sync && !fresh.comparer.hex,
            "the saved view is kept"
        );
        assert_eq!(fresh.comparer.unit_label, "Characters");
    }

    /// A restore is a project switch: when the saved project had no comparison
    /// window, a window left open in the previous project must not survive.
    #[test]
    fn comparer_window_clears_when_restored_project_has_none() {
        let mut source = crate::App::new(net::Shared::in_memory());
        source.comparer.items = vec!["left".into(), "right".into()];
        source.comparer.sel1 = Some(0);
        source.comparer.sel2 = Some(1);
        // No window set: the snapshot records `window_open: false`.
        let data = project_snapshot(&mut source);

        let mut app = crate::App::new(net::Shared::in_memory());
        app.comparer.window = Some((0, 1, false));
        app.comparer.diff_cursor = [None; 3];
        app.comparer.result = Some(
            crate::compare::compare(b"one two", b"one three", crate::compare::Unit::Words).into(),
        );
        app.comparer.scroll = egui::Vec2::new(12.0, 34.0);

        apply_project(&mut app, &data, true);

        assert!(app.comparer.window.is_none(), "stale window cleared");
        assert!(app.comparer.result.is_none(), "stale result cleared");
        assert_eq!(
            app.comparer.scroll,
            egui::Vec2::ZERO,
            "stale scroll cleared"
        );
    }

    /// Issue #508: an Extension payload set's last fetched list is stored on
    /// the set, which is how every other payload set is saved.
    #[test]
    fn fetched_extension_payloads_round_trip_with_the_project() {
        use webprobe_core::intruder::{self, PayloadSource};
        let mut app = crate::App::new(net::Shared::in_memory());
        app.intr.sources = vec![
            PayloadSource::Extension {
                provider: "gen".into(),
                payloads: Vec::new(),
            },
            PayloadSource::NullPayloads {
                count: 2,
                indefinite: false,
            },
        ];
        let fetched = vec![
            PayloadSource::Extension {
                provider: "gen".into(),
                payloads: vec!["alpha".into(), "beta".into()],
            },
            PayloadSource::NullPayloads {
                count: 2,
                indefinite: false,
            },
        ];
        intruder::remember_extension_payloads(&mut app.intr.sources, &fetched);
        let data = project_snapshot(&mut app);
        let mut fresh = crate::App::new(net::Shared::in_memory());
        apply_project(&mut fresh, &data, true);
        assert_eq!(
            fresh.intr.sources,
            vec![
                PayloadSource::Extension {
                    provider: "gen".into(),
                    payloads: vec!["alpha".into(), "beta".into()],
                },
                PayloadSource::NullPayloads {
                    count: 2,
                    indefinite: false
                },
            ]
        );
    }

    /// Organizer collections and their items survive a save/restore round
    /// trip (review finding: no round-trip test covered them).
    #[test]
    fn organizer_collections_round_trip() {
        const RAW: &[u8] = b"POST /raw HTTP/1.1\r\n\r\n\xff\xfe";
        let dir = std::env::temp_dir().join(format!("wp-org-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = p2;
            let (coll, kept, moved) = {
                let organizer_slot = app.shared.organizer();
                let mut org = organizer_slot.lock();
                let coll = org.add_collection("Auth bugs");
                org.set_collection_description(coll, "login flow notes");
                let kept = org.add("Login", "auth flow", "POST /login HTTP/1.1", "200 OK", 10);
                let moved = org.add("Upload", "", "POST /up HTTP/1.1", "201", 20);
                org.move_item(moved, coll);
                // #1878: a binary message is saved as its bytes.
                org.add_exchange("Raw", "", RAW, RAW, 30, ("h", 80, false));
                (coll, kept, moved)
            };
            save_project(&mut app, true).unwrap();
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            let organizer_slot = fresh.shared.organizer();
            let org = organizer_slot.lock();
            let raw = org.items.last().unwrap();
            assert_eq!((raw.request_bytes(), raw.response_bytes()), (RAW, RAW));
            let _ = tx.send((
                org.collections
                    .iter()
                    .find(|c| c.id == coll)
                    .map(|c| (c.name.clone(), c.description.clone())),
                org.get(kept).map(|i| i.collection),
                org.get(moved).map(|i| i.collection),
                org.next_collection_id,
                coll,
            ));
        });
        let (meta, kept_c, moved_c, next_id, coll) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished (no deadlock)");
        assert_eq!(
            meta,
            Some(("Auth bugs".to_string(), "login flow notes".to_string())),
            "collection name + About text restored"
        );
        assert_eq!(kept_c, Some(0), "Inbox item stays in the Inbox");
        assert_eq!(moved_c, Some(coll), "moved item keeps its collection");
        assert!(next_id > coll, "next collection id survives the restore");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D-CEO-02: deleting a collection moves its items to the Inbox, and
    /// the moved items (id, note, request/response evidence) survive a
    /// save/restore round trip.
    #[test]
    fn organizer_delete_moves_items_to_inbox_and_they_persist() {
        let dir = std::env::temp_dir().join(format!("wp-org-del-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        std::thread::spawn(move || {
            let mut app = crate::App::new(net::Shared::in_memory());
            app.proj.path = p2;
            let item_id = {
                let organizer_slot = app.shared.organizer();
                let mut org = organizer_slot.lock();
                let coll = org.add_collection("Auth bugs");
                let id = org.add("Login", "auth flow", "POST /login HTTP/1.1", "200 OK", 10);
                org.move_item(id, coll);
                assert!(org.remove_collection(coll));
                assert_eq!(org.get(id).unwrap().collection, 0);
                id
            };
            save_project(&mut app, true).unwrap();
            let mut fresh = crate::App::new(net::Shared::in_memory());
            fresh.proj.path = app.proj.path.clone();
            restore_project(&mut fresh, true);
            let organizer_slot = fresh.shared.organizer();
            let org = organizer_slot.lock();
            let _ = tx.send(org.get(item_id).map(|i| {
                (
                    i.collection,
                    i.note.clone(),
                    i.request.clone(),
                    i.response.clone(),
                )
            }));
        });
        let item = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("save/restore finished (no deadlock)");
        let _ = std::fs::remove_dir_all(&dir);
        let (collection, note, request, response) =
            item.expect("item survives collection deletion and reload");
        assert_eq!(collection, 0, "reloaded into the Inbox");
        assert_eq!(note, "auth flow", "note preserved");
        assert_eq!(
            &*request, "POST /login HTTP/1.1",
            "request evidence preserved"
        );
        assert_eq!(&*response, "200 OK", "response evidence preserved");
    }
}

#[cfg(test)]
mod scope_table_tests {
    use crate::net;

    /// UG-19: the switch keeps the prefix as it is written, and admits the
    /// host's subdomains and nothing that only looks like one.
    #[test]
    fn include_subdomains_keeps_the_prefix_and_admits_only_subdomains() {
        use super::{prefix_of, set_prefix};
        for prefix in [
            "https://corp.test/app",
            "corp.test",
            "http://corp.test:8080",
        ] {
            let mut rule = net::ScopeRule::include(prefix, false);
            assert_eq!(prefix_of(&rule), None);
            set_prefix(&mut rule, prefix, true);
            assert_eq!(prefix_of(&rule), Some((prefix.to_string(), true)));
            set_prefix(&mut rule, prefix, false);
            let kept = webprobe_core::burp_config::burp_prefix_of(&rule);
            assert_eq!(kept, Some((prefix.to_string(), false)));
        }
        let mut rule = net::ScopeRule::include("", false);
        set_prefix(&mut rule, "https://corp.test/app", true);
        let scope = net::ScopeRules::new(vec![rule]);
        for (url, inside) in [
            ("https://corp.test/app", true),
            ("https://a.b.corp.test/app/x", true),
            ("https://a.corp.test/other", false),
            ("https://evilcorp.test/app", false),
            ("https://evil.test/?u=corp.test/app", false),
        ] {
            assert_eq!(scope.in_scope(url), inside, "{url}");
        }
        // An expression of the user's own is not taken for one.
        let own = net::ScopeRule::include(".*corp", true);
        assert_eq!(prefix_of(&own), None);
    }

    /// #1698: Escape closes "Edit scope rule" and the Load window.
    #[test]
    fn escape_closes_the_scope_dialogs() {
        let shared = net::Shared::in_memory();
        let ctx = eframe::egui::Context::default();
        let mut st = super::ScopeTablesUi {
            editing: Some(super::ScopeEdit {
                index: 0,
                original: Default::default(),
                draft: Default::default(),
            }),
            ..Default::default()
        };
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            super::scope_rule_dialog(ui.ctx(), &shared, &mut st)
        });
        assert!(st.editing.is_none());

        let ctx = eframe::egui::Context::default();
        st.load_into = Some(true);
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            super::scope_load_window(ui.ctx(), &mut st)
        });
        assert!(st.load_into.is_none());
    }

    fn fresh_file(name: &str, body: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wp-scope-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.txt");
        std::fs::write(&path, body).unwrap();
        path
    }

    /// #953 acceptance, through the Load path (the worker's read, then the
    /// import into the shared scope): a 3-URL file adds 3 include rules (a
    /// byte-order mark, a comment, a blank line and a non-URL are not
    /// rules), loading it again adds none, and a matching exclude rule
    /// still wins.
    #[test]
    fn loading_a_url_file_adds_one_rule_per_url_and_exclude_wins() {
        let shared = net::Shared::in_memory();
        *shared.scope.lock() = net::ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        let path = fresh_file(
            "load",
            "\u{feff}https://app.test/api\n# engagement scope\n\nhttp://10.0.0.5:8080/\nhttps://cdn.test\nnot a url\n".as_bytes(),
        );
        let p = path.display().to_string();
        let out = super::finish_load(&shared, net::read_url_list(&path), true, &p).unwrap();
        assert_eq!(
            out,
            net::UrlListImport {
                added: 3,
                present: 0,
                bad: 1
            }
        );
        let again = super::finish_load(&shared, net::read_url_list(&path), true, &p).unwrap();
        assert_eq!((again.added, again.present), (0, 3));
        assert_eq!(
            super::import_message(again, true, "file").0,
            crate::feedback::Level::Info
        );

        let ex = super::import_url_list(&shared, "https://app.test/api/admin", false, "clipboard");
        assert_eq!(ex.added, 1);
        let scope = shared.scope.lock();
        assert_eq!(scope.advanced_rules().len(), 4);
        let adv = net::ScopeRules::with_advanced(Vec::new(), scope.advanced_rules().to_vec(), true);
        assert!(adv.in_scope("https://app.test/api/users"));
        assert!(
            !adv.in_scope("https://app.test/api/admin/x"),
            "exclude wins"
        );
        assert!(!adv.in_scope("https://other.test/"));
        drop(scope);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

        assert!(
            super::finish_load(
                &shared,
                net::read_url_list(std::path::Path::new("/nonexistent/x")),
                true,
                "x"
            )
            .is_none()
        );
    }

    /// #953 review: an imported URL whose rule is there but disabled stays
    /// disabled; the rule's side is part of what makes it the same.
    #[test]
    fn importing_a_present_url_keeps_its_rule_disabled() {
        let shared = net::Shared::in_memory();
        let mut off = net::AdvancedScopeRule::from_url("https://a.test/x", true).unwrap();
        off.enabled = false;
        *shared.scope.lock() = net::ScopeRules::with_advanced(Vec::new(), vec![off.clone()], true);
        let out = super::import_url_list(&shared, "https://a.test/x\n", true, "clipboard");
        assert_eq!((out.added, out.present), (0, 1));
        assert_eq!(shared.scope.lock().advanced_rules(), [off]);
        let out = super::import_url_list(&shared, "https://a.test/x\n", false, "clipboard");
        assert_eq!(out.added, 1, "the exclude rule is a different rule");
    }

    /// The Scope page without the advanced control: an include and an
    /// exclude list, each with Add and Paste URL of its own.
    #[test]
    fn the_simple_scope_has_burps_two_lists() {
        use eframe::egui;
        let mut app = crate::App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let frame = |app: &mut crate::App, events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 900.0),
                )),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| super::scope_editor(app, ui));
            let texts: Vec<(String, egui::Pos2)> = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some((
                        t.galley.text().to_string(),
                        t.visual_bounding_rect().center(),
                    )),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            texts
        };
        // Click the first (include) or second (exclude) button of a name.
        let click = |app: &mut crate::App, name: &str, nth: usize| {
            frame(app, vec![]);
            let texts = frame(app, vec![]);
            let named = texts.iter().filter(|(t, _)| t == name);
            let pos = named.map(|(_, p)| *p).nth(nth).expect("the button shows");
            frame(app, vec![egui::Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                let button = egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                };
                frame(app, vec![button]);
            }
        };
        let rules = |app: &crate::App| -> Vec<(bool, String)> {
            let scope = app.shared.scope.lock();
            let of = |r: &net::ScopeRule| {
                let shown = super::prefix_of(r).map_or_else(|| r.pattern.clone(), |p| p.0);
                (r.include, shown)
            };
            scope.rules().iter().map(of).collect()
        };
        click(&mut app, "Paste URL", 1);
        let list = "https://a.test/logout?x=1\nb.test".to_string();
        frame(&mut app, vec![egui::Event::Paste(list)]);
        let excluded = [
            (false, "https://a.test/logout".to_string()),
            (false, "b.test".to_string()),
        ];
        assert_eq!(rules(&app), excluded);
        // Add: the new row has the keyboard, so typing goes into it.
        click(&mut app, "Add", 0);
        frame(&mut app, vec![]);
        frame(&mut app, vec![egui::Event::Text("https://a.test/".into())]);
        let enter = |pressed| egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(&mut app, vec![enter(true)]);
        frame(&mut app, vec![enter(false)]);
        frame(&mut app, vec![]);
        assert_eq!(rules(&app)[2], (true, "https://a.test/".to_string()));
        let scope = app.shared.scope.lock();
        assert!(scope.in_scope("https://a.test/x") && !scope.in_scope("https://a.test/logout"));
    }

    /// A host that was typed is that host; what else was typed, and a rule
    /// that was there before, stay as they are.
    #[test]
    fn a_typed_host_is_not_looked_for_in_other_names() {
        let rule = |text: &str| net::ScopeRule::include(text, false);
        let before = [rule("old.test")];
        let typed = vec![rule("old.test"), rule("10.0.0.5"), rule("/admin")];
        let rules = super::hosts_as_prefixes(typed, &before);
        assert!(rules[0] == rule("old.test") && rules[2] == rule("/admin"));
        let scope = net::ScopeRules::new(vec![rules[1].clone()]);
        assert!(scope.in_scope("https://10.0.0.5:8443/a"));
        assert!(!scope.in_scope("http://10.0.0.50/"));
        assert!(!scope.in_scope("http://x.test/?ip=10.0.0.5"));
    }

    /// #953 review: Edit writes only onto the rule it opened with.
    #[test]
    fn an_edit_is_not_saved_over_a_changed_rule() {
        let shared = net::Shared::in_memory();
        let rule = net::AdvancedScopeRule::from_url("https://a.test/", true).unwrap();
        *shared.scope.lock() = net::ScopeRules::with_advanced(Vec::new(), vec![rule.clone()], true);
        let mut draft = rule.clone();
        draft.include = false;
        let edit = super::ScopeEdit {
            index: 0,
            original: rule.clone(),
            draft: draft.clone(),
        };
        assert!(super::replace_rule(&shared, &edit));
        assert_eq!(
            shared.scope.lock().advanced_rules(),
            [draft.clone()],
            "moved to Exclude"
        );
        assert!(
            !super::replace_rule(&shared, &edit),
            "the rule is no longer the original"
        );
    }

    /// #953 review: a file past the limit is refused.
    #[test]
    fn an_oversized_url_file_is_refused() {
        let path = fresh_file(
            "big",
            &vec![b'a'; usize::try_from(net::URL_LIST_MAX_BYTES).unwrap() + 1],
        );
        assert!(net::read_url_list(&path).is_err());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}

pub(crate) fn facts(ui: &mut Ui, rows: &[(&str, &str)]) {
    egui::Grid::new("facts")
        .num_columns(2)
        .striped(crate::ui_prefs::striped())
        .show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).size(12.5).color(theme::ink_faint()));
                ui.label(
                    RichText::new(*v)
                        .monospace()
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
                ui.end_row();
            }
        });
}

/// Logs a client-certificate keychain entry the store could not delete.
/// The host and the reference can come from a project file, so control
/// characters are escaped and cannot forge extra event-log lines (review of
/// #1096).
pub(crate) fn log_orphaned_key(
    app: &App,
    host: &str,
    reference: &str,
    e: webprobe_core::keystore::KeyStoreError,
) {
    app.shared.log(&format!(
        "Client certificate for {}: {e}; remove keychain entry {} by hand",
        host.escape_debug(),
        reference.escape_debug()
    ));
}

/// #690: the desktop add-certificate flow's keychain option. Moves the
/// rule's private key into the active key store, marks the rule with the
/// reference (saved projects carry the reference, not the key) and drops
/// the key's file path. The in-memory copy stays for the run. Compiled
/// for feature builds and tests: the checkbox that calls it is a
/// `keychain`-feature UI element.
///
/// A combined PEM (certificate and key in one file) is split first: the key
/// blocks move to the store and the rule keeps only the certificate (#1021).
/// The reference is per rule, from the host and the certificate's SHA-256,
/// so two rules for one host keep separate entries (#1023).
#[cfg(any(feature = "keychain", test))]
pub(crate) fn move_rule_key_to_key_store(
    rule: &mut net::ClientCertRule,
) -> Result<(), webprobe_core::keystore::KeyStoreError> {
    let combined = rule.key_pem.is_empty() && crate::project::has_private_key(&rule.cert_pem);
    let key_pem = if combined {
        crate::project::private_key_blocks(&rule.cert_pem)
    } else {
        rule.key_pem.clone()
    };
    if key_pem.is_empty() {
        return Err(webprobe_core::keystore::KeyStoreError::NoSecret);
    }
    let cert_pem = if combined {
        crate::project::strip_private_keys(&rule.cert_pem)
    } else {
        rule.cert_pem.clone()
    };
    let reference =
        webprobe_core::keystore::new_client_cert_key_reference(&rule.host_pattern, &cert_pem)
            .ok_or(webprobe_core::keystore::KeyStoreError::NoCertificate)?;
    webprobe_core::keystore::key_store().set(&reference, &key_pem)?;
    rule.cert_pem = cert_pem;
    rule.key_pem = key_pem;
    rule.key_keychain = reference;
    rule.key_path.clear();
    Ok(())
}

#[cfg(test)]
mod legacy_tls_host_tests {
    #[test]
    fn the_box_is_one_host_per_line_without_blanks() {
        assert_eq!(
            super::legacy_host_lines(" old.test \n\n*.plant.example\n"),
            ["old.test", "*.plant.example"]
        );
        assert!(super::legacy_host_lines("\n  \n").is_empty());
    }

    /// #1709: the text above the list says what the running build can do.
    #[test]
    fn the_hint_names_the_old_suites_this_build_has() {
        let hint = super::legacy_hosts_hint();
        if webprobe_core::net::legacy_tls::AVAILABLE {
            assert!(
                hint.contains("(RC4, 3DES, IDEA, SEED, Camellia among them)"),
                "{hint}"
            );
            assert!(
                hint.contains("never offered to a host that is not listed"),
                "{hint}"
            );
        } else {
            assert!(hint.contains("without the legacy-tls feature"), "{hint}");
            assert!(!hint.contains("RC4"), "{hint}");
        }
    }
}

#[cfg(test)]
#[path = "options_named_tests.rs"]
mod options_named_tests;
