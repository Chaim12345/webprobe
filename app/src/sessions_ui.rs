//! Session handling: the cookie jar, session rules and macros.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::saved_items::{Kind, SavedAction, has_fixed_value};

use crate::App;
use crate::background_job::Job;
use crate::net;
use crate::net::session_trace::{MAX_TRACES, Step, Trace};
use crate::saved_items_ui::{Act, SavedItems};
use crate::theme::{self};
use crate::tools::hint;
use crate::widgets::{RowAct, RowMenu, settled, typed};

/// The macro editor: the name being edited and the request text.
pub struct MacroEditor {
    pub name: String,
    pub request: String,
    /// "Test macro", and "run" on a macro of the list.
    pub test: crate::macro_editor::TestRun,
    pub run: Job<()>,
    /// The request the sessions tracer shows.
    pub traced: Option<std::sync::Arc<Trace>>,
}

impl Default for MacroEditor {
    fn default() -> Self {
        MacroEditor {
            name: "Macro 1".to_string(),
            // Empty: a prefilled example host would get real traffic from Test macro.
            request: String::new(),
            test: Default::default(),
            run: Job::default(),
            traced: None,
        }
    }
}

/// Burp's Sessions > Cookie jar: which tools' responses update the jar, which
/// tools' requests get its cookies, and the jar's contents ("Open cookie jar").
fn cookie_jar_panel(app: &mut App, ui: &mut Ui) {
    ui.label(
        RichText::new("Cookie jar")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    hint(
        ui,
        "WebProbe keeps a cookie jar of the cookies set by the applications you visit. Session handling uses it to keep tool requests in session.",
    );
    let mut jar = app.shared.session.cookie_jar.lock().clone();
    let before = jar.clone();
    let tool_row = |ui: &mut Ui, label: &str, list: &mut Vec<String>| {
        // Wraps at a narrow width instead of running past the pane (#391).
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
            for tool in crate::cookie_jar::TOOLS {
                let mut on = list.iter().any(|t| t == tool);
                if ui.checkbox(&mut on, tool).changed() {
                    if on {
                        list.push(tool.to_string());
                    } else {
                        list.retain(|t| t != tool);
                    }
                }
            }
        });
    };
    tool_row(
        ui,
        "Monitor the following tools' traffic to update the cookie jar:",
        &mut jar.update_from,
    );
    tool_row(
        ui,
        "Use cookies from the cookie jar in requests made by:",
        &mut jar.apply_to,
    );
    let clear_id = egui::Id::unique("confirm_clear_cookie_jar");
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(webprobe_core::util::plurals(format!(
                "{} cookie(s)",
                jar.cookies.len()
            )))
            .size(12.5)
            .color(theme::ink_dim()),
        );
        if ui
            .add_enabled(
                !jar.cookies.is_empty(),
                egui::Button::new("Clear cookie jar"),
            )
            .clicked()
        {
            crate::confirm::open(ui.ctx(), clear_id);
        }
        let n = jar.cookies.len();
        if crate::confirm::show(ui.ctx(), clear_id, || {
            crate::confirm::Confirm::remove("Clear cookie jar", n, "cookie", "cookies")
        }) {
            jar.cookies.clear();
            jar.expired.clear();
        }
    });
    let mut remove = None;
    if !jar.cookies.is_empty() {
        let mut menu = RowMenu::new("cookie_jar");
        egui::ScrollArea::vertical()
            .id_salt("cookie_jar_rows")
            .max_height(180.0)
            .show(ui, |ui| {
                egui::Grid::new("cookie_jar")
                    .striped(crate::ui_prefs::striped())
                    .num_columns(7)
                    .spacing([14.0, 3.0])
                    .show(ui, |ui| {
                        // Fixed widths: a truncating label in a grid otherwise shrinks
                        // to a few characters.
                        const WIDTHS: [f32; 6] = [170.0, 110.0, 130.0, 220.0, 50.0, 150.0];
                        for (head, w) in ["Domain", "Path", "Name", "Value", "Secure", "Expires"]
                            .iter()
                            .zip(WIDTHS)
                        {
                            ui.add_sized(
                                [w, 16.0],
                                egui::Label::new(
                                    RichText::new(*head).size(12.0).color(theme::ink_faint()),
                                )
                                .halign(egui::Align::Min),
                            );
                        }
                        ui.label("");
                        ui.end_row();
                        for (i, cookie) in jar.cookies.iter().enumerate() {
                            let mut col = 0;
                            let mut cell = |ui: &mut Ui, text: String| {
                                ui.add_sized(
                                    [WIDTHS[col], 18.0],
                                    egui::Label::new(
                                        RichText::new(text).size(12.5).color(theme::ink()),
                                    )
                                    .truncate()
                                    .halign(egui::Align::Min),
                                );
                                col += 1;
                            };
                            cell(
                                ui,
                                if cookie.host_only {
                                    cookie.domain.clone()
                                } else {
                                    format!(".{}", cookie.domain)
                                },
                            );
                            cell(ui, cookie.path.clone());
                            cell(ui, cookie.name.clone());
                            cell(ui, cookie.value.chars().take(60).collect());
                            cell(
                                ui,
                                if cookie.secure {
                                    "Yes".into()
                                } else {
                                    String::new()
                                },
                            );
                            cell(
                                ui,
                                cookie
                                    .expires
                                    .map(crate::timefmt::display_time)
                                    .unwrap_or_else(|| "Session".into()),
                            );
                            if ui.small_button("Remove").clicked() {
                                remove = Some(i);
                            }
                            menu.row(ui, i, || format!("{}={}", cookie.name, cookie.value));
                            ui.end_row();
                        }
                    });
            });
        if let Some(chosen) = menu.show(ui, jar.cookies.len(), RowAct::PLAIN) {
            remove = Some(chosen.row);
        }
    }
    if let Some(i) = remove {
        jar.cookies.remove(i);
    }
    // Add or overwrite a cookie by hand (Burp's cookie jar editor): the host
    // and a Set-Cookie style value, stored under the same rules as a response.
    let mut added = None;
    ui.horizontal(|ui| {
        let id = egui::Id::unique("cookie_jar_add");
        let (mut host, mut value): (String, String) =
            ui.data_mut(|d| d.get_temp(id)).unwrap_or_default();
        ui.add(
            egui::TextEdit::singleline(&mut host)
                .hint_text("host")
                .desired_width(160.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut value)
                .hint_text("name=value; Path=/")
                .desired_width(280.0),
        );
        if ui
            .add_enabled(
                !host.trim().is_empty() && value.contains('='),
                egui::Button::new("Add cookie"),
            )
            .clicked()
        {
            added = Some((host.trim().to_string(), value.trim().to_string()));
            value.clear();
        }
        ui.data_mut(|d| d.insert_temp(id, (host, value)));
    });
    if let Some((host, value)) = added {
        let ok = app.shared.session.cookie_jar.lock().set_cookie(
            &host,
            "/",
            &value,
            crate::util::now_secs(),
        );
        if !ok {
            crate::feedback::toast(
                crate::feedback::Level::Warn,
                "Cookie rejected: it needs a name, and a Domain must cover the host",
            );
        }
    }
    if jar != before {
        // Only the user's edits are written back: cookies the proxy stored
        // since this frame began must not be lost.
        let mut live = app.shared.session.cookie_jar.lock();
        live.update_from = jar.update_from;
        live.apply_to = jar.apply_to;
        if jar.expired.is_empty() {
            live.expired.clear();
        }
        if jar.cookies.len() != before.cookies.len() {
            live.cookies
                .retain(|c| jar.cookies.contains(c) || !before.cookies.contains(c));
        }
    }
}

// ================= Sessions and macros =================

fn small(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(theme::ink_faint()));
}

/// A session rule's URL and parameter scope, and which cookies and
/// parameters its action updates.
fn rule_scope(ui: &mut Ui, rule: &mut net::SessionRule) {
    use net::UrlScope;
    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        small(ui, "URL scope:");
        let shown = match &rule.urls {
            UrlScope::All => 0,
            UrlScope::Target => 1,
            UrlScope::Own(_) => 2,
        };
        let names = ["All URLs", "Target scope", "Custom scope"];
        let mut chosen = shown;
        egui::ComboBox::from_id_salt("url_scope")
            .selected_text(names[shown])
            .width(120.0)
            .show_ui(ui, |ui| {
                for (i, name) in names.iter().enumerate() {
                    ui.selectable_value(&mut chosen, i, *name);
                }
            });
        if chosen != shown {
            rule.urls = match chosen {
                0 => UrlScope::All,
                1 => UrlScope::Target,
                _ => UrlScope::Own(net::ScopeRules::default()),
            };
        }
        small(ui, "Only with parameters:");
        name_list(ui, "named_params", "any", &mut rule.named_params);
        let takes_params = matches!(rule.action.as_str(), "run macro" | "check session");
        if takes_params || rule.action == "use cookie jar" {
            small(ui, "Update cookies:");
            name_filter(ui, "cookies", &mut rule.cookies);
        }
        if takes_params {
            small(ui, "Update parameters:");
            name_filter(ui, "params", &mut rule.params);
        }
    });
    if let UrlScope::Own(scope) = &mut rule.urls {
        ui.horizontal(|ui| {
            ui.add_space(24.0);
            ui.vertical(|ui| own_scope(ui, scope));
        });
    }
}

/// How "check session" validates, beside the text it looks for.
fn check_how(ui: &mut Ui, rule: &mut net::SessionRule, macros: &[String]) {
    let invalid = rule.check_how.expression(&rule.check).err();
    let how = &mut rule.check_how;
    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        small(ui, "Look in:");
        ui.checkbox(&mut how.in_headers, "Headers");
        ui.checkbox(&mut how.in_body, "Body");
        ui.checkbox(&mut how.in_redirect, "URL of a redirect");
        ui.checkbox(&mut how.regex, "Regex");
        ui.checkbox(&mut how.case_sensitive, "Case-sensitive");
        if invalid.is_some() {
            ui.colored_label(theme::bad(), "not a valid expression");
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        small(ui, "Check with:");
        const THIS: &str = "This request";
        let shown = Some(how.by_macro.as_str()).filter(|m| !m.is_empty());
        egui::ComboBox::from_id_salt("check_by")
            .selected_text(shown.unwrap_or(THIS).to_string())
            .width(190.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut how.by_macro, String::new(), THIS);
                for name in macros {
                    ui.selectable_value(&mut how.by_macro, name.clone(), name);
                }
            });
        ui.checkbox(&mut how.stop_if_valid, "If valid, apply no further rules");
        if !how.by_macro.is_empty() {
            small(ui, "Check every");
            let count = egui::DragValue::new(&mut how.every).range(1..=10_000);
            let hint = "After a valid result, this many requests pass before the next check.";
            ui.add(count.suffix(" requests")).on_hover_text(hint);
        }
    });
}

/// A comma-separated list of names; a comma is not eaten while typing.
fn name_list(ui: &mut Ui, id: &str, hint: &str, names: &mut Vec<String>) {
    let id = ui.make_persistent_id(id);
    let read = |text: &str| {
        let names = text.split(',').map(str::trim).filter(|n| !n.is_empty());
        Some(names.map(str::to_string).collect())
    };
    typed(
        ui,
        id,
        names,
        |n| n.join(", "),
        read,
        |ui, text| {
            let edit = egui::TextEdit::singleline(text);
            ui.add(edit.desired_width(130.0).hint_text(hint))
        },
    );
}

fn name_filter(ui: &mut Ui, id: &str, filter: &mut net::NameFilter) {
    ui.push_id(id, |ui| {
        egui::ComboBox::from_id_salt("which")
            .selected_text(if filter.only { "Only" } else { "All except" })
            .width(80.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut filter.only, false, "All except");
                ui.selectable_value(&mut filter.only, true, "Only");
            });
        name_list(ui, "names", "none", &mut filter.names);
    });
}

/// The editor of a custom scope, of a session rule or a live task: URL
/// prefixes, or with advanced scope control a protocol and an expression each
/// for host, port and file.
pub(crate) fn own_scope(ui: &mut Ui, scope: &mut net::ScopeRules) {
    use webprobe_core::burp_config::{burp_prefix_of, prefix_pattern};
    let mut advanced_mode = scope.advanced_mode();
    let mut simple = scope.rules().to_vec();
    let mut advanced = scope.advanced_rules().to_vec();
    let mut changed = ui
        .checkbox(&mut advanced_mode, "Use advanced scope control")
        .changed();
    let mut remove = None;
    let sense = |ui: &mut Ui, enabled: &mut bool, include: &mut bool| {
        let mut changed = ui.checkbox(enabled, "").changed();
        let word = if *include { "Include" } else { "Exclude" };
        if ui
            .button(word)
            .on_hover_text("Switch between include and exclude")
            .clicked()
        {
            *include = !*include;
            changed = true;
        }
        changed
    };
    let field = |ui: &mut Ui, text: &mut String, hint: &str, width: f32| {
        ui.add(
            egui::TextEdit::singleline(text)
                .desired_width(width)
                .hint_text(hint)
                .font(egui::TextStyle::Monospace),
        )
        .changed()
    };
    let removed = |ui: &mut Ui| ui.button("x").on_hover_text("Remove").clicked();
    if advanced_mode {
        for (i, rule) in advanced.iter_mut().enumerate() {
            ui.push_id(i, |ui| {
                ui.horizontal(|ui| {
                    changed |= sense(ui, &mut rule.enabled, &mut rule.include);
                    let before = rule.protocol;
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(before.label())
                        .width(70.0)
                        .show_ui(ui, |ui| {
                            for p in net::ScopeProtocol::ALL {
                                ui.selectable_value(&mut rule.protocol, p, p.label());
                            }
                        });
                    changed |= rule.protocol != before;
                    changed |= field(ui, &mut rule.host, "host", 190.0);
                    changed |= field(ui, &mut rule.port, "port", 60.0);
                    changed |= field(ui, &mut rule.file, "file", 190.0);
                    if removed(ui) {
                        remove = Some(i);
                    }
                });
            });
        }
    } else {
        for (i, rule) in simple.iter_mut().enumerate() {
            ui.push_id(i, |ui| {
                ui.horizontal(|ui| {
                    changed |= sense(ui, &mut rule.enabled, &mut rule.include);
                    let (mut prefix, mut subdomains) =
                        burp_prefix_of(rule).unwrap_or_else(|| (rule.pattern.clone(), false));
                    let mut edited = field(ui, &mut prefix, "https://example.com/path", 330.0);
                    edited |= ui.checkbox(&mut subdomains, "Subdomains").changed();
                    if edited {
                        changed = true;
                        // A prefix that is not a URL yet is kept as typed.
                        rule.is_regex =
                            prefix.starts_with("http://") || prefix.starts_with("https://");
                        rule.pattern = if rule.is_regex {
                            prefix_pattern(&prefix, subdomains)
                        } else {
                            prefix
                        };
                    }
                    if removed(ui) {
                        remove = Some(i);
                    }
                });
            });
        }
    }
    if let Some(i) = remove {
        changed = true;
        if advanced_mode {
            advanced.remove(i);
        } else {
            simple.remove(i);
        }
    }
    if ui.button("Add URL").clicked() {
        changed = true;
        if advanced_mode {
            advanced.push(net::AdvancedScopeRule {
                enabled: true,
                include: true,
                protocol: net::ScopeProtocol::Any,
                host: String::new(),
                port: String::new(),
                file: String::new(),
            });
        } else {
            simple.push(net::ScopeRule::include("", false));
        }
    }
    if changed {
        *scope = net::ScopeRules::with_advanced(simple, advanced, advanced_mode);
    }
}

/// The sessions tracer: the requests that went through the rules while it is
/// open, and what each rule did to the chosen one.
fn tracer(app: &mut App, ui: &mut Ui) {
    let shared = app.shared.clone();
    let tracer = &shared.session.tracer;
    let on = tracer.is_on();
    let traces = if on { tracer.traces() } else { Vec::new() };
    ui.horizontal_wrapped(|ui| {
        let label = if on {
            "Close sessions tracer"
        } else {
            "Open sessions tracer"
        };
        if ui.button(label).clicked() {
            tracer.set_on(!on);
            if on {
                tracer.clear();
                app.shell.macro_ed.traced = None;
            }
        }
        if on && ui.button("Clear").clicked() {
            tracer.clear();
            app.shell.macro_ed.traced = None;
        }
    });
    if !on {
        return;
    }
    hint(
        ui,
        &format!(
            "Shows what the rules do to each request while this is open. The last {MAX_TRACES} requests are kept, and are not saved with the project."
        ),
    );
    if traces.is_empty() {
        small(ui, "No request has gone through the rules yet.");
        return;
    }
    let chosen = &mut app.shell.macro_ed.traced;
    egui::ScrollArea::vertical()
        .id_salt("session_traces")
        .max_height(140.0)
        .show(ui, |ui| {
            for trace in &traces {
                let is_chosen = (chosen.as_ref()).is_some_and(|c| std::sync::Arc::ptr_eq(c, trace));
                if ui.selectable_label(is_chosen, trace_line(trace)).clicked() {
                    *chosen = Some(trace.clone());
                }
            }
        });
    let Some(trace) = chosen else { return };
    ui.add_space(4.0);
    egui::ScrollArea::vertical()
        .id_salt("session_trace_steps")
        .max_height(320.0)
        .show(ui, |ui| {
            request_text(ui, "Request before the rules", &trace.request);
            for (i, step) in trace.steps.iter().enumerate() {
                ui.push_id(i, |ui| {
                    small(ui, &step_line(step));
                    for note in &step.notes {
                        small(ui, &format!("    {note}"));
                    }
                    if let Some(request) = &step.request {
                        request_text(ui, "Request after this rule", request);
                    }
                });
            }
            if let Some(why) = &trace.error {
                small(ui, &format!("Not sent: {why}"));
            }
        });
}

/// "12:03:44  Scanner  GET /account  app.example  2 of 3 rules used".
fn trace_line(trace: &Trace) -> String {
    let first = trace.request.split(|b| *b == b'\r' || *b == b'\n').next();
    let first = String::from_utf8_lossy(first.unwrap_or_default());
    let first = first
        .rsplit_once(" HTTP/")
        .map_or(&*first, |(line, _)| line);
    let used = trace.steps.iter().filter(|s| s.skipped.is_none()).count();
    format!(
        "{}  {}  {}  {}  {used} of {} rules used",
        crate::timefmt::display_time(trace.time),
        trace.tool,
        first.chars().take(100).collect::<String>(),
        trace.host,
        trace.steps.len()
    )
}

fn step_line(step: &Step) -> String {
    let what = match (step.skipped, &step.request) {
        (Some(why), _) => format!("not used: {why}"),
        (None, Some(_)) => "changed the request".to_string(),
        (None, None) => "left the request as it was".to_string(),
    };
    format!("{} ({}): {what}", step.rule, step.action)
}

/// A request that opens under its title.
fn request_text(ui: &mut Ui, title: &str, request: &[u8]) {
    egui::CollapsingHeader::new(RichText::new(title).size(12.0)).show(ui, |ui| {
        let text = String::from_utf8_lossy(request).replace('\r', "");
        ui.add(egui::Label::new(RichText::new(text).monospace().size(12.0)).selectable(true));
    });
}

/// #2111: give the rule an action from the library, or save the one it has.
fn saved_actions_of(
    ui: &mut Ui,
    saved: &mut SavedItems,
    at: usize,
    rule: &mut net::SessionRule,
    macros: &[String],
) {
    const KIND: Kind = Kind::SessionAction;
    match saved.show(ui, KIND, at, has_fixed_value(rule)) {
        Some(Act::Use(name)) => {
            saved.status = match saved.library().load::<SavedAction>(KIND, &name) {
                Ok(action) => {
                    action.put_into(rule);
                    let mut lines = vec![format!("The rule has the action \"{name}\".")];
                    lines.extend(action.to_do(macros).iter().map(|line| sentence(line)));
                    lines.join("\n")
                }
                Err(e) => e.to_string(),
            };
        }
        Some(Act::Save { name, keep_value }) => {
            let action = SavedAction::of(rule, keep_value);
            let result = saved.library().save(KIND, &name, &action);
            saved.saved(&name, &action.left_out, result);
        }
        None => {}
    }
}

/// A line as a sentence: a capital first letter and a full stop.
fn sentence(line: &str) -> String {
    let mut letters = line.chars();
    match letters.next() {
        Some(first) => format!("{}{}.", first.to_uppercase(), letters.as_str()),
        None => String::new(),
    }
}

pub fn sessions(app: &mut App, ui: &mut Ui) {
    ui.heading(
        RichText::new("Session handling")
            .color(theme::ink())
            .size(15.0),
    );
    ui.add_space(4.0);
    hint(
        ui,
        "Each rule applies to the ticked tools, on hosts and URLs in its scope, in order. A macro's cookies go to the cookie jar and from there onto the request; the request's parameters take the values of the same name in the macro's last response. In a header or cookie value, {name} is replaced by that value from the last macro response, e.g. Authorization: Bearer {token}.",
    );
    let macro_names: Vec<String> = app
        .shared
        .session
        .macros
        .lock()
        .iter()
        .map(|m| m.name.clone())
        .collect();
    let shared = app.shared.clone();
    let saved_actions = &mut app.shell.saved_actions;
    let fields = |ui: &mut Ui, rules: &mut Vec<net::SessionRule>| {
        let mut remove = None;
        // Burp applies the rules in order, so order is editable (Up/Down), and
        // Duplicate copies a rule as "<name> - copy".
        let mut moved: Option<(usize, usize)> = None;
        let mut duplicate = None;
        let count = rules.len();
        for (i, rule) in rules.iter_mut().enumerate() {
            ui.push_id(("session_rule", i), |ui| {
                // Wraps at a narrow width, so "Remove" stays reachable (#391).
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut rule.enabled, "");
                    ui.add(egui::TextEdit::singleline(&mut rule.name).desired_width(150.0));
                    egui::ComboBox::from_id_salt("action")
                        .selected_text(rule.action.clone())
                        .width(150.0)
                        .show_ui(ui, |ui| {
                            for action in net::SESSION_ACTIONS {
                                ui.selectable_value(&mut rule.action, action.to_string(), action);
                            }
                        });
                    ui.add(
                        egui::TextEdit::singleline(&mut rule.host_match)
                            .desired_width(130.0)
                            .hint_text("host contains"),
                    );
                    // What the action's value means depends on the action.
                    let uses_macro = matches!(
                        rule.action.as_str(),
                        "run macro" | "post-request macro" | "check session"
                    );
                    if uses_macro {
                        let shown = if rule.value.is_empty() {
                            "choose a macro".to_string()
                        } else {
                            rule.value.clone()
                        };
                        let shown = if rule.value == crate::net::BROWSER_RECOVERY {
                            "In-browser session recovery".to_string()
                        } else {
                            shown
                        };
                        egui::ComboBox::from_id_salt("macro")
                            .selected_text(shown)
                            .width(190.0)
                            .show_ui(ui, |ui| {
                                for name in &macro_names {
                                    ui.selectable_value(&mut rule.value, name.clone(), name);
                                }
                                // Burp's other "if session is invalid" choice.
                                if rule.action == "check session" {
                                    ui.separator();
                                    ui.selectable_value(
                                        &mut rule.value,
                                        crate::net::BROWSER_RECOVERY.to_string(),
                                        "Prompt for in-browser session recovery",
                                    );
                                }
                            });
                    } else if rule.action == "invoke extension" {
                        let names: Vec<String> = webprobe_core::ext_host::active_hooks(&shared)
                            .iter()
                            .filter_map(|e| e.ui())
                            .flat_map(|u| u.session_actions)
                            .collect();
                        let shown = if rule.value.is_empty() {
                            "choose an extension action".to_string()
                        } else {
                            rule.value.clone()
                        };
                        egui::ComboBox::from_id_salt("ext_action")
                            .selected_text(shown)
                            .width(190.0)
                            .show_ui(ui, |ui| {
                                for name in &names {
                                    ui.selectable_value(&mut rule.value, name.clone(), name);
                                }
                                if names.is_empty() {
                                    ui.label(
                                        "No loaded extension registered a session handling action",
                                    );
                                }
                            });
                    } else if rule.action == net::SIGN_ACTION {
                        // #2025: the scheme here, its settings below.
                        crate::signing_ui::scheme_picker(ui, &mut rule.sign);
                    } else if rule.action == net::AUTH_ACTION {
                        // #2098: the same for the authentication method.
                        crate::rule_auth_ui::method_picker(ui, &mut rule.auth);
                    } else if rule.action != "use cookie jar" {
                        let hint_text = match rule.action.as_str() {
                            "set header" | net::UPDATE_HEADER => "Name: value",
                            "use cookie" => "cookie name",
                            net::MATCH_REPLACE => "replace with",
                            _ => "name=value",
                        };
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.value)
                                .desired_width(200.0)
                                .hint_text(hint_text),
                        );
                    }
                    if ui
                        .button("Remove")
                        .on_hover_text("Remove the selected rule")
                        .clicked()
                    {
                        remove = Some(i);
                    }
                    if ui
                        .add_enabled(i > 0, egui::Button::new("Up"))
                        .on_hover_text("Move the selected rule up")
                        .clicked()
                    {
                        moved = Some((i, i - 1));
                    }
                    if ui
                        .add_enabled(i + 1 < count, egui::Button::new("Down"))
                        .on_hover_text("Move the selected rule down")
                        .clicked()
                    {
                        moved = Some((i, i + 1));
                    }
                    if ui
                        .button("Duplicate")
                        .on_hover_text("Duplicate the selected rule")
                        .clicked()
                    {
                        duplicate = Some(i);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(24.0);
                    ui.label(
                        RichText::new("Tools scope:")
                            .size(12.0)
                            .color(theme::ink_faint()),
                    );
                    for tool in crate::cookie_jar::TOOLS {
                        let mut on = rule.tools.iter().any(|t| t == tool);
                        if ui.checkbox(&mut on, tool).changed() {
                            if on {
                                rule.tools.push(tool.to_string());
                            } else {
                                rule.tools.retain(|t| t != tool);
                            }
                        }
                    }
                });
                rule_scope(ui, rule);
                if rule.action == net::SIGN_ACTION {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.vertical(|ui| {
                            if let Some(signing) = &mut rule.sign {
                                egui::Grid::new("signing_fields")
                                    .num_columns(2)
                                    .show(ui, |ui| crate::signing_ui::fields(ui, signing));
                            }
                            hint(
                                ui,
                                "The request is signed last: after the other rules and, for the Proxy, after match and replace, with a new time and nonce for each request. A signature the request already has is replaced. An extension that changes the request afterwards breaks the signature.",
                            );
                        });
                    });
                }
                if rule.action == net::AUTH_ACTION {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.vertical(|ui| {
                            if let Some(auth) = &mut rule.auth {
                                egui::Grid::new("rule_auth_fields")
                                    .num_columns(2)
                                    .show(ui, |ui| crate::rule_auth_ui::fields(ui, auth));
                            }
                            hint(ui, crate::rule_auth_ui::HINT);
                        });
                    });
                }
                if rule.action == net::MATCH_REPLACE {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(24.0);
                        ui.label(
                            RichText::new("Match:")
                                .size(12.0)
                                .color(theme::ink_faint()),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.check)
                                .desired_width(220.0)
                                .hint_text("text in any part of the request"),
                        );
                        ui.checkbox(&mut rule.check_how.regex, "Regex match")
                            .on_hover_text("$1 in the replacement is the first group");
                    });
                    hint(
                        ui,
                        "Every match in the request line, the headers and the body is replaced; upper and lower case differ. The rule's parameter scope is not used. In a scan, what the scan itself put in the request stays as it is.",
                    );
                }
                if rule.action == "check session" {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(24.0);
                        ui.label(
                            RichText::new("Look for expression:")
                                .size(12.0)
                                .color(theme::ink_faint()),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.check)
                                .desired_width(220.0)
                                .hint_text("e.g. Please log in"),
                        );
                        ui.radio_value(
                            &mut rule.check_invalid_on_match,
                            true,
                            "Match indicates invalid session",
                        );
                        ui.radio_value(
                            &mut rule.check_invalid_on_match,
                            false,
                            "Match indicates valid session",
                        );
                    });
                    check_how(ui, rule, &macro_names);
                }
                ui.horizontal(|ui| {
                    ui.add_space(24.0);
                    ui.collapsing("Saved actions", |ui| {
                        saved_actions_of(ui, saved_actions, i, rule, &macro_names);
                    });
                });
                ui.add_space(4.0);
            });
        }
        if let Some(i) = remove {
            rules.remove(i);
        } else if let Some((a, b)) = moved {
            rules.swap(a, b);
        } else if let Some(i) = duplicate {
            let mut copy = rules[i].clone();
            copy.name = net::duplicate_name(&copy.name);
            rules.insert(i + 1, copy);
        }
        if ui
            .button("Add")
            .on_hover_text("Create a new rule")
            .clicked()
        {
            rules.push(net::SessionRule::new());
        }
    };
    let saved = shared.session.rules.lock().clone();
    let held = shared.clone();
    settled(ui, "session_rules", &saved, fields, move |rules| {
        *held.session.rules.lock() = rules;
    });

    crate::conversion_tags_ui::switch(
        app,
        ui,
        webprobe_core::conversion_tags::TagTool::SessionRules,
    );

    ui.add_space(6.0);
    tracer(app, ui);

    ui.add_space(10.0);
    cookie_jar_panel(app, ui);

    ui.add_space(10.0);
    ui.label(
        RichText::new("Macros")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    let macros = app.shared.session.macros.lock().clone();
    let run = &mut app.shell.macro_ed.run;
    run.take();
    let mut menu = RowMenu::new("macros");
    egui::Grid::new("macros")
        .striped(crate::ui_prefs::striped())
        .num_columns(4)
        .show(ui, |ui| {
            for (i, m) in macros.iter().enumerate() {
                ui.label(
                    RichText::new(m.name.clone())
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
                if ui
                    .add_enabled(!run.is_running(), egui::Button::new("run"))
                    .on_disabled_hover_text("A macro is running")
                    .clicked()
                {
                    let (shared, m) = (app.shared.clone(), m.clone());
                    run.start(&app.shared, "macro-run", move || {
                        let steps = net::run_macro_text(&shared, &m.request);
                        let ok = steps.last().is_some_and(|s| s.response.is_some());
                        shared.log(&webprobe_core::util::plurals(format!(
                            "Macro {} {} ({} step(s))",
                            m.name,
                            if ok { "completed" } else { "failed" },
                            steps.len()
                        )));
                    });
                }
                if ui.button("load into editor").clicked() {
                    app.shell.macro_ed.name = m.name.clone();
                    app.shell.macro_ed.request = m.request.clone();
                }
                if ui
                    .button("Duplicate")
                    .on_hover_text("Duplicate the selected macro")
                    .clicked()
                {
                    let mut copy = m.clone();
                    copy.name = net::duplicate_name(&copy.name);
                    let mut list = app.shared.session.macros.lock();
                    let at = (i + 1).min(list.len());
                    list.insert(at, copy);
                }
                if ui.button("x").clicked() {
                    app.shared.session.macros.lock().remove(i);
                }
                menu.row(ui, i, || m.name.clone());
                ui.end_row();
            }
        });
    if let Some(chosen) = menu.show(ui, macros.len(), RowAct::PLAIN) {
        chosen.apply(&mut app.shared.session.macros.lock(), |_| {});
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.shell.macro_ed.name)
                .desired_width(130.0)
                .font(egui::TextStyle::Monospace),
        );
        if ui.button("Save macro").clicked() && !app.shell.macro_ed.name.trim().is_empty() {
            let mut macros = app.shared.session.macros.lock();
            if let Some(existing) = macros
                .iter_mut()
                .find(|m| m.name == app.shell.macro_ed.name)
            {
                existing.request = app.shell.macro_ed.request.clone();
            } else {
                macros.push(net::Macro {
                    name: app.shell.macro_ed.name.clone(),
                    request: app.shell.macro_ed.request.clone(),
                });
            }
        }
    });
    crate::macro_editor::show(app, ui);
}

#[cfg(test)]
mod tracer_tests {
    use super::*;

    #[test]
    fn a_trace_reads_in_one_line_and_each_rule_in_another() {
        let step = |skipped, request: Option<&[u8]>| Step {
            rule: "Token".into(),
            action: "set header".into(),
            skipped,
            request: request.map(<[u8]>::to_vec),
            ..Step::default()
        };
        let trace = Trace {
            tool: "Scanner".into(),
            host: "app.example".into(),
            request: b"GET /account HTTP/1.1\r\nHost: app.example\r\n\r\n".to_vec(),
            steps: vec![step(Some("the rule is off"), None), step(None, Some(b"x"))],
            ..Trace::default()
        };
        let line = trace_line(&trace);
        assert!(
            line.ends_with("Scanner  GET /account  app.example  1 of 2 rules used"),
            "{line}"
        );
        assert_eq!(
            step_line(&trace.steps[0]),
            "Token (set header): not used: the rule is off"
        );
        assert_eq!(
            step_line(&trace.steps[1]),
            "Token (set header): changed the request"
        );
    }

    #[test]
    fn the_panel_shows_whether_the_tracer_is_open() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let texts = |app: &mut App| {
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| tracer(app, ui));
            });
            let mut texts = Vec::new();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
            texts
        };
        assert!(texts(&mut app).iter().any(|t| t == "Open sessions tracer"));
        app.shared.session.tracer.set_on(true);
        let shown = texts(&mut app);
        assert!(
            shown.iter().any(|t| t == "Close sessions tracer"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.starts_with("No request has gone")),
            "{shown:?}"
        );
    }

    /// #2098: an "apply authentication" rule shows the fields of each
    /// method; a secret is a masked field, so it is not painted.
    #[test]
    fn an_authentication_rule_shows_its_method_and_no_secret() {
        use webprobe_core::authn::{Bearer, Credential, Fetch, OAuth2};
        const SECRET: &str = "secret-of-the-test";
        let mut app = App::new(net::Shared::in_memory());
        app.shared.session.rules.lock().push(net::SessionRule {
            name: "log in".into(),
            action: net::AUTH_ACTION.into(),
            ..net::SessionRule::new()
        });
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1600.0));
        let texts = |app: &mut App| {
            let mut texts = Vec::new();
            for _ in 0..3 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| sessions(app, ui));
                });
                texts.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        texts.push(t.galley.text().to_string());
                    }
                }
                out.drop_without_applying_deltas();
            }
            texts
        };
        assert!(texts(&mut app).iter().any(|t| t == "choose a method"));
        let fields = [
            "Value",
            "Password",
            "Name",
            "Access Token URL",
            "Password as",
            "Payload",
            "Audience",
        ];
        for (method, field) in Credential::kinds().into_iter().zip(fields) {
            let label = method.label();
            app.shared.session.rules.lock()[0].auth = Some(method.into());
            let shown = texts(&mut app);
            assert!(shown.iter().any(|t| t == label), "{label}: {shown:?}");
            assert!(shown.iter().any(|t| t == field), "{field}: {shown:?}");
        }
        let fetched = Credential::Bearer(Bearer {
            token: String::new(),
            fetch: Some(Fetch {
                headers: vec![("X-Client".into(), SECRET.into())],
                body: SECRET.into(),
                ..Fetch::default()
            }),
        });
        app.shared.session.rules.lock()[0].auth = Some(fetched.into());
        let shown = texts(&mut app);
        assert!(shown.iter().any(|t| t == "Request URL"), "{shown:?}");
        assert!(!shown.iter().any(|t| t.contains(SECRET)), "{shown:?}");
        let oauth = Credential::OAuth2(Box::new(OAuth2 {
            token_url: "https://id.test/token".into(),
            client_secret: SECRET.into(),
            ..OAuth2::default()
        }));
        app.shared.session.rules.lock()[0].auth = Some(oauth.into());
        let shown = texts(&mut app);
        assert!(
            shown.iter().any(|t| t == "https://id.test/token"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t.contains(SECRET)), "{shown:?}");
    }

    /// #2111: an action saved from one rule is used in another project's.
    #[test]
    fn a_saved_action_is_used_in_another_project() {
        use webprobe_core::saved_items::Library;
        let at = std::env::temp_dir().join(format!("wp-saved-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        let from = net::SessionRule {
            action: "run macro".into(),
            value: "log in".into(),
            ..net::SessionRule::new()
        };
        let library = Library::at(at.clone());
        let saved = SavedAction::of(&from, false);
        library.save(Kind::SessionAction, "login", &saved).unwrap();

        let mut app = App::new(net::Shared::in_memory());
        app.shell.saved_actions.library = Some(library);
        app.shared.session.rules.lock().push(net::SessionRule {
            name: "mine".into(),
            ..net::SessionRule::new()
        });
        let ctx = egui::Context::default();
        for label in ["Saved actions", "login"] {
            // The section opens over some frames.
            for _ in 0..40 {
                frame(&mut app, &ctx, Vec::new());
            }
            let at = frame(&mut app, &ctx, Vec::new())
                .into_iter()
                .find(|(text, _)| text == label)
                .unwrap_or_else(|| panic!("no {label}"))
                .1;
            let press = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            frame(&mut app, &ctx, vec![egui::Event::PointerMoved(at)]);
            frame(&mut app, &ctx, vec![press(true)]);
            frame(&mut app, &ctx, vec![press(false)]);
        }
        let shown = frame(&mut app, &ctx, Vec::new());
        let _ = std::fs::remove_dir_all(&at);
        let rules = app.shared.session.rules.lock();
        assert_eq!(rules[0].name, "mine");
        assert_eq!(rules[0].action, "run macro");
        assert_eq!(rules[0].value, "log in");
        assert!(
            shown
                .iter()
                .any(|(t, _)| t.contains("This project has no macro \"log in\".")),
            "{shown:?}"
        );
    }

    /// One frame of the page: its texts and where each one is.
    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| sessions(app, ui));
        });
        let texts = (out.shapes.iter())
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => {
                    let at = t.pos + t.galley.size() / 2.0;
                    Some((t.galley.text().to_string(), at))
                }
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    /// #2025: a "sign request" rule shows its scheme and that scheme's
    /// settings; the key is a masked field, so it is not painted.
    #[test]
    fn a_signing_rule_shows_its_scheme_and_not_its_key() {
        use webprobe_core::signing::{Hawk, Signing};
        let mut app = App::new(net::Shared::in_memory());
        app.shared.session.rules.lock().push(net::SessionRule {
            name: "sign the API".into(),
            action: net::SIGN_ACTION.into(),
            sign: Some(Signing::Hawk(Hawk {
                id: "tester".into(),
                key: "hawk-key-of-the-test".into(),
                ..Hawk::default()
            })),
            ..net::SessionRule::new()
        });
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1600.0));
        let mut texts = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| sessions(&mut app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        for shown in [
            "sign request",
            "Hawk",
            "Hawk Auth ID",
            "Hawk Auth Key",
            "tester",
        ] {
            assert!(texts.iter().any(|t| t == shown), "{shown}: {texts:?}");
        }
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("The request is signed last")),
            "{texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t.contains("hawk-key-of-the-test")),
            "{texts:?}"
        );
        // Drawing it changed nothing.
        let rules = app.shared.session.rules.lock();
        assert!(
            matches!(&rules[0].sign, Some(Signing::Hawk(h)) if h.key == "hawk-key-of-the-test")
        );
    }
}
