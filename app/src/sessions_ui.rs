//! Session handling: the cookie jar, session rules and macros.

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::net;
use crate::theme::{self};
use crate::tools::hint;

/// The macro editor: the name being edited and the request text.
pub struct MacroEditor {
    pub name: String,
    pub request: String,
}

impl Default for MacroEditor {
    fn default() -> Self {
        MacroEditor {
            name: "Macro 1".to_string(),
            // Empty: a prefilled example host would get real traffic from Test macro.
            request: String::new(),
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
    let tool_row = |ui: &mut Ui, label: &str, list: &mut Vec<String>, proxy: bool| {
        // Wraps at a narrow width instead of running past the pane (#391).
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
            // The jar is never applied to the Proxy's own traffic, so the
            // "use" row does not offer it.
            for tool in crate::cookie_jar::TOOLS
                .into_iter()
                .filter(|t| proxy || *t != "Proxy")
            {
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
        true,
    );
    tool_row(
        ui,
        "Use cookies from the cookie jar in requests made by:",
        &mut jar.apply_to,
        false,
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
        }
    });
    let mut remove = None;
    if !jar.cookies.is_empty() {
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
                            ui.end_row();
                        }
                    });
            });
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
        if jar.cookies.len() != before.cookies.len() {
            live.cookies
                .retain(|c| jar.cookies.contains(c) || !before.cookies.contains(c));
        }
    }
}

// ================= Sessions and macros =================

pub fn sessions(app: &mut App, ui: &mut Ui) {
    ui.heading(
        RichText::new("Session handling")
            .color(theme::ink())
            .size(15.0),
    );
    ui.add_space(4.0);
    hint(
        ui,
        "Each rule applies to the ticked tools, on hosts matching its pattern, in order. A macro's cookies go to the cookie jar and from there onto the request. In a header or cookie value, {name} is replaced by that value from the last macro response, e.g. Authorization: Bearer {token}.",
    );
    let mut rules = app.shared.session.rules.lock().clone();
    let macro_names: Vec<String> = app
        .shared
        .session
        .macros
        .lock()
        .iter()
        .map(|m| m.name.clone())
        .collect();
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
                    let names: Vec<String> = webprobe_core::ext_host::active_hooks(&app.shared)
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
                } else if rule.action != "use cookie jar" {
                    let hint_text = match rule.action.as_str() {
                        "set header" => "Name: value",
                        "set cookie" => "name=value",
                        _ => "cookie name",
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
            }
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
    *app.shared.session.rules.lock() = rules;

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
                if ui.button("run").clicked() {
                    let steps = net::run_macro_text(&app.shared, &m.request);
                    let ok = steps.last().is_some_and(|s| s.response.is_some());
                    app.shared.log(&webprobe_core::util::plurals(format!(
                        "Macro {} {} ({} step(s))",
                        m.name,
                        if ok { "completed" } else { "failed" },
                        steps.len()
                    )));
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
                ui.end_row();
            }
        });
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
    // Recording: add the request selected in Proxy > HTTP history as the next
    // step. Testing: run the editor's steps and show what each one did.
    let test_id = egui::Id::unique("macro_test_results");
    ui.horizontal(|ui| {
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
            // An editor still holding a single plain request becomes step one.
            if !app.shell.macro_ed.request.trim().is_empty()
                && !app.shell.macro_ed.request.contains("###")
            {
                app.shell.macro_ed.request =
                    crate::macros::step_text(app.shell.macro_ed.request.as_bytes(), false, &[]);
            }
            app.shell
                .macro_ed
                .request
                .push_str(&crate::macros::step_text(
                    &crate::util::origin_form(&e.req_raw),
                    e.https,
                    &[],
                ));
        }
        if ui.button("Test macro").clicked() {
            let lines: Vec<String> = net::run_macro_text(&app.shared, &app.shell.macro_ed.request)
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let first = String::from_utf8_lossy(
                        r.request.split(|b| *b == b'\n').next().unwrap_or_default(),
                    )
                    .trim()
                    .to_string();
                    let status = match &r.response {
                        Some(resp) => String::from_utf8_lossy(
                            resp.split(|b| *b == b'\n').next().unwrap_or_default(),
                        )
                        .trim()
                        .to_string(),
                        None => "no response".to_string(),
                    };
                    let derived = if r.derived.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "  filled: {}",
                            r.derived
                                .iter()
                                .map(|(n, v)| format!("{n}={v}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    };
                    format!("{}. {first}  ->  {status}{derived}", i + 1)
                })
                .collect();
            ui.data_mut(|d| {
                d.insert_temp(
                    test_id,
                    if lines.is_empty() {
                        vec!["The macro has no requests.".to_string()]
                    } else {
                        lines
                    },
                )
            });
        }
    });
    hint(
        ui,
        "Separate steps with a line starting with ###. On that line: 'https' sends the step over TLS; 'derive=csrf,token@1' fills parameters from the previous response (or step 1's); 'preset=user:bob' sets a fixed value (%20 for a space); 'nocookies' leaves out the session cookie jar's cookies and 'noaccept' keeps this response's cookies out of the jar.",
    );
    let results: Vec<String> = ui.data_mut(|d| d.get_temp(test_id)).unwrap_or_default();
    for line in &results {
        ui.label(
            RichText::new(line)
                .size(12.0)
                .monospace()
                .color(theme::ink_dim()),
        );
    }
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
}
