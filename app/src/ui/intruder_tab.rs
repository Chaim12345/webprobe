// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;

/// Set the Host header of `req` to the authority of `target` (Burp's
/// "Update Host header to match target").
pub(crate) fn with_target_host(req: &str, target: &str) -> String {
    let auth = target
        .split_once("://")
        .map(|x| x.1)
        .unwrap_or(target)
        .trim_end_matches('/');
    let auth = auth
        .strip_suffix(":80")
        .filter(|_| target.starts_with("http://"))
        .or_else(|| {
            auth.strip_suffix(":443")
                .filter(|_| target.starts_with("https://"))
        })
        .unwrap_or(auth);
    String::from_utf8_lossy(&webprobe_core::util::replace_or_add_header(
        req.as_bytes(),
        "Host",
        auth,
    ))
    .into_owned()
}

/// #663: the Intruder tab strip (Burp's numbered tabs): click to show a
/// tab, "+" for a new one, right-click to rename or close, double-click to
/// rename.
pub(crate) fn intruder_tab_strip(app: &mut App, ui: &mut Ui) {
    let names = app.intr.tab_names();
    let active = app.intr.active_tab();
    let rename_id = egui::Id::unique("intruder_tab_rename");
    let mut renaming: Option<(usize, String)> = ui.data_mut(|d| d.get_temp(rename_id));
    let mut switch = None;
    let mut close = None;
    let mut rename_done = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (i, name) in names.iter().enumerate() {
            if let Some((at, text)) = renaming.as_mut()
                && *at == i
            {
                let r = ui.add(egui::TextEdit::singleline(text).desired_width(90.0));
                r.request_focus();
                if r.lost_focus() || ui.input(|inp| inp.key_pressed(egui::Key::Enter)) {
                    rename_done = Some((i, text.clone()));
                }
                continue;
            }
            // The same tab as Repeater's (#1705): a framed label with a
            // close cross, filled when it is the one shown.
            let sel = i == active;
            egui::Frame::NONE
                .fill(if sel {
                    theme::surface()
                } else {
                    theme::chrome()
                })
                .stroke(egui::Stroke::new(1.0_f32, theme::line()))
                .inner_margin(egui::Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::Label::new(
                                RichText::new(name.as_str()).size(12.5).color(theme::ink()),
                            )
                            .sense(egui::Sense::click()),
                        );
                        r.widget_info(|| {
                            egui::WidgetInfo::selected(egui::accesskit::Role::Tab, true, sel, name)
                        });
                        if r.clicked() {
                            switch = Some(i);
                        }
                        if r.double_clicked() {
                            renaming = Some((i, name.clone()));
                        }
                        r.on_hover_text("Double-click to rename")
                            .context_menu(|ui| {
                                if ui.button("Rename tab").clicked() {
                                    renaming = Some((i, name.clone()));
                                    ui.close();
                                }
                                if ui.button("Close tab").clicked() {
                                    close = Some(i);
                                    ui.close();
                                }
                            });
                        let cross = if sel { theme::ink() } else { theme::ink_dim() };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(crate::repeater_ops::CLOSE_CROSS)
                                        .size(crate::repeater_ops::CLOSE_CROSS_SIZE)
                                        .color(cross),
                                )
                                .frame(false)
                                .min_size(egui::vec2(18.0, 18.0)),
                            )
                            .on_hover_text("Close tab")
                            .clicked()
                        {
                            close = Some(i);
                        }
                    });
                });
        }
        if ui
            .button(RichText::new("+").size(14.0))
            .on_hover_text("New Intruder tab")
            .clicked()
        {
            app.intr.new_tab(None);
        }
    });
    if let Some((at, text)) = rename_done {
        app.intr.rename_tab(at, &text);
        renaming = None;
    }
    ui.data_mut(|d| {
        if let Some(r) = &renaming {
            d.insert_temp(rename_id, r.clone());
        } else {
            d.remove::<(usize, String)>(rename_id);
        }
    });
    if let Some(i) = switch {
        app.intr.switch_tab(i);
    }
    if let Some(i) = close {
        app.intr.close_tab(i);
    }
    ui.separator();
}

/// The "Conversion tags" submenu of the template editor.
fn apply_tag_choice(app: &mut App, ctx: &egui::Context, choice: crate::conversion_tags_ui::Choice) {
    match choice {
        crate::conversion_tags_ui::Choice::Wrap(op) => {
            let sel = app.intr.pane.sel;
            if let Some(chosen) = crate::repeater_ops::selected_text(&app.intr.req, sel) {
                let tagged = webprobe_core::conversion_tags::wrap(op, &chosen);
                let (text, new_sel) = crate::repeater_ops::insert_at(&app.intr.req, sel, &tagged);
                app.intr.req = text;
                app.intr.pane.sel = Some(new_sel);
            }
        }
        // Each position shows its own base value.
        crate::conversion_tags_ui::Choice::ShowExpanded => {
            crate::conversion_tags_ui::show_expanded(
                ctx,
                &intruder::clear_markers(&app.intr.req),
                true,
            );
        }
    }
}

pub(crate) fn intruder(app: &mut App, ui: &mut Ui) {
    intruder_tab_strip(app, ui);
    // Attacks run through intruder_run (pool, retries, grep, recursive grep).
    let running = crate::intruder_ui::is_running(app);
    if app.intr.req.trim().is_empty() {
        // Burp's empty state (live 52685): illustration + "To get started".
        egui_extras::StripBuilder::new(ui)
            .size(egui_extras::Size::relative(0.5))
            .size(egui_extras::Size::remainder())
            .horizontal(|mut strip| {
                strip.cell(|ui| {
                    ui.painter().rect_filled(ui.max_rect(), 0.0, c(0xEBF1F6));
                    ui.add_space(ui.available_height() * 0.3);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("To get started, send a request to Intruder\nfrom anywhere in WebProbe.").size(18.0).color(theme::ink()));
                        ui.add_space(14.0);
                        ui.label(RichText::new("Right-click a request in Proxy, Target, Logger or Repeater and choose Send to Intruder (Ctrl+I).").size(12.5).color(theme::ink_dim()));
                    });
                });
                strip.cell(|ui| {
                    ui.add_space(ui.available_height() * 0.3);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(theme::icon::ROCKET_LAUNCH).size(56.0).color(c(0x26649D)));
                        ui.add_space(6.0);
                        ui.label(RichText::new("Intruder").strong().size(16.0).color(theme::ink()));
                        ui.add_space(6.0);
                        ui.label(RichText::new("Configure automated attacks that send the same request many times, substituting specific values with predetermined payloads each time.").size(12.5).color(theme::ink_dim()));
                        ui.add_space(10.0);
                        if ui.button("Learn more").clicked() {
                            app.tab = Tab::Discover;
                        }
                    });
                });
            });
        return;
    }
    if app.intr.target.is_empty() {
        let host = util::get_header(&util::parse_http(app.intr.req.as_bytes()).headers, "Host")
            .unwrap_or_default();
        app.intr.target = format!("{}://{host}", if app.intr.https { "https" } else { "http" });
    }

    let positions = intruder::Template::parse(&app.intr.req)
        .map(|t| t.positions())
        .unwrap_or(0);
    while app.intr.sets.len() < positions.max(1) {
        app.intr.sets.push(String::new());
    }
    while app.intr.sources.len() < app.intr.sets.len() {
        app.intr
            .sources
            .push(intruder::PayloadSource::SimpleList { items: Vec::new() });
    }
    let needed = app.intr.attack.sets_needed(positions).max(1);
    let bases: Vec<String> = intruder::Template::parse(&app.intr.req)
        .map(|t| t.position_values().to_vec())
        .unwrap_or_default();

    let side_w = if app.intr.dock < 3 { 400.0 } else { 0.0 };
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::remainder().at_least(400.0))
        .size(egui_extras::Size::exact(side_w))
        .size(egui_extras::Size::exact(32.0))
        .horizontal(|mut strip| {
            // ---------------- attack configuration + positions ----------------
            strip.cell(|ui| {
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    let _ = ui.add(egui::Button::new(RichText::new(theme::icon::QUESTION).size(16.0)).frame(false)).on_hover_text(
                        "Sniper: one set, each position in turn. Battering ram: one set, all positions at once. Pitchfork: one set per position, in step. Cluster bomb: every combination.",
                    );
                    let w = (ui.available_width() - 300.0).max(160.0);
                    egui::ComboBox::from_id_salt("intr_attack_type")
                        .width(w)
                        .selected_text(app.intr.attack.label())
                        .show_ui(ui, |ui| {
                            for kind in [intruder::AttackType::Sniper, intruder::AttackType::BatteringRam, intruder::AttackType::Pitchfork, intruder::AttackType::ClusterBomb] {
                                ui.selectable_value(&mut app.intr.attack, kind, kind.label());
                            }
                        });
                    let start = egui::Button::new(
                        RichText::new(if running { format!("{} Stop attack", theme::icon::STOP_CIRCLE) } else { format!("{} Start attack", theme::icon::PLAY_CIRCLE) })
                            .strong()
                            .color(egui::Color32::WHITE),
                    )
                    .fill(theme::accent_strong())
                    .min_size(egui::vec2(130.0, 24.0));
                    if ui.add(start).clicked() {
                        if running {
                            crate::intruder_ui::stop(app);
                        } else {
                            let req = if app.intr.update_host { with_target_host(&app.intr.req, &app.intr.target) } else { app.intr.req.clone() };
                            // start_attack numbers the attack and opens its window.
                            if let Err(e) = crate::intruder_ui::start_attack(app, &req) {
                                feedback::toast(feedback::Level::Error, e);
                            }
                        }
                    }
                    crate::fast_send_ui::open_button(ui, &mut app.intr.x.fast);
                });
                ui.add_space(6.0);
                let r = ui.cursor();
                ui.painter().hline(ui.max_rect().x_range(), r.top(), egui::Stroke::new(1.0, theme::line()));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Target").size(12.5).color(theme::ink()));
                    let w = (ui.available_width() - 260.0).max(160.0);
                    ui.add(egui::TextEdit::singleline(&mut app.intr.target).desired_width(w));
                    ui.checkbox(&mut app.intr.update_host, "Update Host header to match target");
                });
                ui.add_space(6.0);
                let r = ui.cursor();
                ui.painter().hline(ui.max_rect().x_range(), r.top(), egui::Stroke::new(1.0, theme::line()));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Positions").size(12.5).color(theme::ink()));
                    ui.add_space(6.0);
                    if ui.add(egui::Button::new(RichText::new("Add \u{00A7}").strong()).min_size(egui::vec2(70.0, 20.0))).clicked() {
                        let sel = app.intr.pane.sel.unwrap_or((app.intr.req.chars().count(), app.intr.req.chars().count()));
                        app.intr.req = add_marker(&app.intr.req, sel);
                        app.intr.pane.sel = None;
                    }
                    if ui.add(egui::Button::new(RichText::new("Clear \u{00A7}").strong()).min_size(egui::vec2(80.0, 20.0))).clicked() {
                        app.intr.req = intruder::clear_markers(&app.intr.req);
                    }
                    if ui.add(egui::Button::new(RichText::new("Auto \u{00A7}").strong()).min_size(egui::vec2(76.0, 20.0))).clicked() {
                        app.intr.req = if crate::ui_prefs::with(|p| p.tools.intruder_append_payloads) {
                            intruder::auto_mark_appending(&app.intr.req)
                        } else {
                            intruder::auto_mark(&app.intr.req)
                        };
                    }
                });
                ui.add_space(4.0);
                let r = ui.cursor();
                ui.painter().hline(ui.max_rect().x_range(), r.top(), egui::Stroke::new(1.0, theme::line()));
                let h = (ui.available_height() - 30.0).max(120.0);
                let mut tag_choice = None;
                let mut tag_menu = |ui: &mut Ui, sel: Option<String>| {
                    if let Some(choice) = crate::conversion_tags_ui::submenu(ui, sel.is_some()) {
                        tag_choice = Some(choice);
                    }
                };
                crate::msgpane::editable_pane_ex(ui, "intr_req", "", &mut app.intr.req, &mut app.intr.pane, h, Some(&mut tag_menu));
                if let Some(choice) = tag_choice {
                    apply_tag_choice(app, ui.ctx(), choice);
                }
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        ui.label(RichText::new(format!("Length: {}", app.intr.req.len())).size(12.0).color(theme::ink_dim()));
                        ui.label(RichText::new("|").size(12.0).color(theme::line_strong()));
                        ui.label(RichText::new(format!("{positions} payload position{}", if positions == 1 { "" } else { "s" })).size(12.0).color(theme::ink_dim()));
                    });
                });
            });
            // ---------------- Payloads / Resource pool / Settings ----------------
            strip.cell(|ui| {
                if side_w == 0.0 {
                    return;
                }
                let r = ui.max_rect();
                ui.painter().rect_filled(r, 0.0, theme::chrome());
                ui.painter().vline(r.left(), r.y_range(), egui::Stroke::new(1.0, theme::line()));
                let title = ["Payloads", "Resource pool", "Settings"][app.intr.dock.min(2)];
                ui.horizontal(|ui| {
                    ui.add_space(10.0);
                    ui.label(RichText::new(title).strong().size(15.0).color(theme::ink()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        if ui.add(egui::Button::new(RichText::new(theme::icon::X).size(14.0)).frame(false)).clicked() {
                            app.intr.dock = 3;
                        }
                    });
                });
                ui.add_space(6.0);
                match app.intr.dock {
                    0 if positions == 0
                        && !matches!(app.intr.sources[0], intruder::PayloadSource::NullPayloads { .. }) =>
                    {
                        ui.add_space(ui.available_height() * 0.25);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(theme::icon::ROCKET_LAUNCH).size(48.0).color(c(0x26649D)));
                            ui.add_space(6.0);
                            ui.label(RichText::new("Payloads").strong().size(16.0).color(theme::ink()));
                            ui.add_space(6.0);
                            ui.label(RichText::new("To get started, highlight the part of the request or target you want to replace, then click Add \u{00A7} to set a payload position.").size(12.5).color(theme::ink_dim()));
                            ui.add_space(10.0);
                            if ui
                                .button("Repeat the request")
                                .on_hover_text("Null payloads: send the request as it is, as often as you set")
                                .clicked()
                            {
                                app.intr.sources[0] = intruder::PayloadSource::NullPayloads {
                                    count: 10,
                                    indefinite: false,
                                };
                            }
                            if ui.button("Close").clicked() {
                                app.intr.dock = 3;
                            }
                        });
                    }
                    0 => {
                        egui::ScrollArea::vertical().id_salt("intr_payloads").auto_shrink([false, false]).show(ui, |ui| {
                            ui.add_space(4.0);
                            let set_n = app.intr.set_sel.min(needed - 1);
                            egui::Grid::new("intr_pl").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                                ui.label(RichText::new("Payload position:").size(12.5).color(theme::ink()));
                                egui::ComboBox::from_id_salt("intr_set").selected_text(if needed == 1 && matches!(app.intr.attack, intruder::AttackType::Sniper | intruder::AttackType::BatteringRam) { "All payload positions".to_string() } else { format!("{}", set_n + 1) }).show_ui(ui, |ui| {
                                    for k in 0..needed {
                                        ui.selectable_value(&mut app.intr.set_sel, k, format!("{}", k + 1));
                                    }
                                });
                                ui.end_row();
                                ui.label(RichText::new("Payload type:").size(12.5).color(theme::ink()));
                                let current = app.intr.sources[set_n].label();
                                egui::ComboBox::from_id_salt("intr_ptype").selected_text(current).show_ui(ui, |ui| {
                                    for d in intruder::PayloadSource::defaults() {
                                        let l = d.label();
                                        if ui.selectable_label(current == l, l).clicked() && current != l {
                                            app.intr.sources[set_n] = d;
                                        }
                                    }
                                });
                                ui.end_row();
                                // #891 review: after skip rules and Make unique.
                                let count = crate::intruder_ui::processed_counts(app)
                                    .and_then(|(n, _)| n.get(set_n).copied().flatten())
                                    .map(|n| n.to_string())
                                    .unwrap_or_else(|| {
                                        payload_count(
                                            &app.intr.sets[set_n],
                                            &app.intr.sources[set_n],
                                            bases.get(set_n).map_or("", String::as_str),
                                        )
                                    });
                                let reqs = crate::intruder_ui::request_count_text(app);
                                ui.label(RichText::new("Payload count:").size(12.5).color(theme::ink()));
                                ui.label(RichText::new(count).size(12.5).color(theme::ink_dim()));
                                ui.end_row();
                                ui.label(RichText::new("Request count:").size(12.5).color(theme::ink()));
                                ui.label(RichText::new(reqs).size(12.5).color(theme::ink_dim()));
                                ui.end_row();
                            });
                            ui.add_space(10.0);
                            ui.label(RichText::new("Payload configuration").strong().size(13.0).color(theme::ink()));
                            if matches!(app.intr.sources[set_n], intruder::PayloadSource::Extension { .. }) {
                                let names = webprobe_core::ext_calls::payload_generators(&app.shared);
                                if let intruder::PayloadSource::Extension { provider, .. } = &mut app.intr.sources[set_n] {
                                    crate::intruder_ui::extension_source_config(ui, provider, &names);
                                }
                            } else if !matches!(app.intr.sources[set_n], intruder::PayloadSource::SimpleList { .. }) {
                                payload_source_config(ui, &mut app.intr.sources[set_n]);
                            } else {
                            ui.label(RichText::new("This payload type lets you configure a simple list of strings that are used as payloads.").size(12.0).color(theme::ink_dim()));
                            ui.add_space(6.0);
                            ui.horizontal_top(|ui| {
                                ui.vertical(|ui| {
                                    ui.set_width(96.0);
                                    let set = &mut app.intr.sets[set_n];
                                    if ui.add_sized([90.0, 22.0], egui::Button::new("Paste")).clicked() {
                                        app.intr.paste_pending = true;
                                    }
                                    if ui.add_sized([90.0, 22.0], egui::Button::new("Load ...")).on_hover_text("Load a newline-separated file (path below)").clicked() {
                                        if let Ok(t) = std::fs::read_to_string(app.intr.load_path.trim()) {
                                            if !set.is_empty() && !set.ends_with('\n') { set.push('\n'); }
                                            set.push_str(&t);
                                        } else {
                                            feedback::toast(feedback::Level::Error, "Could not read the payload file");
                                        }
                                    }
                                    if ui.add_sized([90.0, 22.0], egui::Button::new("Remove")).on_hover_text("Remove the last payload").clicked() {
                                        let mut lines: Vec<&str> = set.lines().collect();
                                        lines.pop();
                                        *set = lines.join("\n");
                                    }
                                    if ui.add_sized([90.0, 22.0], egui::Button::new("Clear")).clicked() {
                                        set.clear();
                                    }
                                    if ui.add_sized([90.0, 22.0], egui::Button::new("Deduplicate")).clicked() {
                                        let mut seen = std::collections::HashSet::new();
                                        let kept: Vec<&str> = set.lines().filter(|l| seen.insert(*l)).collect();
                                        *set = kept.join("\n");
                                    }
                                    // Burp's "Add from list...": WebProbe's own
                                    // lists, plus the user's directory of *.pay
                                    // files when one is configured.
                                    egui::menu::MenuButton::new("Add from list ...")
                                        .config(egui::menu::MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside))
                                        .ui(ui, |ui| {
                                            ui.set_min_width(260.0);
                                            let lists = webprobe_core::payload_lists::available(&app.intr.x.settings.custom_lists_dir);
                                            egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                                                for list in lists {
                                                    if ui.add(egui::Button::new(RichText::new(&list.name).size(12.5)).wrap_mode(egui::TextWrapMode::Extend)).clicked() {
                                                        ui.close();
                                                        match list.entries() {
                                                            Ok(items) => {
                                                                let set = &mut app.intr.sets[set_n];
                                                                if !set.is_empty() && !set.ends_with('\n') { set.push('\n'); }
                                                                set.push_str(&items.join("\n"));
                                                            }
                                                            Err(e) => feedback::toast(feedback::Level::Error, e.to_string()),
                                                        }
                                                    }
                                                }
                                            });
                                        })
                                        .0
                                        .on_hover_text("Add every entry of a predefined list. {domain} and {file} are placeholders: replace them with a Match/replace processing rule.");
                                });
                                let set = &mut app.intr.sets[set_n];
                                egui::Frame::NONE.stroke(egui::Stroke::new(1.0, theme::line())).fill(theme::surface()).show(ui, |ui| {
                                    ui.add(egui::TextEdit::multiline(set).font(egui::TextStyle::Monospace).desired_rows(8).desired_width(ui.available_width() - 8.0).frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2))));
                                });
                            });
                            ui.horizontal(|ui| {
                                ui.add_space(100.0);
                                if ui.add_sized([90.0, 22.0], egui::Button::new("Add")).clicked() && !app.intr.add.is_empty() {
                                    let set = &mut app.intr.sets[set_n];
                                    if !set.is_empty() && !set.ends_with('\n') { set.push('\n'); }
                                    set.push_str(&app.intr.add);
                                    app.intr.add.clear();
                                }
                                ui.add(egui::TextEdit::singleline(&mut app.intr.add).hint_text("Enter a new item").desired_width(ui.available_width() - 8.0));
                            });
                            if let Some(note) = outer_spaces_note(&app.intr.sets[set_n]) {
                                ui.horizontal(|ui| {
                                    ui.add_space(100.0);
                                    ui.label(RichText::new(note).size(12.0).color(theme::ink_hint()));
                                });
                            }
                            ui.horizontal(|ui| {
                                ui.add_space(100.0);
                                let w = ui.available_width() - 8.0;
                                crate::file_chooser::path_field(ui, "intruder_payload_load", &mut app.intr.load_path, "File to load (Load ...)", w, crate::file_chooser::Mode::Open);
                            });
                            }
                            crate::intruder_ui::processing_rules_panel(ui, app, set_n);
                        });
                        if app.intr.paste_pending {
                            app.intr.paste_pending = false;
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                        }
                        let pasted: Option<String> = ui.input(|i| i.events.iter().find_map(|e| if let egui::Event::Paste(t) = e { Some(t.clone()) } else { None }));
                        if let Some(t) = pasted
                            && !ui.ctx().egui_wants_keyboard_input() {
                                let set_n = app.intr.set_sel.min(needed - 1);
                                let set = &mut app.intr.sets[set_n];
                                if !set.is_empty() && !set.ends_with('\n') { set.push('\n'); }
                                set.push_str(&t);
                            }
                    }
                    1 => crate::intruder_ui::resource_pool_panel(ui, &mut app.intr.x),
                    _ => {
                        crate::conversion_tags_ui::switch(app, ui, webprobe_core::conversion_tags::TagTool::Intruder);
                        if crate::intruder_ui::settings_panel(ui, &mut app.intr.x) {
                            app.intr.win.open = true;
                        }
                    }
                }
            });
            // ---------------- dock ----------------
            strip.cell(|ui| {
                let r = ui.max_rect();
                ui.painter().rect_filled(r, 0.0, theme::chrome());
                ui.painter().vline(r.left(), r.y_range(), egui::Stroke::new(1.0, theme::line()));
                for (i, label) in ["Payloads", "Resource pool", "Settings"].iter().enumerate() {
                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(32.0, 130.0), egui::Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::selected(egui::accesskit::Role::Tab, true, app.intr.dock == i, *label));
                    if app.intr.dock == i {
                        ui.painter().rect_filled(rect, 0.0, c(0xCADAF0));
                    }
                    let g = ui.painter().layout_no_wrap(label.to_string(), egui::FontId::proportional(12.5), theme::ink_dim());
                    let pos = egui::pos2(rect.center().x + g.size().y / 2.0, rect.top() + 12.0);
                    ui.painter().add(egui::epaint::TextShape::new(pos, g, theme::ink_dim()).with_angle(std::f32::consts::FRAC_PI_2));
                    ui.painter().hline(rect.x_range(), rect.bottom(), egui::Stroke::new(1.0, theme::line()));
                    if resp.clicked() {
                        app.intr.dock = if app.intr.dock == i { 3 } else { i };
                    }
                }
            });
        });

    crate::intruder_ui::large_attack_dialog(app, ui.ctx());
    // Burp opens each attack in its own results window.
    crate::intruder_history::results_window(app, ui.ctx());
    high_rate_window(app, ui.ctx());
}

/// The high-rate attack's window, with the shown tab's request and payloads.
fn high_rate_window(app: &mut App, ctx: &egui::Context) {
    use crate::fast_send_ui::{self as fast, Attack, Command};
    let shared = app.shared.clone();
    match fast::window(&mut app.intr.x.fast, &shared, ctx) {
        None => {}
        Some(Command::Repeater(row, target)) => {
            let sent = webprobe_core::intruder_run::ResultRow {
                number: row.number,
                request: row.request.to_vec(),
                ..Default::default()
            };
            crate::intruder_ui::send_row_to_repeater(app, &sent, &target);
        }
        Some(Command::Start) => {
            let sources = crate::intruder_ui::effective_sources(app);
            let kind = app.intr.attack;
            let attack = Attack {
                request: if app.intr.update_host {
                    with_target_host(&app.intr.req, &app.intr.target)
                } else {
                    app.intr.req.clone()
                },
                target: app.intr.target.clone(),
                kind,
                encoding: app.intr.x.settings.encoding.clone(),
                no_words: match sources.first() {
                    Some(intruder::PayloadSource::SimpleList { items }) => items.is_empty(),
                    first => first.is_none(),
                },
            };
            let (rules, procs) = (app.intr.rules.clone(), app.intr.ext_proc.clone());
            let session = shared.clone();
            fast::start(
                &mut app.intr.x.fast,
                &shared,
                attack,
                move |request, template| {
                    crate::intruder_ui::resolved_sets(
                        &session, request, template, kind, sources, &rules, &procs,
                    )
                    .map(|(sets, _)| sets)
                },
            );
        }
    }
}

/// "Payload count:" of a set before its processing rules.
fn payload_count(text: &str, source: &intruder::PayloadSource, base: &str) -> String {
    match source {
        intruder::PayloadSource::SimpleList { .. } => {
            text.lines().filter(|l| !l.is_empty()).count().to_string()
        }
        s if s.uses_position_base() => s.generate_for_base(base).len().to_string(),
        s => s.size().to_string(),
    }
}

/// Spaces at the start or end of a list item are sent with it and cannot be
/// seen in the list, so they are counted under it. Not for a very long list:
/// this runs on every frame.
fn outer_spaces_note(list: &str) -> Option<String> {
    let spaced = |l: &&str| l.starts_with([' ', '\t']) || l.ends_with([' ', '\t']);
    let n = (list.len() <= 1 << 20).then(|| list.lines().filter(spaced).count())?;
    (n > 0).then(|| {
        webprobe_core::util::plurals(format!(
            "{n} item(s) with a space or tab at the start or end, sent as typed"
        ))
    })
}

/// Burp's per-type payload configuration panels for the generated types.
pub(crate) fn payload_source_config(ui: &mut Ui, src: &mut intruder::PayloadSource) {
    use intruder::PayloadSource as P;
    fn note(ui: &mut Ui, t: &str) {
        ui.label(RichText::new(t).size(12.0).color(theme::ink_dim()));
        ui.add_space(6.0);
    }
    fn row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
        ui.horizontal(|ui| {
            ui.add_sized(
                [120.0, 20.0],
                egui::Label::new(RichText::new(label).size(12.5).color(theme::ink())),
            );
            add(ui);
        });
    }
    match src {
        P::SimpleList { .. } => {}
        P::RuntimeFile { path } => {
            note(
                ui,
                "This payload type lets you configure a file from which to read payload strings at runtime.",
            );
            row(ui, "Select file:", |ui| {
                crate::file_chooser::path_field(
                    ui,
                    "intruder_runtime_file",
                    path,
                    "/path/to/payloads.txt",
                    260.0,
                    crate::file_chooser::Mode::Open,
                );
            });
        }
        P::Numbers {
            random,
            from,
            to,
            step,
            how_many,
            base,
            min_digits,
            max_int_digits,
            fraction_digits,
            max_fraction_digits,
        } => {
            // Burp's Numbers panel (burp.Zrvd, 2026.7.1).
            note(
                ui,
                "This payload type generates numeric payloads within a given range and in a specified format.",
            );
            ui.strong("Number range");
            row(ui, "Type:", |ui| {
                ui.radio_value(random, false, "Sequential");
                ui.radio_value(random, true, "Random");
            });
            let hex = *base == intruder::NumberBase::Hex;
            let mut bounds_changed = false;
            row(ui, "From:", |ui| {
                bounds_changed |= ui
                    .add(egui::TextEdit::singleline(&mut from.0).desired_width(120.0))
                    .changed();
            });
            row(ui, "To:", |ui| {
                bounds_changed |= ui
                    .add(egui::TextEdit::singleline(&mut to.0).desired_width(120.0))
                    .changed();
            });
            row(ui, "Step:", |ui| {
                ui.add_enabled(
                    !*random,
                    egui::TextEdit::singleline(&mut step.0).desired_width(120.0),
                );
            });
            row(ui, "How many:", |ui| {
                ui.add_enabled(*random, egui::DragValue::new(how_many));
            });
            if bounds_changed {
                // Burp sets Max integer digits from the longer bound as typed.
                if let Some(n) = intruder::bound_digits(&from.0, &to.0, hex) {
                    *max_int_digits = n;
                    *min_digits = (*min_digits).min(n);
                }
            }
            ui.strong("Number format");
            row(ui, "Base:", |ui| {
                ui.radio_value(base, intruder::NumberBase::Decimal, "Decimal");
                ui.radio_value(base, intruder::NumberBase::Hex, "Hex");
            });
            // Raising a minimum above its maximum raises the maximum, and the
            // other way round, as Burp's fields do.
            row(ui, "Min integer digits:", |ui| {
                if ui
                    .add(egui::DragValue::new(min_digits).range(0..=127))
                    .changed()
                {
                    *max_int_digits = (*max_int_digits).max(*min_digits);
                }
            });
            row(ui, "Max integer digits:", |ui| {
                if ui
                    .add(egui::DragValue::new(max_int_digits).range(0..=127))
                    .changed()
                {
                    *min_digits = (*min_digits).min(*max_int_digits);
                }
            });
            row(ui, "Min fraction digits:", |ui| {
                if ui
                    .add_enabled(!hex, egui::DragValue::new(fraction_digits).range(0..=127))
                    .changed()
                {
                    *max_fraction_digits = (*max_fraction_digits).max(*fraction_digits);
                }
            });
            row(ui, "Max fraction digits:", |ui| {
                if ui
                    .add_enabled(
                        !hex,
                        egui::DragValue::new(max_fraction_digits).range(0..=127),
                    )
                    .changed()
                {
                    *fraction_digits = (*fraction_digits).min(*max_fraction_digits);
                }
            });
        }
        P::Dates {
            from,
            to,
            step,
            unit,
            preset,
            format,
            step_secs,
        } => {
            // Burp's Dates panel (burp.Zrvf, 2026.7.1).
            note(
                ui,
                "This payload type generates date payloads within a given range and in a specified format.",
            );
            let today = intruder::local_today();
            let mut edited = false;
            for (label, value, id) in [("From:", &mut *from, "from"), ("To:", &mut *to, "to")] {
                row(ui, label, |ui| {
                    let current = value.date().unwrap_or(today);
                    let (mut day, mut month, mut year) =
                        (current.day(), u8::from(current.month()), current.year());
                    let mut changed = ui
                        .add(egui::DragValue::new(&mut day).range(1..=31))
                        .changed();
                    egui::ComboBox::from_id_salt(("intruder-dates-month", id))
                        .selected_text(MONTH_NAMES[month as usize - 1])
                        .show_ui(ui, |ui| {
                            for (i, name) in MONTH_NAMES.iter().enumerate() {
                                changed |= ui
                                    .selectable_value(&mut month, i as u8 + 1, *name)
                                    .changed();
                            }
                        });
                    changed |= ui
                        .add(egui::DragValue::new(&mut year).range(1..=9999))
                        .changed();
                    if changed
                        && let Ok(m) = time::Month::try_from(month)
                        && let Ok(d) =
                            time::Date::from_calendar_date(year, m, day.min(m.length(year)))
                    {
                        *value = intruder::DateText::of(d);
                        edited = true;
                    }
                });
            }
            row(ui, "Step:", |ui| {
                edited |= ui
                    .add(egui::DragValue::new(step).range(1..=u32::MAX))
                    .changed();
                egui::ComboBox::from_id_salt("intruder-dates-unit")
                    .selected_text(unit.label())
                    .show_ui(ui, |ui| {
                        for u in intruder::DateUnit::ALL {
                            edited |= ui.selectable_value(unit, u, u.label()).changed();
                        }
                    });
            });
            if edited {
                // The seconds step of an older project gives way to Burp's.
                *step_secs = None;
            }
            let sample =
                time::PrimitiveDateTime::new(from.date().unwrap_or(today), time::Time::MIDNIGHT);
            let render = |pattern: &str| {
                intruder::java_date_format(pattern, sample, time::UtcOffset::UTC)
                    .unwrap_or_else(|| "invalid format".into())
            };
            row(ui, "Format:", |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        if ui.radio(preset.is_some(), "").clicked() && preset.is_none() {
                            *preset = Some(0);
                        }
                        let chosen = preset.unwrap_or(0) as usize;
                        ui.add_enabled_ui(preset.is_some(), |ui| {
                            egui::ComboBox::from_id_salt("intruder-dates-preset")
                                .selected_text(render(intruder::DATE_PRESETS[chosen]))
                                .show_ui(ui, |ui| {
                                    for (i, p) in intruder::DATE_PRESETS.iter().enumerate() {
                                        if ui.selectable_label(chosen == i, render(p)).clicked() {
                                            *preset = Some(i as u8);
                                        }
                                    }
                                });
                        });
                    });
                    ui.horizontal(|ui| {
                        if ui.radio(preset.is_none(), "").clicked() {
                            *preset = None;
                        }
                        ui.add_enabled(
                            preset.is_none(),
                            egui::TextEdit::singleline(format).desired_width(160.0),
                        );
                    });
                });
            });
            let pattern = match preset {
                Some(p) => intruder::DATE_PRESETS[*p as usize % 6].to_string(),
                None => format.clone(),
            };
            row(ui, "Example:", |ui| {
                ui.label(render(&pattern));
            });
        }
        P::BruteForcer {
            charset,
            min_len,
            max_len,
        } => {
            note(
                ui,
                "This payload type generates payloads of specified lengths that contain all permutations of a specified character set.",
            );
            row(ui, "Character set:", |ui| {
                ui.add(egui::TextEdit::singleline(charset).desired_width(230.0));
            });
            row(ui, "Min length:", |ui| {
                ui.add(egui::DragValue::new(min_len).range(0..=32));
            });
            row(ui, "Max length:", |ui| {
                ui.add(egui::DragValue::new(max_len).range(0..=32));
            });
        }
        P::NullPayloads { count, indefinite } => {
            // Burp's Null payloads panel (burp.Zrvv).
            note(
                ui,
                "This payload type generates payloads whose value is an empty string. With no payload markers configured, this can be used to repeatedly issue the base request unmodified.",
            );
            ui.horizontal(|ui| {
                ui.radio_value(indefinite, false, "Generate");
                ui.add_enabled(
                    !*indefinite,
                    egui::DragValue::new(count).range(0..=1_000_000),
                );
                ui.label("payloads");
            });
            ui.radio_value(indefinite, true, "Continue indefinitely");
        }
        P::CollaboratorPayloads {
            include_location,
            count,
        } => {
            note(
                ui,
                "This payload type generates Collaborator payloads, each with a unique identifier, for out-of-band detection. The identifiers are minted when the attack starts; interactions are matched from the Collaborator.",
            );
            row(ui, "Generate:", |ui| {
                ui.add(egui::DragValue::new(count).range(1..=100_000));
                ui.label("payloads");
            });
            ui.checkbox(include_location, "Include Collaborator server location");
        }
        P::CaseModification {
            items,
            no_change,
            lower,
            upper,
            propername,
            proper_name,
        } => {
            note(
                ui,
                "This payload type lets you configure a list of strings and apply various case modifications to each item on the list.",
            );
            let mut text = items.join("\n");
            // split('\n') keeps the trailing empty line so Enter starts a new item;
            // generate() skips blank items.
            if ui
                .add(
                    egui::TextEdit::multiline(&mut text)
                        .desired_rows(5)
                        .desired_width(ui.available_width() - 8.0)
                        .font(egui::TextStyle::Monospace),
                )
                .changed()
            {
                *items = text.split('\n').map(str::to_string).collect();
            }
            ui.checkbox(no_change, "No change");
            ui.checkbox(lower, "To lower case");
            ui.checkbox(upper, "To upper case");
            ui.checkbox(propername, "To Propername");
            ui.checkbox(proper_name, "To ProperName");
        }
        P::CharacterFrobber { base } => {
            // Burp's Character frobber panel (burp.Zrv_).
            note(
                ui,
                "This payload type operates on a string input and modifies the value of each character position in turn. It is useful to quickly test which parts of a long string have an effect on the application's processing.",
            );
            row(ui, "Operate on:", |ui| {
                ui.vertical(|ui| {
                    if ui
                        .radio(base.is_none(), "Base value of payload position")
                        .clicked()
                    {
                        *base = None;
                    }
                    ui.horizontal(|ui| {
                        if ui.radio(base.is_some(), "Specific string:").clicked() && base.is_none()
                        {
                            *base = Some(String::new());
                        }
                        let mut text = base.clone().unwrap_or_default();
                        if ui
                            .add_enabled(
                                base.is_some(),
                                egui::TextEdit::singleline(&mut text).desired_width(200.0),
                            )
                            .changed()
                        {
                            *base = Some(text);
                        }
                    });
                });
            });
        }
        P::CharacterBlocks {
            base,
            min_len,
            max_len,
            step,
        } => {
            note(
                ui,
                "This payload type generates blocks of a given input string, with specified lengths.",
            );
            row(ui, "Base string:", |ui| {
                ui.add(egui::TextEdit::singleline(base).desired_width(230.0));
            });
            row(ui, "Min length:", |ui| {
                ui.add(egui::DragValue::new(min_len).range(0..=100_000));
            });
            row(ui, "Max length:", |ui| {
                ui.add(egui::DragValue::new(max_len).range(0..=100_000));
            });
            row(ui, "Step:", |ui| {
                ui.add(egui::DragValue::new(step).range(1..=100_000));
            });
        }
        _ => crate::intruder_ui::source_config(ui, &mut *src),
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new(crate::intruder_ui::generated_note(src))
            .size(12.0)
            .color(theme::ink_hint()),
    );
}

/// The month names in Burp's Dates combo boxes.
const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
