//! The Customize section of Settings > Appearance: the controls for the
//! user's interface customizations (`ui_prefs`).

use crate::ui_prefs::{
    Feel, Rgb, STATUS_ITEMS, TOOLBAR_ITEMS, UiPrefs, export_theme, get, read_theme, update,
    write_theme,
};

/// A section heading in the Customize list.
fn heading(ui: &mut egui::Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(
        egui::RichText::new(text)
            .size(12.5)
            .color(crate::theme::ink_faint()),
    );
}

/// One optional colour: a checkbox to override, the picker, and the value.
fn color_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut Option<Rgb>,
    fallback: egui::Color32,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let mut on = value.is_some();
        if ui.checkbox(&mut on, label).changed() {
            *value = on.then(|| Rgb::from_color(fallback));
            changed = true;
        }
        if let Some(rgb) = value.as_mut() {
            let mut color = rgb.color();
            if egui::color_picker::color_edit_button_srgba(
                ui,
                &mut color,
                egui::color_picker::Alpha::Opaque,
            )
            .changed()
            {
                *rgb = Rgb::from_color(color);
                changed = true;
            }
            ui.label(egui::RichText::new(rgb.hex()).monospace().size(11.5));
        }
    });
    changed
}

/// The customization controls under Settings > Appearance.
pub fn settings_ui(ui: &mut egui::Ui, tab_names: &[&str]) {
    use crate::theme;
    let mut p = get();
    let before = p.clone();
    let tokens = theme::Tokens::for_palette(theme::appearance().0);

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new("Colours")
            .size(12.5)
            .color(theme::ink_faint()),
    );
    color_row(ui, "Accent", &mut p.accent, theme::c(theme::ORANGE));
    color_row(ui, "Background", &mut p.colors.background, tokens.surface);
    color_row(ui, "Text", &mut p.colors.text, tokens.ink);
    color_row(ui, "Borders", &mut p.colors.border, tokens.line);
    color_row(
        ui,
        "Selection",
        &mut p.colors.selection,
        tokens.selection_bg,
    );
    color_row(ui, "Table headers", &mut p.colors.header, tokens.header_bg);
    color_row(ui, "Links", &mut p.colors.link, theme::accent());
    color_row(ui, "Selected text", &mut p.colors.selected_text, tokens.ink);
    color_row(
        ui,
        "Row under the pointer",
        &mut p.colors.row_hover,
        tokens.row_hover_bg,
    );
    color_row(ui, "Alternate rows", &mut p.colors.zebra, tokens.zebra);
    color_row(
        ui,
        "Editor and field background",
        &mut p.colors.editor_background,
        ui.visuals().extreme_bg_color,
    );
    ui.checkbox(&mut p.striped_rows, "Shade alternate table rows");

    heading(ui, "Issue severity colours");
    for (label, slot, sev) in [
        ("High", &mut p.severity.high, "high"),
        ("Medium", &mut p.severity.medium, "medium"),
        ("Low", &mut p.severity.low, "low"),
        ("Information", &mut p.severity.info, "info"),
    ] {
        // The palette's colour, as the starting point of a new override.
        let fallback = if slot.is_some() {
            theme::c(theme::ORANGE)
        } else {
            theme::issue_colour(sev)
        };
        color_row(ui, label, slot, fallback);
    }

    heading(ui, "Message syntax colours");
    let ec = theme::palette_editor_colours();
    color_row(
        ui,
        "Request and status line",
        &mut p.syntax.first_line,
        ec.first_line,
    );
    color_row(
        ui,
        "Header names",
        &mut p.syntax.header_name,
        ec.header_name,
    );
    color_row(
        ui,
        "Header values",
        &mut p.syntax.header_value,
        ec.header_value,
    );
    color_row(
        ui,
        "Parameter names",
        &mut p.syntax.param_name,
        ec.param_name,
    );
    color_row(
        ui,
        "Parameter values",
        &mut p.syntax.param_value,
        ec.param_value,
    );
    color_row(
        ui,
        "Quoted strings",
        &mut p.syntax.literal_string,
        ec.literal_string,
    );

    heading(ui, "Shape and motion");
    let f = &mut p.feel;
    ui.checkbox(&mut p.square_corners, "Square corners");
    ui.add_enabled_ui(!p.square_corners, |ui| {
        ui.horizontal(|ui| {
            ui.label("Corner radius");
            ui.add(egui::Slider::new(&mut f.corner_radius, 0..=16).suffix(" px"));
        });
    });
    ui.horizontal(|ui| {
        ui.label("Border width");
        ui.add(egui::Slider::new(&mut f.border_width, 0.0..=4.0).suffix("×"));
    });
    ui.horizontal(|ui| {
        ui.label("Spacing");
        ui.add(egui::Slider::new(&mut f.spacing, 0.5..=2.0).suffix("×"));
    });
    ui.horizontal(|ui| {
        let mut custom = f.scrollbar_width.is_some();
        if ui.checkbox(&mut custom, "Scroll bar width").changed() {
            f.scrollbar_width = custom.then_some(12.0);
        }
        if let Some(w) = f.scrollbar_width.as_mut() {
            ui.add(egui::Slider::new(w, 4.0..=24.0).suffix(" px"));
        }
    });
    ui.checkbox(
        &mut f.floating_scrollbars,
        "Scroll bars float over the content",
    );
    ui.checkbox(&mut f.shadows, "Shadows under windows and menus");
    ui.checkbox(&mut f.animations, "Animations");
    ui.horizontal(|ui| {
        ui.label("Tooltip delay");
        ui.add(egui::Slider::new(&mut f.tooltip_delay, 0.0..=3.0).suffix(" s"));
    });
    ui.checkbox(&mut f.cursor_blink, "Blinking text cursor");
    ui.horizontal(|ui| {
        ui.label("Text cursor width");
        ui.add(egui::Slider::new(&mut f.cursor_width, 1.0..=6.0).suffix(" px"));
    });
    if *f != Feel::default() && ui.small_button("Reset shape and motion").clicked() {
        *f = Feel::default();
    }

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new("Message editor")
            .size(12.5)
            .color(theme::ink_faint()),
    );
    ui.horizontal(|ui| {
        ui.label("Font size");
        ui.add(
            egui::DragValue::new(&mut p.editor_font_scale)
                .speed(0.05)
                .range(0.7..=2.0)
                .suffix("×"),
        );
        ui.label(
            egui::RichText::new(format!("{:.1} px", theme::FONT_MONO * p.editor_font_scale))
                .color(theme::ink_hint()),
        );
    });

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new("Tool tabs")
            .size(12.5)
            .color(theme::ink_faint()),
    );
    let names = tab_names;
    ui.horizontal(|ui| {
        ui.label("Open on");
        let current = p
            .startup_tab
            .clone()
            .unwrap_or_else(|| "Dashboard".to_string());
        egui::ComboBox::from_id_salt("ui_prefs_startup_tab")
            .selected_text(current.clone())
            .show_ui(ui, |ui| {
                for name in names {
                    if ui.selectable_label(current == *name, *name).clicked() {
                        p.startup_tab = (*name != "Dashboard").then(|| name.to_string());
                    }
                }
            });
    });
    ui.label(
        egui::RichText::new(
            "Shown in the tab row (a hidden tab stays in the command palette, Ctrl+K):",
        )
        .color(theme::ink_hint()),
    );
    ui.horizontal_wrapped(|ui| {
        let visible = names.len() - p.hidden_tabs.len();
        for name in names {
            let mut shown = !p.hidden_tabs.iter().any(|t| t == name);
            // At least one tab stays in the row.
            let last = shown && visible <= 1;
            if ui
                .add_enabled(!last, egui::Checkbox::new(&mut shown, *name))
                .changed()
            {
                if shown {
                    p.hidden_tabs.retain(|t| t != name);
                } else {
                    p.hidden_tabs.push(name.to_string());
                }
            }
        }
    });

    ui.horizontal(|ui| {
        ui.label("Selected tab underline");
        ui.add(egui::Slider::new(&mut p.tab_underline, 0.0..=8.0).suffix(" px"));
    });
    ui.checkbox(
        &mut p.accent_selected_tab,
        "Selected tab label in the accent colour",
    );
    ui.label(egui::RichText::new("Tab names (blank keeps the default):").color(theme::ink_hint()));
    egui::Grid::new("ui_prefs_tab_labels")
        .num_columns(4)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            for (i, name) in names.iter().enumerate() {
                ui.label(*name);
                let mut label = p.tab_labels.get(*name).cloned().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut label)
                            .desired_width(110.0)
                            .hint_text(*name),
                    )
                    .changed()
                {
                    if label.trim().is_empty() {
                        p.tab_labels.remove(*name);
                    } else {
                        p.tab_labels.insert(name.to_string(), label);
                    }
                }
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
        });

    heading(ui, "Tool bar");
    ui.horizontal_wrapped(|ui| {
        for item in TOOLBAR_ITEMS {
            let mut shown = !p.hidden_toolbar.iter().any(|t| t == item);
            if ui.checkbox(&mut shown, item).changed() {
                if shown {
                    p.hidden_toolbar.retain(|t| t != item);
                } else {
                    p.hidden_toolbar.push(item.to_string());
                }
            }
        }
    });

    heading(ui, "Status bar");
    ui.checkbox(&mut p.hide_status_bar, "Hide the status bar");
    ui.horizontal_wrapped(|ui| {
        for item in STATUS_ITEMS {
            let mut shown = !p.hidden_status.iter().any(|t| t == item);
            if ui.checkbox(&mut shown, item).changed() {
                if shown {
                    p.hidden_status.retain(|t| t != item);
                } else {
                    p.hidden_status.push(item.to_string());
                }
            }
        }
    });

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new("Theme file")
            .size(12.5)
            .color(theme::ink_faint()),
    );
    let path_id = egui::Id::unique("ui_prefs_theme_path");
    let mut path: String = ui
        .data_mut(|d| d.get_temp(path_id))
        .unwrap_or_else(|| "webprobe-theme.json".to_string());
    ui.horizontal(|ui| {
        crate::file_chooser::path_field(
            ui,
            "ui_prefs_theme_file",
            &mut path,
            "theme .json",
            300.0,
            crate::file_chooser::Mode::Any,
        );
        if ui.button("Export theme").clicked() {
            let palette = match theme::appearance().0 {
                theme::Palette::Dark => "dark",
                theme::Palette::Light => "light",
                theme::Palette::HighContrast => "high_contrast",
            };
            match write_theme(&path, &export_theme(palette)) {
                Ok(()) => crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Theme saved to {path}"),
                ),
                Err(e) => crate::feedback::toast(crate::feedback::Level::Error, e.to_string()),
            }
        }
        if ui.button("Import theme").clicked() {
            match read_theme(&path) {
                Ok(t) => {
                    // Taken below with the rest, so one save covers it.
                    p.accent = t.accent;
                    p.colors = t.colors.clone();
                    p.square_corners = t.square_corners;
                    p.severity = t.severity.clone();
                    p.syntax = t.syntax.clone();
                    if let Some(feel) = t.feel.clone() {
                        p.feel = feel;
                    }
                    let (_, density, scale) = theme::appearance();
                    theme::set_appearance(theme::Palette::parse(&t.palette), density, scale);
                    crate::feedback::toast(
                        crate::feedback::Level::Success,
                        format!("Theme loaded from {path}"),
                    );
                }
                Err(e) => crate::feedback::toast(crate::feedback::Level::Error, e.to_string()),
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(path_id, path));

    ui.add_space(8.0);
    if ui
        .add_enabled(
            p != UiPrefs::default(),
            egui::Button::new("Reset all customizations"),
        )
        .on_hover_text(
            "Every setting in this list: colours, shape and motion, editor font, tabs, tool bar and status bar",
        )
        .clicked()
    {
        p = UiPrefs::default();
    }

    if p != before {
        update(|saved| *saved = p);
    }
}
