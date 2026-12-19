//! The Customize section of Settings > Appearance: the controls for the
//! user's interface customizations (`ui_prefs`).

use crate::ui_prefs::{
    Rgb, STATUS_ITEMS, UiPrefs, export_theme, get, read_theme, update, write_theme,
};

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
    ui.checkbox(&mut p.square_corners, "Square corners");
    ui.checkbox(&mut p.striped_rows, "Shade alternate table rows");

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

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new("Status bar")
            .size(12.5)
            .color(theme::ink_faint()),
    );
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
            "Accent, colours, corners, striping, editor font, tabs, status bar and startup tab",
        )
        .clicked()
    {
        p = UiPrefs::default();
    }

    if p != before {
        update(|saved| *saved = p);
    }
}
