//! The Customize section of Settings > Appearance: the controls for the
//! user's interface customizations (`ui_prefs`).

use crate::theme;
use crate::ui_prefs::{
    Colors, Corner, Editor, EditorTheme, EditorView, EvidenceTabs, Feel, Fonts, Rgb, STATUS_ITEMS,
    StatusBar, TOOLBAR_ITEMS, TabStyle, Tables, TimeFormat, Toasts, ToolTabs, UiPrefs,
    export_theme, get, read_theme, update, write_theme,
};

/// "Title bar actions": the user's own buttons in the menu bar, in order.
fn title_actions(ui: &mut egui::Ui, list: &mut Vec<String>) {
    use crate::shortcuts::{ACTIONS, runnable};
    use crate::ui_prefs::{SEPARATOR, TITLE_ACTIONS_MAX};
    let name = |id: &str| match id {
        SEPARATOR => "Separator".to_string(),
        id => runnable(id).map_or_else(
            || format!("{id} (not in this version)"),
            |i| ACTIONS[i].label.to_string(),
        ),
    };
    ui.label("Title bar actions");
    let last = list.len().saturating_sub(1);
    let (mut up, mut remove) = (None, None);
    for (i, id) in list.iter().enumerate() {
        ui.horizontal(|ui| {
            if (ui.add_enabled(i > 0, egui::Button::new("Up").small())).clicked() {
                up = Some(i);
            }
            if (ui.add_enabled(i < last, egui::Button::new("Down").small())).clicked() {
                up = Some(i + 1);
            }
            if ui.small_button("Remove").clicked() {
                remove = Some(i);
            }
            ui.label(name(id));
        });
    }
    if let Some(i) = up {
        list.swap(i - 1, i);
    }
    if let Some(i) = remove {
        list.remove(i);
    }
    ui.add_enabled_ui(list.len() < TITLE_ACTIONS_MAX, |ui| {
        ui.menu_button("Add action or separator", |ui| {
            if ui.button("Separator").clicked() {
                list.push(SEPARATOR.to_string());
                ui.close();
            }
            ui.separator();
            for action in ACTIONS.iter().filter(|a| runnable(a.id).is_some()) {
                if ui.button(action.label).clicked() {
                    list.push(action.id.to_string());
                    ui.close();
                }
            }
        });
    });
}

/// The font file for messages and code: typed, checked when "Use this font" is
/// pressed, and only then put in force.
fn editor_font(ui: &mut egui::Ui, font: &mut String) {
    let id = egui::Id::unique("ui_prefs_editor_font");
    let mut draft: String = ui.data(|d| d.get_temp(id)).unwrap_or_else(|| font.clone());
    ui.horizontal(|ui| {
        let label = ui.label("Font");
        ui.add(
            egui::TextEdit::singleline(&mut draft)
                .hint_text("Source Code Pro (built in), or a .ttf or .otf file")
                .desired_width(320.0),
        )
        .labelled_by(label.id);
        let typed = draft.trim();
        let new = !typed.is_empty() && typed != font.as_str();
        if ui
            .add_enabled(new, egui::Button::new("Use this font"))
            .on_hover_text("It must be monospaced.")
            .clicked()
        {
            match theme::read_code_font(typed) {
                Ok(_) => *font = typed.to_string(),
                Err(why) => crate::feedback::toast(
                    crate::feedback::Level::Warn,
                    format!("This font cannot be used: {why}"),
                ),
            }
        }
        if ui
            .add_enabled(!font.is_empty(), egui::Button::new("Built-in font"))
            .clicked()
        {
            font.clear();
            draft.clear();
        }
    });
    ui.data_mut(|d| d.insert_temp(id, draft));
}

/// A labelled slider on one row.
fn slider(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut f32,
    range: std::ops::RangeInclusive<f32>,
    suffix: &str,
) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.add(egui::Slider::new(value, range).suffix(suffix));
    });
}

/// A small "Reset <section>" button, shown once the section differs from
/// its defaults.
fn reset_section<T: PartialEq + Default>(ui: &mut egui::Ui, label: &str, value: &mut T) {
    if *value != T::default() && ui.small_button(label).clicked() {
        *value = T::default();
    }
}

/// A combo box over a fixed list of choices.
fn choice<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    label: &str,
    id: &str,
    value: &mut T,
    all: &[T],
    name: impl Fn(T) -> &'static str,
) {
    ui.horizontal(|ui| {
        ui.label(label);
        egui::ComboBox::from_id_salt(id)
            .selected_text(name(*value))
            .show_ui(ui, |ui| {
                for v in all {
                    ui.selectable_value(value, *v, name(*v));
                }
            });
    });
}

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
    color_row(
        ui,
        "Tags and selectors",
        &mut p.syntax.tag_name,
        ec.tag_name,
    );
    color_row(ui, "Keywords", &mut p.syntax.keyword, ec.keyword);
    color_row(ui, "Comments", &mut p.syntax.comment, ec.comment);

    heading(ui, "More colours");
    {
        let c = &mut p.colors;
        let vis = ui.visuals().clone();
        color_row(ui, "Hints and captions", &mut c.hint_text, tokens.ink_hint);
        color_row(
            ui,
            "Secondary labels",
            &mut c.secondary_text,
            tokens.ink_faint,
        );
        color_row(ui, "Menu bar and status bar", &mut c.bars, tokens.chrome);
        color_row(ui, "Success", &mut c.success, theme::c(theme::GOOD));
        color_row(ui, "Warnings", &mut c.warning, theme::c(theme::WARN));
        color_row(ui, "Errors", &mut c.error, theme::c(theme::BAD));
        color_row(
            ui,
            "Windows and menus",
            &mut c.window_background,
            vis.window_fill,
        );
        color_row(
            ui,
            "Buttons and controls",
            &mut c.button,
            vis.widgets.inactive.weak_bg_fill,
        );
        color_row(
            ui,
            "Control under the pointer",
            &mut c.button_hover,
            vis.widgets.hovered.weak_bg_fill,
        );
        color_row(
            ui,
            "Text cursor",
            &mut c.text_cursor,
            vis.text_cursor.stroke.color,
        );
        color_row(ui, "Line numbers", &mut c.line_numbers, ec.line_numbers);
        color_row(
            ui,
            "Line number rule",
            &mut c.gutter_border,
            ec.gutter_border,
        );
        color_row(
            ui,
            "Search matches",
            &mut c.search_highlight,
            ec.search_highlight,
        );
        color_row(ui, "Tab under the pointer", &mut c.tab_hover, tokens.zebra);
        let more = Colors {
            hint_text: None,
            secondary_text: None,
            bars: None,
            success: None,
            warning: None,
            error: None,
            window_background: None,
            button: None,
            button_hover: None,
            text_cursor: None,
            line_numbers: None,
            gutter_border: None,
            search_highlight: None,
            tab_hover: None,
            ..c.clone()
        };
        if *c != more && ui.small_button("Reset these colours").clicked() {
            *c = more;
        }
    }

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

    heading(ui, "Controls");
    ui.checkbox(&mut f.hand_cursor, "Hand pointer over buttons and links");
    ui.checkbox(&mut f.button_frames, "Frames around buttons");
    ui.checkbox(&mut f.slider_fill, "Fill sliders up to the handle");
    ui.checkbox(&mut f.smooth_scrolling, "Smooth scrolling");
    slider(
        ui,
        "Check box size",
        &mut f.checkbox_size,
        10.0..=28.0,
        " px",
    );
    slider(
        ui,
        "Indent of nested items",
        &mut f.indent,
        0.0..=40.0,
        " px",
    );
    slider(ui, "Hover growth", &mut f.hover_grow, 0.0..=4.0, " px");
    slider(
        ui,
        "Panel edge grab width",
        &mut f.splitter_grab,
        1.0..=16.0,
        " px",
    );
    if *f != Feel::default()
        && ui
            .small_button("Reset shape, motion and controls")
            .clicked()
    {
        *f = Feel::default();
    }

    heading(ui, "Text sizes");
    let fo = &mut p.fonts;
    slider(ui, "Headings", &mut fo.heading_scale, 0.7..=2.0, "×");
    slider(ui, "Small text", &mut fo.small_scale, 0.7..=2.0, "×");
    slider(ui, "Buttons", &mut fo.button_scale, 0.7..=2.0, "×");
    reset_section::<Fonts>(ui, "Reset text sizes", fo);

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
    editor_font(ui, &mut p.editor_font);
    choice(
        ui,
        "Message theme",
        "ui_prefs_editor_theme",
        &mut p.editor.theme,
        &EditorTheme::ALL,
        EditorTheme::label,
    );

    heading(ui, "New message editors");
    let ed = &mut p.editor;
    choice(
        ui,
        "Open in",
        "ui_prefs_editor_view",
        &mut ed.default_view,
        &EditorView::ALL,
        EditorView::label,
    );
    ui.checkbox(&mut ed.wrap, "Wrap long lines");
    ui.checkbox(&mut ed.show_non_printing, "Show non-printing characters");
    ui.checkbox(&mut ed.case_sensitive_search, "Case-sensitive search");
    reset_section::<Editor>(ui, "Reset editor defaults", ed);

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
            "Shown in the tab row (a hidden tab stays in the command palette, Ctrl+Shift+K):",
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
                    // A grid narrows a plain field to what its column has.
                    .add_sized(
                        [110.0, ui.spacing().interact_size.y],
                        egui::TextEdit::singleline(&mut label).hint_text(*name),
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

    heading(ui, "Tool tab row");
    let tt = &mut p.tool_tabs;
    choice(
        ui,
        "Style",
        "ui_prefs_tab_style",
        &mut tt.style,
        &TabStyle::ALL,
        TabStyle::label,
    );
    if tt.style == TabStyle::Vertical {
        ui.checkbox(&mut tt.collapsed, "Only the icons");
    }
    slider(ui, "Tab text size", &mut tt.font_size, 9.0..=20.0, " px");
    slider(ui, "Tab padding", &mut tt.padding, 2.0..=30.0, " px");
    slider(ui, "Tab row height", &mut tt.row_height, 24.0..=64.0, " px");
    ui.checkbox(&mut tt.hover_highlight, "Shade the tab under the pointer");
    ui.checkbox(&mut tt.underline_top, "Selected tab marked along the top");
    ui.checkbox(&mut tt.uppercase, "Tab names in capitals");
    ui.checkbox(
        &mut p.open_tool_on_send,
        "Open the tool when an item is sent to it",
    );
    // The style is a choice of its own, not a measure to put right.
    let style = tt.style;
    let mut measures = ToolTabs {
        style: ToolTabs::default().style,
        ..tt.clone()
    };
    reset_section::<ToolTabs>(ui, "Reset tab row", &mut measures);
    *tt = ToolTabs { style, ..measures };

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
    let sb = &mut p.status_bar;
    ui.checkbox(&mut sb.at_top, "Status bar under the tool tabs");
    ui.checkbox(&mut sb.clock, "Clock");
    slider(ui, "Status bar height", &mut sb.height, 20.0..=60.0, " px");
    reset_section::<StatusBar>(ui, "Reset status bar look", sb);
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

    heading(ui, "Window");
    let lay = &mut p.layout;
    ui.horizontal(|ui| {
        ui.label("Title");
        ui.add(
            egui::TextEdit::singleline(&mut lay.title_format)
                .desired_width(220.0)
                .hint_text("empty hides the title"),
        );
        if lay.title_format != crate::ui_prefs::DEFAULT_TITLE
            && ui.small_button("Default").clicked()
        {
            lay.title_format = crate::ui_prefs::DEFAULT_TITLE.to_string();
        }
    });
    ui.label(
        egui::RichText::new("{project} is replaced by the project's name.")
            .color(theme::ink_hint()),
    );
    title_actions(ui, &mut lay.title_actions);
    slider(
        ui,
        "Margin around the tools",
        &mut lay.content_margin,
        0.0..=40.0,
        " px",
    );
    ui.checkbox(
        &mut lay.target_inspector_open,
        "Target site map Inspector open at start",
    );

    heading(ui, "Notifications");
    let to = &mut p.toasts;
    ui.checkbox(&mut to.enabled, "Show notifications (errors always show)");
    choice(
        ui,
        "Corner",
        "ui_prefs_toast_corner",
        &mut to.corner,
        &Corner::ALL,
        Corner::label,
    );
    slider(ui, "Shown for", &mut to.seconds, 1.0..=60.0, " s");
    ui.horizontal(|ui| {
        ui.label("At most");
        ui.add(egui::Slider::new(&mut to.max, 1..=10));
    });
    reset_section::<Toasts>(ui, "Reset notifications", to);

    heading(ui, "Tables");
    let tb = &mut p.tables;
    slider(ui, "Cell text size", &mut tb.font_size, 9.0..=20.0, " px");
    slider(
        ui,
        "Header text size",
        &mut tb.header_font_size,
        9.0..=20.0,
        " px",
    );
    ui.checkbox(&mut tb.hover_wash, "Shade the row under the pointer");
    ui.checkbox(&mut tb.column_dividers, "Lines between header cells");
    choice(
        ui,
        "Times",
        "ui_prefs_time_format",
        &mut tb.time_format,
        &TimeFormat::ALL,
        TimeFormat::label,
    );
    reset_section::<Tables>(ui, "Reset tables", tb);

    heading(ui, "Issues");
    choice(
        ui,
        "Evidence groups",
        "ui_prefs_evidence_tabs",
        &mut p.evidence_tabs,
        &EvidenceTabs::ALL,
        EvidenceTabs::label,
    );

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
                    if let Some(fonts) = t.fonts.clone() {
                        p.fonts = fonts;
                    }
                    let (_, density, scale) = theme::appearance();
                    theme::set_follow_system(false);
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
    // The folder used last is not a customization: a reset keeps it.
    let defaults = UiPrefs {
        last_save_dir: p.last_save_dir.clone(),
        // The tools' user settings have their own pages.
        tools: p.tools.clone(),
        ..UiPrefs::default()
    };
    if ui
        .add_enabled(
            p != defaults,
            egui::Button::new("Reset all customizations"),
        )
        .on_hover_text(
            "Every setting in this list: colours, shape and motion, controls, text sizes, editor, tabs, tool bar, status bar, window, notifications and tables",
        )
        .clicked()
    {
        p = defaults;
    }

    if p != before {
        // Only the settings on this page: the folder used last may have
        // changed since the frame began (an export finishing on a worker).
        update(|saved| {
            let last_save_dir = saved.last_save_dir.take();
            *saved = UiPrefs { last_save_dir, ..p };
        });
    }
}
