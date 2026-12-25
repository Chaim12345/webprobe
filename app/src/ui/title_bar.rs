//! F-19: the project switcher in the title bar. Burp 2026.11's title bar
//! shows the open project and switches it from there: the centered
//! "WebProbe - <project>" label in the menu bar is the menu. It switches
//! project in this window or opens one in a new window. A new window is
//! another WebProbe process with the same `--project-file` the desktop
//! already takes on its command line; a bare process shows the start
//! chooser, as it does when launched without one.

use crate::ui::*;
use crate::*;

/// What the title bar calls the open project: "Temporary project" while
/// the session lives in a per-process temporary file, the file's stem
/// otherwise.
pub fn project_display_name(proj: &ProjectView) -> String {
    if is_temporary_path(&proj.path) {
        return "Temporary project".into();
    }
    let stem = std::path::Path::new(&proj.path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if stem.is_empty() {
        "Untitled project".into()
    } else {
        stem.to_string()
    }
}

/// A path made by `project_io::temporary_project_path`: the marker of a
/// project that keeps its settings but drops its contents on exit.
pub(crate) fn is_temporary_path(path: &str) -> bool {
    std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.starts_with("webprobe-temporary-") && n.ends_with(".json"))
        .unwrap_or(false)
}

/// The arguments for a new window: `--project-file` when a project is
/// named, nothing otherwise (the new window then shows the start chooser).
pub fn new_window_args(project: Option<&str>) -> Vec<String> {
    match project {
        Some(p) => vec!["--project-file".into(), p.to_string()],
        None => Vec::new(),
    }
}

/// Open another WebProbe window. The running executable re-launches with
/// the arguments `new_window_args` builds.
pub fn open_in_new_window(project: Option<&str>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this executable: {e}"))?;
    let mut cmd = webprobe_core::program::command(exe);
    webprobe_core::child_env::restore(&mut cmd);
    cmd.args(new_window_args(project))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("could not start a new window: {e}"))
}

/// The switcher menu behind the title. The first three items switch the
/// project in this window (the same calls the Project menu makes); the
/// last two open another window instead.
pub fn switcher_menu(app: &mut App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.spacing_mut().button_padding.y = 4.0;
    if ui.button("New temporary project").clicked() {
        if let Err(e) = crate::project_start::new_project(app, None) {
            feedback::toast(feedback::Level::Error, e);
        }
        ui.close();
    }
    if ui.button("New or open project\u{2026}").clicked() {
        app.proj.chooser.open = true;
        app.proj.chooser.at_start = false;
        ui.close();
    }
    let recent = crate::project_start::recent_projects(ui.ctx());
    ui.add_enabled_ui(!recent.is_empty(), |ui| {
        ui.menu_button("Open recent project", |ui| {
            for (p, exists) in recent.iter() {
                if ui
                    .add_enabled(*exists, egui::Button::new(p.clone()))
                    .clicked()
                {
                    if let Err(e) = crate::project_start::open_in_background(app, p) {
                        feedback::toast(feedback::Level::Error, e);
                    }
                    ui.close();
                }
            }
        });
    });
    ui.separator();
    if ui.button("New window").clicked() {
        if let Err(e) = open_in_new_window(None) {
            feedback::toast(feedback::Level::Error, e);
        }
        ui.close();
    }
    ui.add_enabled_ui(!recent.is_empty(), |ui| {
        ui.menu_button("Open recent in new window", |ui| {
            for (p, exists) in recent.iter() {
                if ui
                    .add_enabled(*exists, egui::Button::new(p.clone()))
                    .clicked()
                {
                    if let Err(e) = open_in_new_window(Some(p)) {
                        feedback::toast(feedback::Level::Error, e);
                    }
                    ui.close();
                }
            }
        });
    });
}

/// The quick search box at the right end of the menu bar `bar` (#2097), when
/// it fits beside the title. Returns where it begins and its command when it
/// was clicked.
pub(crate) fn search_box(
    ui: &mut Ui,
    keys: &crate::shortcuts::Shortcuts,
    bar: egui::Rect,
    menus_right: f32,
) -> (f32, Option<usize>) {
    const WIDTH: f32 = 170.0;
    // The title is in the middle: its half and the box have to fit.
    const TITLE: f32 = 220.0;
    let left = bar.right() - WIDTH - 6.0;
    let command = crate::shortcuts::index_of("open_quick_search");
    let Some(command) = command.filter(|_| left > (bar.center().x + TITLE).max(menus_right)) else {
        return (bar.right(), None);
    };
    let size = egui::vec2(WIDTH, 20.0_f32.min(bar.height()));
    let rect = egui::Rect::from_min_size(egui::pos2(left, bar.center().y - size.y / 2.0), size);
    let hit = ui.interact(
        rect,
        egui::Id::unique("title_quick_search"),
        egui::Sense::click(),
    );
    hit.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, "Quick search")
    });
    let line = if hit.hovered() {
        theme::line_strong()
    } else {
        theme::line()
    };
    let stroke = egui::Stroke::new(1.0, line);
    let kind = egui::StrokeKind::Inside;
    (ui.painter()).rect(rect, 3.0, theme::surface(), stroke, kind);
    let text = |align: egui::Align2, at: egui::Pos2, text: String| {
        let font = egui::FontId::proportional(12.0);
        ui.painter().text(at, align, text, font, theme::ink_faint());
    };
    let inside = rect.shrink2(egui::vec2(6.0, 0.0));
    let label = format!("{} Quick search", theme::icon::MAGNIFYING_GLASS);
    text(egui::Align2::LEFT_CENTER, inside.left_center(), label);
    if let Some(chord) = keys.chord_for(command) {
        text(
            egui::Align2::RIGHT_CENTER,
            inside.right_center(),
            chord.format(),
        );
    }
    let hit = hit.on_hover_text(
        "Find a tab or an item in Repeater, Intruder, Collaborator and Organizer, or decode a value",
    );
    (left - 6.0, hit.clicked().then_some(command))
}

/// The user's own buttons (Settings > Appearance, "Title bar actions") at the
/// right end of the menu bar `bar`, clear of the menus that end at
/// `menus_right`. What does not fit is in a "\u{bb}" menu. Returns where the
/// buttons begin and the command that was clicked.
pub(crate) fn actions(
    ui: &mut Ui,
    keys: &crate::shortcuts::Shortcuts,
    bar: egui::Rect,
    menus_right: f32,
) -> (f32, Option<usize>) {
    use crate::shortcuts::{ACTIONS, runnable};
    const GAP: f32 = 4.0;
    const LINE: f32 = 7.0;
    const MORE: f32 = 26.0;
    // `None` is a separator.
    let items: Vec<Option<usize>> = crate::ui_prefs::with(|p| {
        let kept = p.layout.title_actions.iter();
        // A command this version does not have is left out.
        kept.filter_map(|id| match id.as_str() {
            crate::ui_prefs::SEPARATOR => Some(None),
            id => runnable(id).map(Some),
        })
        .collect()
    });
    if items.is_empty() {
        return (bar.right(), None);
    }
    let pad = 2.0 * ui.spacing().button_padding.x;
    let font = egui::TextStyle::Button.resolve(ui.style());
    let widths: Vec<f32> = (items.iter())
        .map(|item| match item {
            Some(idx) => {
                let text = ACTIONS[*idx].label.to_string();
                let ink = theme::ink();
                let galley = ui.painter().layout_no_wrap(text, font.clone(), ink);
                galley.size().x + pad + GAP
            }
            None => LINE + GAP,
        })
        .collect();
    let room = bar.right() - menus_right - 24.0;
    let shown = if widths.iter().sum::<f32>() <= room {
        items.len()
    } else {
        let mut left = room - MORE - GAP;
        (widths.iter())
            .take_while(|w| {
                left -= **w;
                left >= 0.0
            })
            .count()
    };
    let more = shown < items.len();
    let width = widths[..shown].iter().sum::<f32>() + if more { MORE + GAP } else { 0.0 };
    let left = bar.right() - width;
    let place = egui::Rect::from_min_max(egui::pos2(left, bar.top()), bar.max);
    let mut clicked = None;
    let mut entry = |ui: &mut Ui, item: &Option<usize>| {
        let Some(idx) = *item else {
            ui.add(egui::Separator::default().spacing(LINE));
            return;
        };
        let mut button = ui.button(ACTIONS[idx].label);
        if let Some(chord) = keys.chord_for(idx) {
            button = button.on_hover_text(chord.format());
        }
        if button.clicked() {
            clicked = Some(idx);
            ui.close();
        }
    };
    let layout = egui::Layout::left_to_right(egui::Align::Center);
    let builder = egui::UiBuilder::new().max_rect(place).layout(layout);
    ui.scope_builder(builder, |ui| {
        ui.spacing_mut().item_spacing.x = GAP;
        for item in &items[..shown] {
            entry(ui, item);
        }
        if more {
            ui.menu_button("\u{bb}", |ui| {
                for item in &items[shown..] {
                    entry(ui, item);
                }
            });
        }
    });
    (left, clicked)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-19: clicking the title opens the project switcher, with both the
    /// this-window items and the new-window ones.
    #[test]
    fn clicking_the_title_opens_the_project_switcher() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
        let frame = |events: Vec<egui::Event>, app: &mut App| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| crate::ui::show(app, ui));
            let texts: Vec<(String, egui::Rect)> = out
                .shapes
                .iter()
                .filter_map(|cs| match &cs.shape {
                    egui::epaint::Shape::Text(t) => {
                        Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                    }
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            texts
        };
        let mut title = None;
        for _ in 0..3 {
            let texts = frame(vec![], &mut app);
            title = texts
                .iter()
                .find(|(t, _)| t.starts_with("WebProbe - "))
                .map(|(_, r)| *r);
        }
        let title = title.expect("the project title is painted");
        let at = title.center();
        frame(
            vec![
                egui::Event::PointerMoved(at),
                egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::default(),
                },
            ],
            &mut app,
        );
        frame(
            vec![egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::default(),
            }],
            &mut app,
        );
        let texts = frame(vec![], &mut app);
        for item in ["New temporary project", "New window"] {
            assert!(
                texts.iter().any(|(t, _)| t == item),
                "the switcher shows {item:?}"
            );
        }
    }

    /// F-19: the title names a file-backed project by its file's stem and
    /// a temporary project "Temporary project", as Burp's title bar does.
    #[test]
    fn project_display_name_follows_the_project_kind() {
        let mut proj = ProjectView {
            path: "/home/user/audits/client-a.json".into(),
            ..Default::default()
        };
        assert_eq!(project_display_name(&proj), "client-a");
        proj.path = crate::project_io::temporary_project_path(&std::env::temp_dir(), 4242, 7)
            .display()
            .to_string();
        assert_eq!(project_display_name(&proj), "Temporary project");
    }

    /// A path with no usable stem still gets a label.
    #[test]
    fn project_display_name_without_a_stem_is_untitled() {
        let proj = ProjectView {
            path: "/".into(),
            ..Default::default()
        };
        assert_eq!(project_display_name(&proj), "Untitled project");
    }

    /// F-19 "open in this/new window": a named project goes to the new
    /// window's `--project-file`; a bare window starts at the chooser.
    #[test]
    fn new_window_args_carry_the_project_file() {
        assert!(new_window_args(None).is_empty());
        assert_eq!(
            new_window_args(Some("/tmp/a.json")),
            ["--project-file", "/tmp/a.json"]
        );
    }
}
