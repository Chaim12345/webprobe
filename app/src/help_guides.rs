//! Help > WebProbe documentation (#1705): the guides for what WebProbe adds
//! to the familiar tools, readable in the app. The text is the repository's
//! `docs/` pages, built in, so it matches the build and needs no network.

use eframe::egui::{self, RichText};

use crate::dialog::WindowExt;
use crate::theme;

/// A guide: its title in the list, a line about it, and its text.
pub struct Guide {
    pub title: &'static str,
    pub about: &'static str,
    pub text: &'static str,
}

pub const GUIDES: &[Guide] = &[
    Guide {
        title: "Customizing the interface",
        about: "Colours, fonts, tabs, tables and notifications",
        text: include_str!("../../docs/UI-CUSTOMIZATION.md"),
    },
    Guide {
        title: "Headless runs and the API",
        about: "webprobe-headless, scans, API scans, extra checks, agent tools",
        text: include_str!("../../docs/HEADLESS-API.md"),
    },
    Guide {
        title: "Headless runs in CI",
        about: "Exit codes and reports for a pipeline",
        text: include_str!("../../docs/HEADLESS-CI.md"),
    },
    Guide {
        title: "Database projects",
        about: "The .wpdb project form and when to use it",
        text: include_str!("../../docs/PROJECT-DATABASE.md"),
    },
    Guide {
        title: "Team server",
        about: "Shared projects, members and roles",
        text: include_str!("../../docs/TEAM-SERVER.md"),
    },
    Guide {
        title: "Private Collaborator server",
        about: "Running your own out-of-band interaction server",
        text: include_str!("../../docs/COLLABORATOR-PRIVATE-SERVER.md"),
    },
    Guide {
        title: "Legacy TLS hosts",
        about: "Servers that speak only TLS 1.0/1.1 or old cipher suites",
        text: include_str!("../../docs/LEGACY-TLS.md"),
    },
    Guide {
        title: "Security model",
        about: "What WebProbe trusts and what it keeps apart",
        text: include_str!("../../docs/SECURITY-MODEL.md"),
    },
];

fn open_id() -> egui::Id {
    egui::Id::unique("help_guides_open")
}

fn picked_id() -> egui::Id {
    egui::Id::unique("help_guides_picked")
}

/// Open the window, on the guide at `index` (the first when out of range).
pub fn open(ctx: &egui::Context, index: usize) {
    ctx.data_mut(|d| {
        d.insert_temp(open_id(), true);
        d.insert_temp(picked_id(), index.min(GUIDES.len() - 1));
    });
}

pub fn is_open(ctx: &egui::Context) -> bool {
    ctx.data_mut(|d| d.get_temp(open_id())).unwrap_or(false)
}

/// Draw the window while it is open. Called every frame.
pub fn window(ctx: &egui::Context) {
    if !is_open(ctx) {
        return;
    }
    let mut open = true;
    let mut picked: usize = ctx
        .data_mut(|d| d.get_temp(picked_id()))
        .unwrap_or(0)
        .min(GUIDES.len() - 1);
    crate::dialog::window("WebProbe documentation")
        .default_pos(theme::window_pos(ctx))
        .default_size(egui::vec2(900.0, 560.0))
        .show_dialog(ctx, &mut open, |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(250.0);
                    for (i, guide) in GUIDES.iter().enumerate() {
                        if ui
                            .selectable_label(picked == i, RichText::new(guide.title).size(13.0))
                            .clicked()
                        {
                            picked = i;
                        }
                        ui.label(
                            RichText::new(guide.about)
                                .size(11.5)
                                .color(theme::ink_faint()),
                        );
                        ui.add_space(4.0);
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("help_guide_text", picked))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // The pages are Markdown; as plain text they read
                        // as written, and the text can be selected.
                        ui.add(
                            egui::Label::new(
                                RichText::new(GUIDES[picked].text)
                                    .monospace()
                                    .size(theme::mono_size())
                                    .color(theme::ink()),
                            )
                            .wrap()
                            .selectable(true),
                        );
                    });
            });
        });
    ctx.data_mut(|d| {
        d.insert_temp(open_id(), open);
        d.insert_temp(picked_id(), picked);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_guide_has_text_and_a_distinct_title() {
        let mut titles = std::collections::HashSet::new();
        for g in GUIDES {
            assert!(g.text.len() > 200, "{} is empty", g.title);
            assert!(titles.insert(g.title));
        }
    }

    #[test]
    fn the_window_opens_on_the_guide_asked_for_and_escape_closes_it() {
        let ctx = egui::Context::default();
        let frame = |events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1200.0, 800.0),
                )),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| window(ui.ctx()));
            out.drop_without_applying_deltas();
        };
        frame(Vec::new());
        assert!(!is_open(&ctx));
        open(&ctx, 99);
        frame(Vec::new());
        assert!(is_open(&ctx));
        let picked: usize = ctx.data_mut(|d| d.get_temp(picked_id())).unwrap_or(0);
        assert_eq!(picked, GUIDES.len() - 1, "out of range: clamped");
        frame(vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(!is_open(&ctx));
    }
}
