//! Settings > Tasks > "Known vulnerabilities (CVE List)": how old the list
//! on this machine is, and the buttons that fetch it, read it from a file
//! and stop that. The same for CISA's list of the CVEs that are exploited.
//! Nothing else in WebProbe starts a download of either.

use std::sync::Arc;

use eframe::egui::{RichText, Ui};
use webprobe_core::cve_list::{self, Source};

use crate::sync::Mutex;
use crate::{App, feedback, theme};

#[derive(Default)]
pub struct State {
    /// The archive on disk, as typed or chosen.
    path: String,
    show_licence: bool,
    /// How the last update ended, when it failed.
    failed: Arc<Mutex<Option<String>>>,
}

/// What the section says and offers now.
pub(crate) fn section(app: &mut App, ui: &mut Ui) {
    // The pane scrolls sideways for wider sections; text here ends where the
    // window does.
    let visible = ui.clip_rect().right() - ui.cursor().left() - 12.0;
    ui.scope(|ui| {
        ui.set_max_width(visible.clamp(200.0, ui.available_width().max(200.0)));
        contents(app, ui);
    });
}

fn contents(app: &mut App, ui: &mut Ui) {
    let state = &mut app.eng.cve_list;
    let small = |text: String| RichText::new(text).size(12.0).color(theme::ink_dim());
    ui.label(
        RichText::new("Known vulnerabilities (CVE List)")
            .strong()
            .size(13.5)
            .color(theme::ink()),
    );
    ui.label(small(
        "Looks up the software versions that sites show, on this machine: nothing about a target is sent. The list is downloaded only when you press the button (about 700 MB, read as it arrives and not kept; the index that stays has less than 1 MB). Shown by \"Identify technologies\", and as Tentative issues when the WebProbe extra checks are on.".into(),
    ));
    ui.label(cve_list::status_text());
    ui.label(cve_list::exploited_status_text());
    if let Some(job) = cve_list::running() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(small(job.progress()));
            if ui.button("Stop").clicked() {
                job.stop();
            }
        });
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    } else {
        let mut start = None;
        ui.horizontal(|ui| {
            if ui
                .button("Download the CVE List")
                .on_hover_text("From github.com/CVEProject/cvelistV5, with curl")
                .clicked()
            {
                start = Some(Source::Download);
            }
            if ui
                .button("Download CISA's list of exploited CVEs")
                .on_hover_text("From cisa.gov, with curl (about 2 MB). It marks the CVEs that are known to be exploited")
                .clicked()
            {
                start = Some(Source::DownloadExploited);
            }
        });
        ui.horizontal(|ui| {
            crate::file_chooser::path_field(
                ui,
                "cve_list_archive",
                &mut state.path,
                "Path of a list you downloaded elsewhere",
                420.0,
                crate::file_chooser::Mode::Open,
            );
            let named = !state.path.trim().is_empty();
            if ui
                .add_enabled(named, eframe::egui::Button::new("Read this file"))
                .on_hover_text("The archive of the CVE List (.zip.zip), or CISA's known_exploited_vulnerabilities.json")
                .clicked()
            {
                start = Some(Source::File(state.path.trim().into()));
            }
        });
        if let Some(source) = start {
            update(source, app.shared.clone(), state.failed.clone());
        }
    }
    let failed = state.failed.lock().clone();
    if let Some(failed) = failed {
        ui.label(RichText::new(failed).size(12.0).color(theme::bad()));
    }
    ui.label(small(format!(
        "{}. {}",
        cve_list::SOURCE,
        cve_list::COPYRIGHT
    )));
    if cve_list::installed_exploited().is_ok() {
        ui.label(small(cve_list::exploited::SOURCE.into()));
    }
    ui.checkbox(&mut state.show_licence, "Show the terms of use");
    if state.show_licence {
        ui.label(small(cve_list::NOTICE.trim().into()));
        ui.label(small(cve_list::exploited::NOTICE.into()));
    }
}

fn update(source: Source, shared: Arc<crate::net::Shared>, failed: Arc<Mutex<Option<String>>>) {
    *failed.lock() = None;
    webprobe_core::util::spawn_contained("cve-list", move || {
        match cve_list::update(&source, None) {
            Ok(updated) => feedback::toast(
                feedback::Level::Success,
                format!("The list was read: {}", updated.summary),
            ),
            Err(e) => *failed.lock() = Some(format!("Not updated: {e}")),
        }
        shared.wake();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;

    /// The section says that there is no list, and offers both ways to get
    /// one; the terms of use are shown when asked for. Nothing is fetched.
    #[test]
    fn the_section_says_what_there_is_and_shows_the_terms() {
        let mut app = App::new(crate::net::Shared::in_memory());
        let ctx = egui::Context::default();
        let painted = |app: &mut App| {
            let mut texts = String::new();
            for _ in 0..3 {
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 1200.0),
                    )),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| section(app, ui));
                });
                texts.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        texts.push_str(t.galley.text());
                        texts.push('\n');
                    }
                }
                out.drop_without_applying_deltas();
            }
            texts
        };
        let texts = painted(&mut app);
        for said in [
            "The CVE List is not downloaded",
            "CISA's list of exploited CVEs is not downloaded",
            "Download the CVE List",
            "Download CISA's list of exploited CVEs",
            "Read this file",
            cve_list::COPYRIGHT,
        ] {
            assert!(texts.contains(said), "{said} in {texts}");
        }
        assert!(!texts.contains("royalty-free"));
        assert!(cve_list::running().is_none());
        app.eng.cve_list.show_licence = true;
        *app.eng.cve_list.failed.lock() = Some("CVE List: stopped".into());
        let texts = painted(&mut app);
        assert!(
            texts.contains("royalty-free")
                && texts.contains("Creative Commons 0")
                && texts.contains("CVE List: stopped")
        );
    }
}
