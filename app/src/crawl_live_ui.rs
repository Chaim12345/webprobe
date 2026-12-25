//! Dashboard > task > Live view (#1665): the page the crawl browser is on,
//! a picture of it and the crawl's counters, refreshed while the tab is
//! open. Burp has no such tab; it is last so the Burp tabs keep their
//! places.

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::theme;

/// The picture on screen and the number of the frame it was made from.
#[derive(Clone)]
struct Shown {
    seq: u64,
    texture: Option<egui::TextureHandle>,
}

pub(crate) fn show(app: &mut App, ui: &mut Ui) {
    // Looking at the tab is what makes the crawl take pictures.
    webprobe_core::crawl_live::watch(&app.shared);
    let snap = webprobe_core::crawl_live::snapshot(&app.shared);
    if snap.running {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(400));
    }
    // (Not a horizontal row with a spacer: a row is one line high, and the
    // picture would be fitted into that line.)
    egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(12, 0))
        .show(ui, |ui| {
            let (state, colour) = state_line(&snap);
            ui.label(RichText::new(state).strong().size(13.0).color(colour));
            ui.add_space(4.0);
            if !snap.url.is_empty() {
                egui::Grid::new("crawl_live_facts")
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        fact(ui, "Page", &snap.url);
                        fact(
                            ui,
                            "Title",
                            if snap.title.is_empty() {
                                "(none)"
                            } else {
                                &snap.title
                            },
                        );
                        fact(ui, "Last action", snap.action);
                        fact(ui, "Engine", snap.engine);
                        fact(ui, "Progress", &counters(&snap));
                    });
            }
            ui.add_space(8.0);
            picture(ui, &snap);
        });
}

/// The heading: whether a crawl runs, and for how long.
fn state_line(snap: &webprobe_core::crawl_live::Snapshot) -> (String, egui::Color32) {
    if snap.running {
        (
            format!(
                "The crawl browser is running ({} elapsed)",
                clock(snap.elapsed_secs)
            ),
            theme::accent(),
        )
    } else if snap.url.is_empty() {
        (
            "No browser crawl has run yet. Start a scan with a browser crawl to watch it here."
                .to_string(),
            theme::ink_dim(),
        )
    } else {
        (
            "The browser crawl has ended. This is the last page it was on.".to_string(),
            theme::ink_dim(),
        )
    }
}

fn counters(snap: &webprobe_core::crawl_live::Snapshot) -> String {
    webprobe_core::util::plurals(format!(
        "{} page(s) loaded, {} queued, {} request(s) seen",
        snap.pages, snap.queued, snap.requests
    ))
}

/// "1:05" for 65 seconds.
fn clock(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

fn fact(ui: &mut Ui, name: &str, value: &str) {
    ui.label(RichText::new(name).size(12.5).color(theme::ink_dim()));
    ui.add(
        egui::Label::new(RichText::new(value).size(12.5).color(theme::ink()))
            .truncate()
            .selectable(true),
    )
    .on_hover_text(value);
    ui.end_row();
}

fn picture(ui: &mut Ui, snap: &webprobe_core::crawl_live::Snapshot) {
    let Some(frame) = &snap.frame else {
        let why = if snap.engine == "Obscura" {
            "This crawl runs on Obscura, which has no renderer and sends no pictures; the page address above still follows it. A crawl started while this tab is open uses Chromium when the crawl engine is Automatic."
        } else if snap.running {
            "Waiting for the first picture."
        } else {
            "No picture."
        };
        ui.label(RichText::new(why).size(12.5).color(theme::ink_dim()));
        return;
    };
    let id = egui::Id::unique("crawl_live_picture");
    let shown: Option<Shown> = ui.ctx().data(|d| d.get_temp(id));
    let shown = match shown {
        Some(s) if s.seq == snap.frame_seq => s,
        _ => {
            // Decoded once per new picture, not per frame.
            let texture = crate::msgpane::decode_image(frame).map(|(w, h, rgba)| {
                ui.ctx().load_texture(
                    "crawl-live",
                    egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba),
                    egui::TextureOptions::LINEAR,
                )
            });
            let s = Shown {
                seq: snap.frame_seq,
                texture,
            };
            ui.ctx().data_mut(|d| d.insert_temp(id, s.clone()));
            s
        }
    };
    let Some(texture) = &shown.texture else {
        ui.label(
            RichText::new("The picture could not be shown.")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        return;
    };
    let size = fit(texture.resolution_vec2(), ui.available_size());
    egui::Frame::NONE
        .stroke(egui::Stroke::new(1.0, theme::line()))
        .show(ui, |ui| {
            ui.add(egui::Image::new((texture.id(), size)));
        });
}

/// `image` scaled down (never up) to fit `room`, keeping its shape.
pub(crate) fn fit(image: egui::Vec2, room: egui::Vec2) -> egui::Vec2 {
    let room = egui::vec2((room.x - 24.0).max(80.0), (room.y - 12.0).max(60.0));
    let scale = (room.x / image.x).min(room.y / image.y).min(1.0);
    image * scale
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_picture_is_scaled_down_to_fit_and_never_up() {
        let fitted = fit(egui::vec2(1600.0, 1200.0), egui::vec2(824.0, 2000.0));
        assert_eq!(fitted, egui::vec2(800.0, 600.0));
        let small = fit(egui::vec2(100.0, 50.0), egui::vec2(1000.0, 1000.0));
        assert_eq!(small, egui::vec2(100.0, 50.0));
        assert_eq!(clock(65), "1:05");
    }

    #[test]
    fn the_heading_says_whether_a_crawl_runs() {
        let mut snap = webprobe_core::crawl_live::Snapshot::default();
        assert!(
            state_line(&snap)
                .0
                .starts_with("No browser crawl has run yet")
        );
        snap.url = "http://t.example/".into();
        assert!(state_line(&snap).0.contains("has ended"));
        snap.running = true;
        snap.elapsed_secs = 61;
        assert!(state_line(&snap).0.contains("1:01 elapsed"));
        snap.pages = 1;
        snap.requests = 2;
        assert_eq!(counters(&snap), "1 page loaded, 0 queued, 2 requests seen");
    }

    /// The tab draws with no crawl, and with a picture.
    #[test]
    fn the_tab_draws_with_and_without_a_picture() {
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        let ctx = egui::Context::default();
        crate::dialog::testing::frame(&ctx, vec![], |ui| show(&mut app, ui));
        // A 2x2 PNG stands in for the browser's JPEG.
        let mut png = Vec::new();
        image::write_buffer_with_format(
            &mut std::io::Cursor::new(&mut png),
            &[255u8; 16],
            2,
            2,
            image::ExtendedColorType::Rgba8,
            image::ImageFormat::Png,
        )
        .unwrap();
        webprobe_core::crawl_live::testing::set(&app.shared, "http://t.example/a", png);
        crate::dialog::testing::frame(&ctx, vec![], |ui| show(&mut app, ui));
        let shown: Option<Shown> = ctx.data(|d| d.get_temp(egui::Id::unique("crawl_live_picture")));
        assert!(
            shown.is_some_and(|s| s.texture.is_some()),
            "the picture is decoded"
        );
    }
}
