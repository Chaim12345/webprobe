//! The Render tab: the picture of a page, as a browser draws it (#1707).
//!
//! The drawing is the engine's (`webprobe_core::render_page`): this asks for
//! it, shows a spinner meanwhile and then the picture. A frame never waits.
//! Whatever is shown says what it is: a picture and what is missing from
//! it, or the page's text and why there is no picture.

use std::time::{Duration, Instant};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::render_page::recorded::History;
use webprobe_core::render_page::worker::{Decode, Drawn, Pages, Progress};
use webprobe_core::render_page::{self, Page, RenderError};

use crate::theme::{self, c};

/// How long a message has to stay on screen before it is drawn, so that
/// going through a list draws nothing on the way.
const SETTLE: Duration = Duration::from_millis(250);
/// Pages are laid out for a width in these steps, within these limits, and
/// scaled down to the pane.
const STEP: f32 = 160.0;
const NARROWEST: f32 = 480.0;
const WIDEST: f32 = 1600.0;
/// The pane has to change by more than this to have its page drawn again: a
/// scroll bar that comes with the picture must not start another one.
const RESIZED: f32 = 40.0;

/// The line over the text of a page that could have been a picture.
const TEXT_NOTE: &str = "Text view of the page: the visible text only. The page is not drawn, and no script or style runs.";

fn store() -> egui::Id {
    egui::Id::unique("webprobe-render-pages")
}

/// What the panes need of the session to have a page drawn.
#[derive(Clone)]
struct Session {
    pages: Pages,
    history: History,
}

/// Where a page came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub url: String,
    /// When it was recorded (seconds), if it is a recorded one.
    pub at: Option<u64>,
}

/// Let the message panes have pages drawn: they are given a `Ui`, not the
/// session. `decode` reads the pictures.
pub fn publish(
    ctx: &egui::Context,
    shared: &std::sync::Arc<webprobe_core::net::Shared>,
    decode: Decode,
) {
    let pages = Pages::of(shared);
    if !pages.has_viewer() {
        let ctx = ctx.clone();
        pages.set_viewer(decode, std::sync::Arc::new(move || ctx.request_repaint()));
    }
    let session = Session {
        pages,
        history: History::of(shared),
    };
    ctx.data_mut(|d| d.insert_temp(store(), session));
}

/// The address a request for `path` was sent to, for the page that came
/// back. Asked on every frame, so it is given the path, not the request.
pub fn url_of(https: bool, host: &str, port: u16, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let (scheme, default) = if https { ("https", 443) } else { ("http", 80) };
    if port == default || port == 0 {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

/// The width a page is laid out for in a pane this wide.
fn page_width(pane: f32) -> u32 {
    ((pane / STEP).ceil() * STEP).clamp(NARROWEST, WIDEST) as u32
}

/// A drawn page, on the graphics card.
#[derive(Clone)]
struct Shown {
    texture: egui::TextureHandle,
    /// What it is and what is missing from it.
    caption: String,
}

impl Shown {
    fn new(ctx: &egui::Context, drawn: &Drawn, scripts: bool) -> Option<Self> {
        let (width, height, rgba) = drawn.pixels.as_ref()?;
        let mut caption = match drawn.picture.recorded {
            0 => String::from("Drawn by a browser from the stored response alone."),
            1 => String::from("Drawn by a browser from the stored response and 1 recorded file."),
            n => format!("Drawn by a browser from the stored response and {n} recorded files."),
        };
        caption.push_str(" Nothing was fetched: what the project has not recorded is missing.");
        if scripts {
            caption.push_str(
                " Its scripts ran without a network or storage: this does not match the live page.",
            );
        }
        if !drawn.picture.url_known {
            caption.push_str(
                " The page's address is not known, so its relative links are not resolved.",
            );
        }
        if drawn.picture.cut {
            caption.push_str(&format!(" Only the first {height} pixels are shown."));
        }
        Some(Self {
            texture: ctx.load_texture(
                "render-page",
                egui::ColorImage::from_rgba_unmultiplied([*width, *height], rgba),
                egui::TextureOptions::LINEAR,
            ),
            caption,
        })
    }
}

/// The drawing of one message. It goes with the pane's other caches when
/// another message is shown, and the "Run scripts" switch with it.
#[derive(Clone, Default)]
pub(crate) struct Slot {
    from: Option<Source>,
    /// Why the message is no page to draw, once looked at.
    unfit: Option<Option<RenderError>>,
    scripts: bool,
    /// When the message, or the width of its pane, last changed.
    since: Option<Instant>,
    /// The pane's width on the last frame, and when the page was asked for.
    pane: f32,
    asked: f32,
    ticket: Option<u64>,
    shown: Option<Shown>,
    failed: Option<RenderError>,
}

impl Slot {
    /// Whether to ask for the page now, or how long to wait before that.
    fn due(&mut self, pane: f32, now: Instant) -> Option<Duration> {
        if (self.pane - pane).abs() > 1.0 {
            self.pane = pane;
            self.since = Some(now);
        }
        let since = *self.since.get_or_insert(now);
        let resized =
            (self.asked - pane).abs() > RESIZED && page_width(self.asked) != page_width(pane);
        let wanted =
            self.ticket.is_none() && self.failed.is_none() && (self.shown.is_none() || resized);
        wanted.then(|| SETTLE.saturating_sub(now.saturating_duration_since(since)))
    }

    /// As if its picture had come, at whatever width the pane has.
    #[cfg(test)]
    pub(crate) fn set_drawn(&mut self, ctx: &egui::Context) {
        self.ticket = None;
        self.failed = None;
        // No width is far from this one, so no resize is seen.
        self.asked = f32::NAN;
        self.shown = Some(Shown {
            texture: ctx.load_texture(
                "t",
                egui::ColorImage::example(),
                egui::TextureOptions::LINEAR,
            ),
            caption: "drawn".into(),
        });
    }

    #[cfg(test)]
    pub(crate) fn is_drawn(&self) -> bool {
        self.shown.is_some() && self.ticket.is_none()
    }

    /// Draw it anew, with the scripts switch as it is now.
    fn again(&mut self) {
        self.ticket = None;
        self.shown = None;
        self.failed = None;
    }

    fn take(&mut self, ctx: &egui::Context, outcome: Result<Drawn, RenderError>) {
        self.ticket = None;
        match outcome {
            Ok(drawn) => {
                self.shown = Shown::new(ctx, &drawn, self.scripts);
                if self.shown.is_none() {
                    self.failed = Some(RenderError::Stopped);
                }
            }
            // The switch shows why from now on; the page is still drawn.
            Err(RenderError::ScriptsNeedSandbox) => {
                self.scripts = false;
                self.shown = None;
            }
            Err(e) => {
                self.shown = None;
                self.failed = Some(e);
            }
        }
    }
}

/// How much of a body is looked at to tell whether it is a page.
const LOOKED_AT: usize = 64 * 1024;

/// Why `response` cannot be a picture, from its head and size alone.
fn unfit(response: &[u8]) -> Option<RenderError> {
    let head = crate::util::parse_http(response).head_len;
    let start = &response[..response.len().min(head + LOOKED_AT)];
    if !render_page::is_page(start) {
        Some(RenderError::NotAPage)
    } else if response.len().saturating_sub(head) > render_page::MAX_BODY {
        Some(RenderError::TooLarge)
    } else {
        None
    }
}

fn text_note(reason: &RenderError) -> String {
    format!("Text view: {reason}.")
}

/// Show `response` as a page. When there is no picture to show, or the user
/// asked for text (`as_text`), returns the line that says so, for the caller
/// to put over the page's text.
pub(crate) fn show(
    ui: &mut Ui,
    pane: &str,
    response: &[u8],
    from: Option<Source>,
    as_text: &mut bool,
    slot: &mut Slot,
) -> Option<String> {
    if slot.from != from {
        *slot = Slot {
            from,
            ..Slot::default()
        };
    }
    if let Some(reason) = slot.unfit.get_or_insert_with(|| unfit(response)) {
        return Some(text_note(reason));
    }
    let Some(Session { pages, history }) = ui.ctx().data(|d| d.get_temp(store())) else {
        return Some(TEXT_NOTE.to_string());
    };
    toolbar(ui, &pages, as_text, slot);
    if *as_text {
        return Some(TEXT_NOTE.to_string());
    }
    if let Some(ticket) = slot.ticket {
        match pages.take(pane, ticket) {
            Progress::Waiting => {}
            Progress::Done(outcome) => slot.take(ui.ctx(), outcome),
            Progress::Gone => slot.ticket = None,
        }
    }
    let width = ui.available_width();
    match slot.due(width, Instant::now()) {
        Some(Duration::ZERO) => {
            slot.asked = width;
            slot.ticket = Some(
                pages.ask(
                    pane,
                    Page {
                        response: response.to_vec(),
                        url: slot.from.as_ref().map(|from| from.url.clone()),
                        at: slot.from.as_ref().and_then(|from| from.at),
                        history: Some(history),
                        scripts: slot.scripts,
                        width: page_width(width),
                        max_side: u32::try_from(ui.input(|i| i.max_texture_side))
                            .unwrap_or(render_page::MAX_SIDE),
                    },
                ),
            );
        }
        Some(rest) => ui.ctx().request_repaint_after(rest),
        None => {}
    }
    if let Some(reason) = &slot.failed {
        return Some(text_note(reason));
    }
    match &slot.shown {
        Some(shown) => {
            ui.label(
                RichText::new(&shown.caption)
                    .size(11.5)
                    .color(theme::ink_faint()),
            );
            let size = shown.texture.resolution_vec2();
            let scale = (ui.available_width() / size.x).min(1.0);
            ui.add(egui::Image::new((shown.texture.id(), size * scale)));
        }
        None => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Drawing the page")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            });
        }
    }
    None
}

/// Picture or text, the scripts switch, and another try: after a failure,
/// or once more of what the page loads has been recorded.
fn toolbar(ui: &mut Ui, pages: &Pages, as_text: &mut bool, slot: &mut Slot) {
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(as_text, false, RichText::new("Picture").size(12.0));
        ui.selectable_value(as_text, true, RichText::new("Text").size(12.0));
        if *as_text {
            return;
        }
        ui.separator();
        let refused = pages.scripts_refused();
        let switch = ui.add_enabled(
            !refused,
            egui::Checkbox::new(&mut slot.scripts, RichText::new("Run scripts").size(12.0)),
        );
        if switch.changed() {
            slot.again();
        }
        if refused {
            ui.label(
                RichText::new(format!("({})", render_page::SCRIPTS_NEED_SANDBOX))
                    .size(11.5)
                    .color(theme::ink_faint()),
            );
        } else {
            switch.on_hover_text(
                "Run this page's scripts for this picture, still without a network or storage",
            );
        }
        if (slot.failed.is_some() || slot.shown.is_some())
            && ui
                .button(
                    RichText::new("Draw again")
                        .size(12.0)
                        .color(c(theme::ORANGE_1)),
                )
                .clicked()
        {
            slot.again();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Hello</h1><script>1</script>";

    /// One frame of the tab; what it returned.
    fn frame(ctx: &egui::Context, response: &[u8], slot: &mut Slot) -> Option<String> {
        let mut note = None;
        let mut text = false;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                note = show(ui, "t", response, None, &mut text, slot);
            });
        })
        .drop_without_applying_deltas();
        note
    }

    #[test]
    fn a_page_is_asked_for_only_after_it_stayed_on_screen() {
        let mut slot = Slot::default();
        let start = Instant::now();
        assert_eq!(slot.due(700.0, start), Some(SETTLE));
        let later = start + SETTLE / 2;
        assert_eq!(slot.due(700.0, later), Some(SETTLE / 2));
        // Resizing the pane starts the wait again.
        assert_eq!(slot.due(900.0, later), Some(SETTLE));
        assert_eq!(slot.due(900.0, later + SETTLE), Some(Duration::ZERO));
        slot.ticket = Some(1);
        assert_eq!(slot.due(900.0, later + SETTLE), None, "asked once");
    }

    #[test]
    fn a_failed_page_is_not_asked_for_again_by_itself() {
        let mut slot = Slot::default();
        slot.take(&egui::Context::default(), Err(RenderError::NoBrowser));
        assert_eq!(slot.due(700.0, Instant::now()), None);
        slot.again();
        assert!(slot.due(700.0, Instant::now()).is_some());
    }

    #[test]
    fn refused_scripts_leave_the_page_to_be_drawn_without_them() {
        let mut slot = Slot {
            scripts: true,
            ticket: Some(1),
            ..Slot::default()
        };
        slot.take(
            &egui::Context::default(),
            Err(RenderError::ScriptsNeedSandbox),
        );
        assert!(!slot.scripts && slot.failed.is_none());
        assert!(slot.due(700.0, Instant::now()).is_some());
    }

    #[test]
    fn a_scroll_bar_does_not_have_the_page_drawn_again_but_a_resize_does() {
        let ctx = egui::Context::default();
        let mut slot = Slot {
            asked: 805.0,
            pane: 805.0,
            shown: Some(Shown {
                texture: ctx.load_texture(
                    "t",
                    egui::ColorImage::example(),
                    egui::TextureOptions::LINEAR,
                ),
                caption: String::new(),
            }),
            ..Slot::default()
        };
        assert_ne!(page_width(805.0), page_width(795.0));
        assert_eq!(slot.due(795.0, Instant::now()), None);
        assert!(slot.due(500.0, Instant::now()).is_some());
    }

    #[test]
    fn the_page_width_follows_the_pane_in_steps() {
        assert_eq!(page_width(100.0), 480);
        assert_eq!(page_width(641.0), 800);
        assert_eq!(page_width(800.0), 800);
        assert_eq!(page_width(5000.0), 1600);
    }

    #[test]
    fn the_text_view_says_why_there_is_no_picture() {
        let ctx = egui::Context::default();
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
        assert_eq!(
            frame(&ctx, json, &mut Slot::default()).as_deref(),
            Some("Text view: the response is not an HTML or SVG page.")
        );
        let mut big = PAGE.to_vec();
        big.resize(render_page::MAX_BODY + 1000, b' ');
        assert_eq!(
            frame(&ctx, &big, &mut Slot::default()).as_deref(),
            Some("Text view: the response is larger than 4 MB.")
        );
        assert_eq!(
            text_note(&RenderError::NoBrowser),
            "Text view: no browser available."
        );
    }

    /// With the session's renderer there, the first frames show the wait,
    /// and nothing has been asked of it yet.
    #[test]
    fn a_page_just_selected_shows_the_wait_and_starts_no_browser() {
        let ctx = egui::Context::default();
        publish(&ctx, &webprobe_core::net::Shared::in_memory(), |_| None);
        let mut slot = Slot::default();
        assert_eq!(frame(&ctx, PAGE, &mut slot), None);
        assert!(slot.ticket.is_none() && slot.since.is_some());
        // Another address is another page.
        slot.from = Some(Source {
            url: "http://a.test/".into(),
            at: None,
        });
        slot.scripts = true;
        assert_eq!(frame(&ctx, PAGE, &mut slot), None);
        assert!(!slot.scripts, "the switch is for one page");
    }

    #[test]
    fn the_address_of_a_request_is_put_together() {
        assert_eq!(url_of(true, "h.test", 443, "/a?b"), "https://h.test/a?b");
        assert_eq!(url_of(false, "h.test", 81, "/a?b"), "http://h.test:81/a?b");
        let absolute = "http://o.test/c";
        assert_eq!(url_of(true, "h.test", 443, absolute), "http://o.test/c");
    }
}
