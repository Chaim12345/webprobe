//! Target > Site map: the "Page" tab of a row that is a page a crawl loaded
//! (#2099): how the crawl got there, the page's requests, and its DOM and
//! picture where a browser made them.

use std::sync::Arc;

use egui::{RichText, Ui};
use webprobe_core::crawled_pages::{self, CrawledPage};
use webprobe_core::net::{HistEntry, Shared};

use crate::theme;

/// The longest line of a DOM that is drawn as one: a script can be a single
/// line of any length.
const LINE: usize = 400;

#[derive(Default, PartialEq, Clone, Copy)]
enum Look {
    #[default]
    Picture,
    Dom,
}

/// The tab's state: the selected row's pages, looked up once for a row and a
/// state of the pages.
#[derive(Default)]
pub struct PageView {
    of: Option<(String, String, u64)>,
    pages: Vec<Arc<CrawledPage>>,
    /// Which of `pages`: they differ in their `#fragment`.
    which: usize,
    /// "Page" is chosen, not "Message". Stays from row to row.
    open: bool,
    look: Look,
    /// Made of `pages[which]` when it is first drawn.
    texture: Option<Option<egui::TextureHandle>>,
    dom: Option<Vec<String>>,
    way: Option<String>,
}

impl PageView {
    /// The selected row is `row`, or none is.
    pub fn follow(&mut self, shared: &Shared, row: Option<&HistEntry>) {
        let key = row.map(|e| {
            let address = crawled_pages::row_address(e.https, &e.host, e.port, &e.path);
            (address, e.method.clone(), crawled_pages::revision(shared))
        });
        if self.of == key {
            return;
        }
        let row_of = |key: &Option<(String, String, u64)>| {
            key.as_ref()
                .map(|(at, method, _)| (at.clone(), method.clone()))
        };
        let same_row = row_of(&self.of) == row_of(&key);
        self.pages = (key.as_ref()).map_or_else(Vec::new, |(at, method, _)| {
            crawled_pages::at(shared, method, at)
        });
        self.of = key;
        let which = if same_row { self.which } else { 0 };
        self.choose(which.min(self.pages.len().saturating_sub(1)));
    }

    fn choose(&mut self, which: usize) {
        self.which = which;
        self.texture = None;
        self.dom = None;
        self.way = None;
    }

    /// The "Message" and "Page" tabs, when the row is a crawled page; whether
    /// the page is what to show below them.
    pub fn tabs(&mut self, ui: &mut Ui) -> bool {
        if self.pages.is_empty() {
            return false;
        }
        let labels = ["Message", "Page"];
        if let Some(tab) = crate::msgpane::underline_tabs(ui, &labels, usize::from(self.open), 13.0)
        {
            self.open = tab == 1;
        }
        self.open
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        let Some(page) = self.pages.get(self.which).cloned() else {
            return;
        };
        ui.add_space(4.0);
        let facts = (ui.available_width() * 0.42).clamp(220.0, 560.0);
        egui_extras::StripBuilder::new(ui)
            .size(egui_extras::Size::exact(facts))
            .size(egui_extras::Size::remainder())
            .horizontal(|mut strip| {
                strip.cell(|ui| self.facts(ui, shared, &page));
                strip.cell(|ui| self.looks(ui, &page));
            });
    }

    fn facts(&mut self, ui: &mut Ui, shared: &Shared, page: &CrawledPage) {
        if self.pages.len() > 1 {
            let mut which = self.which;
            egui::ComboBox::from_id_salt("crawled_page_which")
                .width(ui.available_width() - 20.0)
                .selected_text(&page.url)
                .show_ui(ui, |ui| {
                    for (n, page) in self.pages.iter().enumerate() {
                        ui.selectable_value(&mut which, n, &page.url);
                    }
                });
            if which != self.which {
                self.choose(which);
            }
        }
        let way = self.way.get_or_insert_with(|| way_text(shared, page));
        egui::ScrollArea::vertical()
            .id_salt("crawled_page_facts")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                heading(ui, "Page");
                line(
                    ui,
                    if page.title.is_empty() {
                        "(no title)"
                    } else {
                        &page.title
                    },
                );
                line(ui, &page.url);
                if !page.asked.is_empty() {
                    line(ui, &format!("The crawl asked for {}", page.asked));
                }
                line(
                    ui,
                    &format!("Crawled {}", crate::timefmt::display_time(page.at)),
                );
                heading(ui, "How the crawl got here");
                line(ui, way);
                heading(ui, &requests_heading(page));
                egui::Grid::new("crawled_page_requests")
                    .num_columns(3)
                    .striped(true)
                    .show(ui, |ui| {
                        for r in &page.requests {
                            let status = if r.status.is_empty() { "-" } else { &r.status };
                            cell(ui, &r.method);
                            cell(ui, status);
                            cell(ui, &r.url);
                            ui.end_row();
                        }
                    });
            });
    }

    fn looks(&mut self, ui: &mut Ui, page: &CrawledPage) {
        if page.picture.is_none() && !page.has_dom() {
            let why = if page.bodies_dropped {
                "This page's DOM and picture went when the project had no more room for them (64 MB); newer pages have theirs."
            } else {
                "No DOM or picture: this page was crawled without a browser that renders it."
            };
            ui.label(RichText::new(why).size(12.5).color(theme::ink_dim()));
            return;
        }
        let labels = ["Picture", "DOM"];
        let now = usize::from(self.look == Look::Dom);
        ui.horizontal(|ui| {
            if let Some(tab) = crate::msgpane::underline_tabs(ui, &labels, now, 12.5) {
                self.look = if tab == 1 { Look::Dom } else { Look::Picture };
            }
            if self.look == Look::Dom && page.has_dom() && ui.button("Copy").clicked() {
                ui.ctx().copy_text(page.dom().unwrap_or_default());
            }
        });
        match self.look {
            Look::Picture => self.picture(ui, page),
            Look::Dom => self.dom(ui, page),
        }
    }

    fn picture(&mut self, ui: &mut Ui, page: &CrawledPage) {
        let texture = self.texture.get_or_insert_with(|| {
            let (w, h, rgba) = crate::msgpane::decode_image(page.picture.as_ref()?)?;
            Some(ui.ctx().load_texture(
                "crawled-page",
                egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba),
                egui::TextureOptions::LINEAR,
            ))
        });
        let Some(texture) = texture else {
            ui.label(
                RichText::new("No picture of this page.")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            return;
        };
        let size = crate::crawl_live_ui::fit(texture.resolution_vec2(), ui.available_size());
        egui::Frame::NONE
            .stroke(egui::Stroke::new(1.0, theme::line()))
            .show(ui, |ui| ui.add(egui::Image::new((texture.id(), size))));
    }

    fn dom(&mut self, ui: &mut Ui, page: &CrawledPage) {
        let lines = self.dom.get_or_insert_with(|| {
            let html = page.dom();
            html.map_or_else(Vec::new, |html| {
                display_lines(&crate::msgpane::pretty_body(&html))
            })
        });
        if lines.is_empty() {
            ui.label(
                RichText::new("No DOM of this page.")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            return;
        }
        if page.dom_cut {
            ui.label(
                RichText::new("Cut: the DOM is longer than 1 MB.")
                    .size(12.5)
                    .color(theme::warn()),
            );
        }
        let font = egui::FontId::monospace(12.0);
        let height = ui.fonts_mut(|f| f.row_height(&font));
        egui::ScrollArea::both()
            .id_salt("crawled_page_dom")
            .auto_shrink([false, false])
            .show_rows(ui, height, lines.len(), |ui, shown| {
                for line in &lines[shown] {
                    let text = RichText::new(line).font(font.clone()).color(theme::ink());
                    ui.add(egui::Label::new(text).extend());
                }
            });
    }
}

fn heading(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).strong().size(13.0).color(theme::ink()));
}

fn line(ui: &mut Ui, text: &str) {
    let text = RichText::new(text).size(12.5).color(theme::ink());
    ui.add(egui::Label::new(text).wrap().selectable(true));
}

fn cell(ui: &mut Ui, text: &str) {
    let text = RichText::new(text).size(12.0).color(theme::ink());
    ui.add(egui::Label::new(text).extend().selectable(true));
}

fn requests_heading(page: &CrawledPage) -> String {
    let all = page.requests.len() + page.more_requests;
    let shown = if page.more_requests > 0 {
        format!(", the first {}", page.requests.len())
    } else {
        String::new()
    };
    format!("Requests while it loaded ({all}{shown})")
}

/// One step a line, the start first.
fn way_text(shared: &Shared, page: &CrawledPage) -> String {
    let steps = crawled_pages::way_to(shared, page);
    let lines = steps.iter().enumerate();
    lines
        .map(|(n, (way, url))| format!("{}. {}: {url}", n + 1, way.label()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The DOM in lines of at most [`LINE`] characters.
fn display_lines(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in html.lines() {
        let mut rest = line;
        while let Some((at, _)) = rest.char_indices().nth(LINE) {
            out.push(rest[..at].to_string());
            rest = &rest[at..];
        }
        out.push(rest.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::crawled_pages::{PageRequest, Way};

    fn jpeg() -> Vec<u8> {
        // Any image the decoder knows stands in for the browser's.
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
        png
    }

    fn row(path: &str) -> HistEntry {
        HistEntry {
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: path.into(),
            ..Default::default()
        }
    }

    fn draw(view: &mut PageView, shared: &Shared) -> bool {
        let ctx = egui::Context::default();
        let mut shown = false;
        crate::dialog::testing::frame(&ctx, vec![], |ui| {
            shown = view.tabs(ui);
            if shown {
                view.show(ui, shared);
            }
        });
        shown
    }

    #[test]
    fn a_crawled_row_has_the_page_and_another_row_has_no_tab() {
        let shared = Shared::in_memory();
        let mut home = CrawledPage::new("http://h.test/", "Home");
        home.way = Way::Start;
        home.set_dom("<div><p>rendered</p></div>", false);
        home.set_picture(jpeg());
        home.set_requests([PageRequest {
            method: "GET".into(),
            url: "http://h.test/".into(),
            status: "200".into(),
        }]);
        crawled_pages::keep(&shared, home);
        let mut view = PageView {
            open: true,
            ..Default::default()
        };
        view.follow(&shared, Some(&row("/other")));
        assert!(!draw(&mut view, &shared), "no page, no tab");
        view.follow(&shared, Some(&row("/")));
        assert!(draw(&mut view, &shared));
        assert!(view.texture.as_ref().is_some_and(|t| t.is_some()));
        assert_eq!(view.way.as_deref(), Some("1. Start URL: http://h.test/"));
        view.look = Look::Dom;
        assert!(draw(&mut view, &shared));
        let drawn = view.dom.as_ref().unwrap();
        assert!(drawn.len() > 1, "laid out in lines: {drawn:?}");
        assert!(drawn.concat().contains("rendered"));

        // The page is crawled again while it is shown: the new one is drawn.
        let mut again = CrawledPage::new("http://h.test/", "Home");
        again.set_dom("<p>changed</p>", false);
        crawled_pages::keep(&shared, again);
        view.follow(&shared, Some(&row("/")));
        assert!(draw(&mut view, &shared));
        assert!(view.dom.as_ref().unwrap().concat().contains("changed"));
        view.follow(&shared, None);
        assert!(!draw(&mut view, &shared));
    }

    #[test]
    fn a_minified_page_is_drawn_in_lines_and_loses_nothing() {
        let html = format!("a\n{}\n", "\u{e9}".repeat(LINE * 2 + 5));
        let lines = display_lines(&html);
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|l| l.chars().count() <= LINE));
        assert_eq!(lines[1..].concat().chars().count(), LINE * 2 + 5);
    }
}
