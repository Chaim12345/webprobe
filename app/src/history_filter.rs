//! Proxy HTTP history filter (B-01).
//!
//! Burp's history filter bar has a text/regex box plus method, status code, MIME
//! type and "in scope only" controls (shipped docs:
//! `resources/Documentation/burp/documentation/desktop/tools/proxy/http-history/filters.html`).
//! Everything here is derived from the recorded exchange: the MIME type comes
//! from the response's Content-Type, and "in scope" is the shared scope list the
//! rest of the app already uses, so the filter cannot disagree with Target.

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};

use crate::net::{self, HistEntry};
use crate::theme;

#[derive(Clone)]
pub struct HistoryFilter {
    /// Looked for in the request and the response, and in the row's own
    /// number, method, host, port, path and status.
    pub text: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// Show the items that do not have the term.
    pub negative: bool,
    pub method: String,
    pub status: String,
    pub mime: String,
    pub in_scope_only: bool,
    /// Burp's "Filter on" switch (proxy.http_history_display_filter.filter_disabled = false).
    pub enabled: bool,
    /// by_mime_type.* (ProjectDefaults.json: CSS and images hidden).
    pub show_html: bool,
    pub show_script: bool,
    pub show_xml: bool,
    pub show_css: bool,
    pub show_other_text: bool,
    pub show_images: bool,
    pub show_flash: bool,
    pub show_other_binary: bool,
    /// by_status_code.show_2xx..5xx
    pub show_status: [bool; 4],
    /// by_file_extension.hide_specific + hide_items
    pub hide_specific: bool,
    pub hide_items: String,
    /// by_file_extension.show_only_specific + show_items
    pub show_specific: bool,
    pub show_items: String,
    /// by_annotation
    pub only_commented: bool,
    pub only_highlighted: bool,
    /// by_request_type
    pub hide_without_response: bool,
    pub only_parameterized: bool,
    /// #1666: which sources' rows are shown, in the order of
    /// [`net::HistSource::ALL`] (all of them by default). A row whose
    /// source this build does not know is always shown.
    pub show_sources: [bool; net::HistSource::ALL.len()],
    /// by_listener: only what came in on this proxy listener port; empty for
    /// every one (#2366).
    pub listener: String,
    /// by_method (#2104). [`Self::method`] is WebProbe's own text field.
    pub by_method: webprobe_core::method_filter::MethodFilter,
    /// The settings popup is open.
    pub open: bool,
}

/// Burp's default hidden extensions (ProjectDefaults.json
/// proxy.http_history_display_filter.by_file_extension.hide_items).
pub const DEFAULT_HIDE_EXT: &str = "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg";

/// Burp's extensions for "Show only".
const DEFAULT_SHOW_EXT: &str = "asp,aspx,jsp,php";

impl Default for HistoryFilter {
    fn default() -> Self {
        Self {
            text: String::new(),
            regex: false,
            case_sensitive: false,
            negative: false,
            method: String::new(),
            status: String::new(),
            mime: String::new(),
            in_scope_only: false,
            enabled: true,
            show_html: true,
            show_script: true,
            show_xml: true,
            show_css: false,
            show_other_text: true,
            show_images: false,
            show_flash: true,
            show_other_binary: true,
            show_status: [true; 4],
            hide_specific: true,
            hide_items: DEFAULT_HIDE_EXT.to_string(),
            show_specific: false,
            show_items: DEFAULT_SHOW_EXT.to_string(),
            only_commented: false,
            only_highlighted: false,
            hide_without_response: false,
            only_parameterized: false,
            listener: String::new(),
            show_sources: [true; net::HistSource::ALL.len()],
            by_method: Default::default(),
            open: false,
        }
    }
}

/// The "Filter by method" section of the four filters that have one (#2104).
pub(crate) fn method_ticks(ui: &mut Ui, filter: &mut webprobe_core::method_filter::MethodFilter) {
    ui.vertical(|ui| {
        ui.label(RichText::new("Filter by method").strong());
        for (name, on) in filter.ticks() {
            let tick = ui.checkbox(on, name);
            if name == "Other" {
                tick.on_hover_text("Every method that is not listed");
            }
        }
    });
}

fn filter_settings_button(ui: &mut Ui, width: f32, label: &str, hover: &str, open: &mut bool) {
    if filter_strip(ui, width, label, hover).clicked() {
        *open = !*open;
    }
}

/// The "Filter settings: ..." strip every filtered table shows (#1705):
/// the summary of what the filter hides, clickable to change it.
pub(crate) fn filter_strip(ui: &mut Ui, width: f32, label: &str, hover: &str) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width.max(1.0), 20.0), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, "Filter settings")
    });
    ui.painter().rect(
        rect,
        2.0,
        theme::header_bg(),
        egui::Stroke::new(1.0, theme::line()),
        egui::StrokeKind::Outside,
    );
    // #1672: a summary longer than the strip ends in an ellipsis, not in
    // the middle of a word at the strip's edge; the whole text is in the
    // hover.
    let galley = ui
        .painter()
        .layout_job(strip_job(label, rect.width() - 16.0));
    let cut = galley.elided;
    ui.painter().with_clip_rect(rect.shrink(2.0)).galley(
        egui::pos2(rect.left() + 8.0, rect.center().y - galley.size().y / 2.0),
        galley,
        theme::ink_dim(),
    );
    if cut {
        response.on_hover_text(format!("{label}\n\n{hover}"))
    } else {
        response.on_hover_text(hover)
    }
}

/// The strip's text on one line, ending in an ellipsis when it is wider
/// than `width`.
fn strip_job(label: &str, width: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::simple_singleline(
        label.to_owned(),
        egui::FontId::proportional(12.5),
        theme::ink_dim(),
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(1.0));
    job
}

#[cfg(test)]
use webprobe_core::mime::burp_mime;

/// The filter strip's text: the summary, with the empty-scope note when the
/// scope itself admits nothing.
fn strip_text(mut summary: String, empty_scope: bool) -> String {
    if empty_scope {
        summary.push_str(NOTHING_IN_SCOPE_NOTE);
    }
    summary
}

/// The filter strip's hover text.
fn strip_hover(shown: usize, total: usize, empty_scope: bool) -> String {
    let why = if empty_scope {
        NOTHING_IN_SCOPE_WHY
    } else {
        ""
    };
    format!("{shown} of {total} items shown.{why} Click to change the filter.")
}

const SEARCH_HOVER: &str = "Looks in the whole request and response, and in the row's number, method, host, port, path and status.";

/// Appended to the filter summary when the scope admits nothing.
const NOTHING_IN_SCOPE_NOTE: &str = ", nothing in scope (no include rule can match)";
/// The hover text for the same case: the scope may have no enabled include,
/// or only includes that cannot match (the never-matching marker an import
/// writes, an invalid expression, an unknown protocol).
const NOTHING_IN_SCOPE_WHY: &str = " No enabled include rule in the scope can match anything (none is enabled, or each is the never-matching marker, an invalid expression or an unknown protocol), so nothing is in scope, as in Burp.";

impl HistoryFilter {
    /// Burp's MIME family of an entry, for the column and the MIME filter.
    pub fn burp_mime_of(entry: &(impl net::Listed + ?Sized)) -> &'static str {
        crate::net::burp_mime_of(entry)
    }

    /// The one-line summary Burp prints after "Filter settings:".
    pub fn summary(&self) -> String {
        if !self.enabled {
            return "Showing all items".to_string();
        }
        let mut hidden: Vec<&str> = Vec::new();
        for (on, name) in [
            (self.show_html, "HTML"),
            (self.show_script, "script"),
            (self.show_xml, "XML"),
            (self.show_css, "CSS"),
            (self.show_other_text, "other text"),
            (self.show_images, "image"),
            (self.show_flash, "flash"),
            (self.show_other_binary, "other binary"),
        ] {
            if !on {
                hidden.push(name);
            }
        }
        let mut parts: Vec<String> = Vec::new();
        if self.in_scope_only {
            parts.push("Showing in-scope items only".to_string());
        }
        if !hidden.is_empty() {
            let list = match hidden.len() {
                1 => hidden[0].to_string(),
                n => format!("{} and {}", hidden[..n - 1].join(", "), hidden[n - 1]),
            };
            parts.push(format!("Hiding {list} content"));
        }
        if self.show_specific {
            parts.push("showing only specific extensions".to_string());
        }
        if self.hide_specific && !self.hide_items.trim().is_empty() {
            parts.push("hiding specific extensions".to_string());
        }
        let codes: Vec<&str> = ["2xx", "3xx", "4xx", "5xx"]
            .iter()
            .zip(self.show_status.iter())
            .filter(|(_, on)| !**on)
            .map(|(c, _)| *c)
            .collect();
        if !codes.is_empty() {
            parts.push(format!("hiding {} responses", codes.join(", ")));
        }
        if self.hide_without_response {
            parts.push("hiding items without responses".to_string());
        }
        if self.only_parameterized {
            parts.push("showing only parameterized requests".to_string());
        }
        if self.only_commented {
            parts.push("showing only commented items".to_string());
        }
        if self.only_highlighted {
            parts.push("showing only highlighted items".to_string());
        }
        if !self.listener.trim().is_empty() {
            parts.push(format!(
                "showing only listener port {}",
                self.listener.trim()
            ));
        }
        let sources: Vec<&str> = net::HistSource::ALL
            .iter()
            .zip(self.show_sources.iter())
            .filter(|(_, on)| !**on)
            .map(|(s, _)| s.label())
            .collect();
        if !sources.is_empty() {
            parts.push(format!("hiding {} requests", sources.join(", ")));
        }
        parts.extend(self.by_method.summary());
        if !self.text.trim().is_empty() {
            parts.push(format!(
                "{} \"{}\"{}",
                if self.negative {
                    "not containing"
                } else {
                    "matching"
                },
                self.text.trim(),
                if self.case_sensitive {
                    " (case-sensitive)"
                } else {
                    ""
                }
            ));
        }
        if parts.is_empty() {
            return "Showing all items".to_string();
        }
        let mut s = parts.join("; ");
        if let Some(first) = s.get(..1) {
            s = first.to_uppercase() + &s[1..];
        }
        s
    }

    /// Burp's settings-mode rules (MIME family, extension, status class,
    /// request type). Ignored while the filter is switched off.
    fn burp_rules_pass(&self, entry: &impl net::Listed) -> bool {
        if !self.enabled {
            return true;
        }
        let fam = Self::burp_mime_of(entry);
        let shown = match fam {
            "HTML" => self.show_html,
            "script" => self.show_script,
            "XML" => self.show_xml,
            "CSS" => self.show_css,
            // Burp files JSON under script (burp.Zsvz), and RTF with other text.
            "JSON" => self.show_script,
            "text" | "RTF" => self.show_other_text,
            "PNG" | "JPEG" | "GIF" | "BMP" | "TIFF" | "image" => self.show_images,
            "flash" => self.show_flash,
            "app" | "sound" | "video" | "woff" => self.show_other_binary,
            _ => true,
        };
        if !shown {
            return false;
        }
        let listed = |list: &str| webprobe_core::project::lists_extension(list, entry.extension());
        if self.show_specific && !listed(&self.show_items)
            || self.hide_specific && listed(&self.hide_items)
        {
            return false;
        }
        if let Some(d) = entry
            .status()
            .trim()
            .chars()
            .next()
            .and_then(|c| c.to_digit(10))
            && (2..=5).contains(&d)
            && !self.show_status[(d - 2) as usize]
        {
            return false;
        }
        if self.hide_without_response && !entry.has_response() {
            return false;
        }
        if self.only_parameterized && !entry.params() {
            return false;
        }
        if self.only_highlighted && entry.highlight().is_none() {
            return false;
        }
        if self.only_commented && entry.note().is_none_or(|n| n.trim().is_empty()) {
            return false;
        }
        let listener = self.listener.trim();
        if !listener.is_empty() && entry.listener_port().to_string() != listener {
            return false;
        }
        self.shows_source(entry.source()) && self.by_method.shows(entry.method())
    }

    /// Whether rows from `source` pass the "Filter by source" boxes.
    pub fn shows_source(&self, source: net::HistSource) -> bool {
        net::HistSource::ALL
            .iter()
            .position(|s| *s == source)
            .is_none_or(|i| self.show_sources[i])
    }

    /// A stable key over every input, for the view cache.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{}",
            self.text.trim(),
            self.regex,
            self.case_sensitive,
            self.negative,
            self.method.trim(),
            self.status.trim(),
            self.mime.trim(),
            self.in_scope_only,
            self.enabled,
            [
                self.show_html,
                self.show_script,
                self.show_xml,
                self.show_css,
                self.show_other_text,
                self.show_images,
                self.show_flash,
                self.show_other_binary
            ],
            self.hide_specific,
            self.hide_items,
            self.show_specific,
            self.show_items,
            self.hide_without_response,
            self.only_parameterized,
            [self.only_commented, self.only_highlighted],
            self.show_status,
            self.show_sources,
            self.by_method,
            self.listener.trim(),
        )
    }

    /// Whether the filter looks inside the messages.
    pub fn reads_messages(&self) -> bool {
        !self.text.trim().is_empty()
    }

    pub fn is_active(&self) -> bool {
        !self.text.trim().is_empty()
            || !self.method.trim().is_empty()
            || !self.status.trim().is_empty()
            || !self.mime.trim().is_empty()
            || self.in_scope_only
    }

    /// The visible row count next to the filter controls, so the user can see
    /// how much of the capture is on screen without hovering (#700).
    pub fn count_label(shown: usize, total: usize) -> String {
        format!("{shown} of {total}")
    }

    /// What an empty history table should say, and whether it gets a
    /// "restore visible history" action (#700). An empty capture and a
    /// capture hidden by the filter are different problems with different
    /// remedies, so the table body must not call both "no matching entries".
    pub fn empty_hint(total: usize, shown: usize) -> Option<(String, Option<&'static str>)> {
        if total == 0 {
            Some((
                "No traffic captured yet. Requests sent through the proxy \
                 listener will appear here."
                    .to_string(),
                None,
            ))
        } else if shown == 0 {
            let noun = if total == 1 { "item" } else { "items" };
            Some((
                format!(
                    "{total} {noun} captured, but all are hidden by the \
                     current filter or search."
                ),
                Some("Show all items"),
            ))
        } else {
            None
        }
    }

    /// Restore full visibility: the settings popup's "Show all" button and
    /// the empty-table action (#700) share this. The popup's open state is
    /// kept so resetting from inside it does not close it.
    pub fn show_all(&mut self) {
        let open = self.open;
        *self = Self {
            enabled: true,
            show_css: true,
            show_images: true,
            hide_specific: false,
            open,
            ..Default::default()
        };
    }

    /// The Content-Type of the recorded response, reduced to `type/subtype`
    /// (so "json" matches `application/json; charset=utf-8`).
    pub fn mime_of(entry: &impl net::Listed) -> String {
        entry.content_type()
    }

    /// Compile the filter once, outside the history lock: the UI rebuilds it
    /// per cache refresh, then matches thousands of rows with no regex
    /// compilation and no history lock held.
    pub fn compile<'a>(&'a self, scope: Option<&net::ScopeRules>) -> CompiledHistoryFilter<'a> {
        let build = |pattern: &str| {
            regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .ok()
        };
        let text_re = (self.reads_messages())
            .then(|| crate::message_search::term(self.text.trim(), self.regex, self.case_sensitive))
            .flatten();
        let mime_re = (self.regex && !self.mime.trim().is_empty())
            .then(|| build(self.mime.trim()))
            .flatten();
        let scope = if self.in_scope_only {
            scope.cloned().unwrap_or_default()
        } else {
            net::ScopeRules::default()
        };
        CompiledHistoryFilter {
            filter: self,
            text_re,
            mime_re,
            scope,
            pass: Default::default(),
        }
    }

    /// Convenience for tests and one-off checks; the UI uses [`compile`].
    pub fn matches(&self, entry: &HistEntry, shared: &std::sync::Arc<net::Shared>) -> bool {
        let scope = self.in_scope_only.then(|| shared.scope.lock().clone());
        self.compile(scope.as_ref()).matches(entry)
    }

    /// True when the empty in-scope table needs the reason: the scope cannot
    /// admit anything (#915). The caller passes the same snapshot it filtered
    /// with, so the explanation cannot disagree with the rows (#916).
    pub fn explains_empty(
        &self,
        scope: Option<&net::ScopeRules>,
        shown: usize,
        total: usize,
    ) -> bool {
        self.in_scope_only
            && shown == 0
            && total > 0
            && scope.is_some_and(net::ScopeRules::admits_nothing)
    }

    /// Burp's filter bar: one clickable "Filter settings: ..." strip, the
    /// search box and the "Filter on" switch. Clicking the strip opens the
    /// settings popup. Returns true when the search text is a broken regex.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        shared: &std::sync::Arc<net::Shared>,
        shown: usize,
        total: usize,
        empty_scope: bool,
    ) -> bool {
        let mut broken = false;
        if self.regex && !self.text.trim().is_empty() {
            broken = crate::message_search::term(self.text.trim(), true, false).is_none();
        }
        // An empty in-scope view can look broken; say why when the
        // scope itself admits nothing (no enabled include rule, or only
        // includes that cannot match: the imported never-matching marker,
        // an invalid expression, an unknown protocol; #853, #915, #1064).
        // The caller decided this from the same snapshot the rows were
        // filtered with (#916).
        let empty_scope = empty_scope && shown == 0 && total > 0;
        let summary = strip_text(self.summary(), empty_scope);
        let settings_hover = strip_hover(shown, total, empty_scope);
        let count = format!("{shown} shown of {total} captured");
        let count_width = ui.fonts_mut(|fonts| {
            fonts
                .layout_no_wrap(
                    count.clone(),
                    egui::FontId::proportional(11.0),
                    theme::ink_faint(),
                )
                .size()
                .x
        }) + 4.0;
        let filter_label_width = ui.fonts_mut(|fonts| {
            fonts
                .layout_no_wrap(
                    "Filter on".to_owned(),
                    egui::FontId::proportional(12.5),
                    theme::ink_dim(),
                )
                .size()
                .x
        });
        // The themed clear button's hitbox is wider than its 22 pt target.
        let clear_width = if self.text.is_empty() { 0.0 } else { 24.0 };
        let available_width = ui.available_width();
        let settings_label = format!("\u{25BD}  Filter settings: {}", summary);
        let min_search_width = 60.0;
        let min_settings_width = 80.0;
        let fixed_width =
            10.0 + if clear_width > 0.0 {
                4.0 + clear_width
            } else {
                0.0
            } + 8.0
                + 24.0
                + 6.0
                + filter_label_width
                + 10.0
                + count_width;
        // Both conditional layouts share one editor ID so a width switch keeps focus.
        let search_id = ui.make_persistent_id("proxy-history-search");
        let compact_layout = available_width < fixed_width + min_search_width + min_settings_width;
        let draw_count = |ui: &mut Ui| {
            let count_response = ui.label(
                RichText::new(count.clone())
                    .size(11.0)
                    .color(theme::ink_faint()),
            );
            count_response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::accesskit::Role::Label, true, &count)
            });
            let _ = count_response
                .on_hover_text("Visible HTTP history rows / total captured requests.");
        };
        if compact_layout {
            ui.horizontal(|ui| {
                ui.set_height(24.0);
                ui.spacing_mut().item_spacing.x = 0.0;
                let width = ui.available_width();
                filter_settings_button(ui, width, &settings_label, &settings_hover, &mut self.open);
            });
            ui.horizontal(|ui| {
                ui.set_height(24.0);
                ui.spacing_mut().item_spacing.x = 4.0;
                let clear_button_width = if self.text.is_empty() {
                    0.0
                } else {
                    clear_width + 4.0
                };
                let search_width = (ui.available_width() - clear_button_width).max(60.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.text)
                        .id(search_id)
                        .desired_width(search_width)
                        .hint_text("Search"),
                )
                .on_hover_text(SEARCH_HOVER);
                if !self.text.is_empty() {
                    let clear = ui
                        .add_sized(egui::vec2(24.0, 20.0), egui::Button::new("×"))
                        .on_hover_text("Clear search");
                    if clear.clicked() {
                        self.text.clear();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.set_height(24.0);
                ui.add(toggle(&mut self.enabled));
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Filter on")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            });
            ui.horizontal(|ui| draw_count(ui));
        } else {
            ui.horizontal(|ui| {
                ui.set_height(24.0);
                ui.spacing_mut().item_spacing.x = 0.0;
                let available = ui.available_width();
                let search_width = 240.0_f32
                    .min((available - fixed_width - min_settings_width).max(min_search_width));
                let settings_width =
                    (available - fixed_width - search_width).max(min_settings_width);
                filter_settings_button(
                    ui,
                    settings_width,
                    &settings_label,
                    &settings_hover,
                    &mut self.open,
                );
                ui.add_space(10.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.text)
                        .id(search_id)
                        .desired_width(search_width)
                        .hint_text("Search"),
                )
                .on_hover_text(SEARCH_HOVER);
                if !self.text.is_empty() {
                    let clear = ui
                        .add_sized(egui::vec2(24.0, 20.0), egui::Button::new("×"))
                        .on_hover_text("Clear search");
                    if clear.clicked() {
                        self.text.clear();
                    }
                }
                ui.add_space(8.0);
                ui.add(toggle(&mut self.enabled));
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Filter on")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
                ui.add_space(10.0);
                draw_count(ui);
            });
        }
        if self.open {
            let mut open = self.open;
            crate::dialog::window("HTTP history filter")
                .default_pos(crate::theme::window_pos(ui.ctx()))
                .resizable(false)
                .default_width(640.0)
                .show_dialog(ui.ctx(), &mut open, |ui| self.settings_ui(ui, shared));
            self.open = open;
        }
        broken
    }

    fn settings_ui(&mut self, ui: &mut Ui, shared: &std::sync::Arc<net::Shared>) {
        let scope_rules = shared.scope.lock().enabled_count();
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Filter by request type").strong());
                ui.checkbox(
                    &mut self.in_scope_only,
                    format!("Show only in-scope items ({scope_rules} rules)"),
                );
                ui.checkbox(
                    &mut self.hide_without_response,
                    "Hide items without responses",
                );
                ui.checkbox(
                    &mut self.only_parameterized,
                    "Show only parameterized requests",
                );
                ui.add_space(8.0);
                ui.label(RichText::new("Filter by annotation").strong());
                ui.checkbox(&mut self.only_commented, "Show only commented items");
                ui.checkbox(&mut self.only_highlighted, "Show only highlighted items");
                ui.add_space(8.0);
                ui.label(RichText::new("Filter by status code").strong());
                for (i, l) in [
                    "2xx [success]",
                    "3xx [redirection]",
                    "4xx [request error]",
                    "5xx [server error]",
                ]
                .iter()
                .enumerate()
                {
                    ui.checkbox(&mut self.show_status[i], *l);
                }
                ui.add_space(8.0);
                ui.label(RichText::new("Filter by source").strong());
                for (i, source) in net::HistSource::ALL.iter().enumerate() {
                    ui.checkbox(&mut self.show_sources[i], source.label());
                }
                ui.add_space(8.0);
                ui.label(RichText::new("Filter by listener").strong());
                ui.add(
                    egui::TextEdit::singleline(&mut self.listener)
                        .desired_width(64.0)
                        .hint_text("port"),
                )
                .on_hover_text("Show only what came in on this proxy listener port.");
            });
            ui.add_space(16.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("Filter by MIME type").strong());
                ui.checkbox(&mut self.show_html, "HTML");
                ui.checkbox(&mut self.show_script, "Script");
                ui.checkbox(&mut self.show_xml, "XML");
                ui.checkbox(&mut self.show_css, "CSS");
                ui.checkbox(&mut self.show_other_text, "Other text");
                ui.checkbox(&mut self.show_images, "Images");
                ui.checkbox(&mut self.show_flash, "Flash");
                ui.checkbox(&mut self.show_other_binary, "Other binary");
            });
            ui.add_space(16.0);
            method_ticks(ui, &mut self.by_method);
            ui.add_space(16.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("Filter by search term").strong());
                ui.add(egui::TextEdit::singleline(&mut self.text).desired_width(180.0))
                    .on_hover_text(SEARCH_HOVER);
                ui.checkbox(&mut self.regex, "Regex");
                ui.checkbox(&mut self.case_sensitive, "Case sensitive");
                ui.checkbox(&mut self.negative, "Negative search")
                    .on_hover_text("Show the items that do not have the term.");
                ui.add_space(8.0);
                ui.label(RichText::new("Filter by file extension").strong());
                ui.checkbox(&mut self.show_specific, "Show only:");
                ui.add(egui::TextEdit::singleline(&mut self.show_items).desired_width(180.0));
                ui.checkbox(&mut self.hide_specific, "Hide:");
                ui.add(egui::TextEdit::singleline(&mut self.hide_items).desired_width(180.0));
                ui.add_space(8.0);
                ui.label(RichText::new("Method / status / MIME contains").strong());
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.method)
                            .desired_width(56.0)
                            .hint_text("method"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.status)
                            .desired_width(48.0)
                            .hint_text("status"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.mime)
                            .desired_width(64.0)
                            .hint_text("MIME"),
                    );
                });
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Show all").clicked() {
                self.show_all();
            }
            if ui.button("Hide all").clicked() {
                self.show_html = false;
                self.show_script = false;
                self.show_xml = false;
                self.show_css = false;
                self.show_other_text = false;
                self.show_images = false;
                self.show_flash = false;
                self.show_other_binary = false;
            }
            if ui.button("Revert changes").clicked() {
                *self = Self {
                    open: true,
                    ..Default::default()
                };
            }
        });
    }
}

/// [`HistoryFilter`] with its patterns compiled and its scope snapshotted.
pub struct CompiledHistoryFilter<'a> {
    filter: &'a HistoryFilter,
    text_re: Option<regex::bytes::Regex>,
    mime_re: Option<regex::Regex>,
    scope: net::ScopeRules,
    pass: crate::message_search::Pass,
}

impl CompiledHistoryFilter<'_> {
    /// A search of a whole project file ends when `stop` is set.
    pub fn until(mut self, stop: &crate::background_view::Stop) -> Self {
        self.pass.stop = stop.clone();
        self
    }

    pub fn matches(&self, entry: &impl crate::message_search::Exchange) -> bool {
        let f = self.filter;
        if !f.burp_rules_pass(entry) {
            return false;
        }
        if !f.method.trim().is_empty() && !entry.method().eq_ignore_ascii_case(f.method.trim()) {
            return false;
        }
        if !f.status.trim().is_empty() && !entry.status().trim().starts_with(f.status.trim()) {
            return false;
        }
        if !f.mime.trim().is_empty() {
            let mime = HistoryFilter::mime_of(entry);
            let hit = if f.regex {
                self.mime_re.as_ref().is_some_and(|re| re.is_match(&mime))
            } else {
                mime.contains(&f.mime.trim().to_lowercase())
            };
            if !hit {
                return false;
            }
        }
        if f.in_scope_only
            && !self.scope.in_scope_exchange(
                entry.https(),
                entry.host(),
                entry.port(),
                entry.path(),
            )
        {
            return false;
        }
        if !f.reads_messages() {
            return true;
        }
        // An invalid expression matches nothing, and the bar says so.
        let Some(term) = &self.text_re else {
            return false;
        };
        let mut fields = format!(
            "{} {} {} {} {}",
            entry.method(),
            entry.host(),
            entry.port(),
            entry.path(),
            entry.status()
        );
        // The row's number is WebProbe's own: an item is not hidden for it.
        if !f.negative {
            fields = format!("{} {fields}", entry.id());
        }
        let found = term.is_match(fields.as_bytes()) || self.pass.finds(term, entry);
        found != f.negative
    }
}

/// An iOS-style switch, Burp's "Filter on" control.
pub fn toggle(on: &mut bool) -> impl egui::Widget + '_ {
    crate::widgets::ToggleSwitch::new(on)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        content_type: Option<&str>,
    ) -> HistEntry {
        let mut resp = Vec::new();
        if let Some(ct) = content_type {
            resp.extend_from_slice(
                format!("HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            );
        }
        HistEntry {
            mime_memo: Default::default(),
            id: 1,
            ts: 0,
            item_uuid: None,
            method: method.into(),
            host: host.into(),
            port: 80,
            path: path.into(),
            status: status.into(),
            resp_len: 0,
            req_raw: Vec::new().into(),
            resp_raw: if resp.is_empty() {
                None
            } else {
                Some(resp.into())
            },
            https: false,
            note: None,
            highlight: None,
            audited: false,
            params: false,
            edited: false,
            orig_req: None,
            orig_resp: None,
            timing: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            ip: String::new(),
            diffs: None,
            source: Default::default(),
            listener_port: 0,
        }
    }

    fn shared() -> std::sync::Arc<net::Shared> {
        net::Shared::in_memory()
    }

    #[test]
    fn mime_is_taken_from_the_recorded_response() {
        let e = entry(
            "GET",
            "a",
            "/",
            "200",
            Some("application/json; charset=utf-8"),
        );
        assert_eq!(HistoryFilter::mime_of(&e), "application/json");
        let none = entry("GET", "a", "/", "200", None);
        assert_eq!(HistoryFilter::mime_of(&none), "");
    }

    #[test]
    fn method_and_status_filters_match_substrings() {
        let shared = shared();
        let e = entry("GET", "example.com", "/x", "404", Some("text/html"));
        let mut f = HistoryFilter {
            method: "get".into(),
            ..Default::default()
        };
        assert!(f.matches(&e, &shared));
        f.method = "POST".into();
        assert!(!f.matches(&e, &shared));
        f.method.clear();
        f.status = "40".into();
        assert!(f.matches(&e, &shared));
        f.status = "200".into();
        assert!(!f.matches(&e, &shared));
    }

    #[test]
    fn mime_filter_matches_the_essence_not_the_parameters() {
        let shared = shared();
        let e = entry(
            "GET",
            "a",
            "/",
            "200",
            Some("application/json; charset=utf-8"),
        );
        let mut f = HistoryFilter {
            mime: "json".into(),
            ..Default::default()
        };
        assert!(f.matches(&e, &shared));
        f.mime = "text/html".into();
        assert!(!f.matches(&e, &shared));
        // A regex works too, and a broken one simply matches nothing.
        f.mime = "^application/".into();
        f.regex = true;
        assert!(f.matches(&e, &shared));
        f.mime = "(".into();
        assert!(!f.matches(&e, &shared));
    }

    #[test]
    fn text_filter_can_be_literal_or_regex() {
        let shared = shared();
        let e = entry("GET", "api.example.com", "/v1/users", "200", None);
        let mut f = HistoryFilter {
            text: "users".into(),
            ..Default::default()
        };
        assert!(f.matches(&e, &shared));
        f.text = "/v1/users".into();
        assert!(f.matches(&e, &shared)); // literal substring
        // The haystack is "id method host port path status", so an anchor that
        // only fits the path does not match it.
        f.text = "^/v1/".into();
        f.regex = true;
        assert!(!f.matches(&e, &shared));
        f.text = "/v1/users$".into();
        assert!(
            !f.matches(&e, &shared),
            "the haystack ends with the status code"
        );
        f.text = "users\\b".into();
        assert!(f.matches(&e, &shared));
        f.text = "(".into();
        assert!(!f.matches(&e, &shared));
    }

    /// #1877: a search that says "not there" without having looked misleads.
    #[test]
    fn the_search_looks_inside_the_messages() {
        let shared = shared();
        let mut e = entry("POST", "api.example.com", "/login", "200", None);
        e.req_raw = b"POST /login HTTP/1.1\r\nX-Trace: abc\r\n\r\nuser=Alice"
            .to_vec()
            .into();
        e.resp_raw = Some(
            b"HTTP/1.1 200 OK\r\nServer: Acme\r\n\r\nwelcome \xff back"
                .to_vec()
                .into(),
        );
        let mut f = HistoryFilter::default();
        let mut shown = |text: &str, regex, case_sensitive, negative| {
            f.text = text.into();
            (f.regex, f.case_sensitive, f.negative) = (regex, case_sensitive, negative);
            f.matches(&e, &shared)
        };
        for text in ["alice", "x-trace", "acme", "BACK", "/login", "1 POST"] {
            assert!(shown(text, false, false, false), "{text}");
        }
        assert!(!shown("alice", false, true, false) && shown("Alice", false, true, false));
        assert!(shown("user=[a-z]+", true, false, false));
        assert!(!shown("bob", false, false, false));
        // Negative: the items without the term, whatever their number is.
        assert!(!shown("alice", false, false, true) && shown("bob", false, false, true));
        assert!(shown("1 POST", false, false, true));
        // An invalid expression matches nothing either way.
        assert!(!shown("(", true, false, false) && !shown("(", true, false, true));
    }

    #[test]
    fn the_summary_and_the_key_tell_the_kinds_of_search_apart() {
        let plain = HistoryFilter {
            text: "admin".into(),
            ..Default::default()
        };
        let mut other = plain.clone();
        (other.negative, other.case_sensitive) = (true, true);
        assert_ne!(plain.key(), other.key());
        assert!(plain.summary().ends_with("matching \"admin\""));
        let summary = other.summary();
        assert!(summary.ends_with("not containing \"admin\" (case-sensitive)"));
    }

    #[test]
    fn in_scope_uses_the_shared_scope_list() {
        let shared = shared();
        let e = entry("GET", "api.example.com", "/v1", "200", None);
        // An empty scope holds nothing, as in Burp (#909).
        let f = HistoryFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert!(!f.matches(&e, &shared));

        // With an include rule, only matching URLs pass.
        shared.scope.lock().push(net::ScopeRule {
            enabled: true,
            include: true,
            pattern: "example\\.com".into(),
            is_regex: true,
        });
        let other = entry("GET", "other.test", "/", "200", None);
        assert!(f.matches(&e, &shared));
        assert!(!f.matches(&other, &shared));
    }

    #[test]
    fn advanced_mode_empty_scope_shows_zero_rows() {
        // #853: advanced mode with no enabled include rule holds nothing,
        // so the in-scope-only history view shows zero rows, as in Burp.
        let shared = shared();
        *shared.scope.lock() = net::ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        let e = entry("GET", "api.example.com", "/v1", "200", None);
        let f = HistoryFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert!(!f.matches(&e, &shared));
        // An enabled include rule narrows to its matches, unchanged.
        shared.scope.lock().push_advanced(net::AdvancedScopeRule {
            enabled: true,
            include: true,
            protocol: net::ScopeProtocol::Any,
            host: "api\\.example\\.com".into(),
            port: String::new(),
            file: String::new(),
        });
        assert!(f.matches(&e, &shared));
        assert!(!f.matches(&entry("GET", "other.test", "/", "200", None), &shared));
    }

    #[test]
    fn compiled_filter_matches_rows_and_snapshots_the_scope() {
        let shared = shared();
        shared.scope.lock().push(net::ScopeRule {
            enabled: true,
            include: true,
            pattern: "example\\.com".into(),
            is_regex: true,
        });
        let f = HistoryFilter {
            text: "users".into(),
            regex: true,
            in_scope_only: true,
            ..Default::default()
        };
        let before = shared.scope.lock().clone();
        let compiled = f.compile(Some(&before));
        let inside = entry("GET", "api.example.com", "/v1/users", "200", None);
        let outside = entry("GET", "other.test", "/v1/users", "200", None);
        assert!(compiled.matches(&inside));
        assert!(!compiled.matches(&outside));
        // The compiled filter holds the scope it was built with: a later
        // edit needs a new compile.
        shared.scope.lock().push(net::ScopeRule {
            enabled: true,
            include: true,
            pattern: "other\\.test".into(),
            is_regex: true,
        });
        assert!(!compiled.matches(&outside));
        let after = shared.scope.lock().clone();
        assert!(f.compile(Some(&after)).matches(&outside));
    }

    #[test]
    fn empty_scope_explanation_uses_the_snapshot_and_the_import_marker() {
        let shared = shared();
        *shared.scope.lock() = net::ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        let snapshot = shared.scope.lock().clone();
        let f = HistoryFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert!(f.explains_empty(Some(&snapshot), 0, 5));
        // The live scope gaining an include does not change the decision for
        // the snapshot the rows were filtered with (#916).
        shared.scope.lock().push_advanced(net::AdvancedScopeRule {
            enabled: true,
            include: true,
            protocol: net::ScopeProtocol::Any,
            host: "api".into(),
            port: String::new(),
            file: String::new(),
        });
        assert!(f.explains_empty(Some(&snapshot), 0, 5));
        let after = shared.scope.lock().clone();
        assert!(!f.explains_empty(Some(&after), 0, 5));
        // The imported never-matching include reads as nothing in scope (#915).
        let marker = net::ScopeRules::with_advanced(
            Vec::new(),
            vec![net::AdvancedScopeRule {
                enabled: true,
                include: true,
                protocol: net::ScopeProtocol::Any,
                host: net::NEVER_MATCHING.into(),
                port: String::new(),
                file: String::new(),
            }],
            true,
        );
        assert!(f.explains_empty(Some(&marker), 0, 5));
        // The explanation does not claim there is no include rule when the
        // marker (or an invalid expression) is one (#1064).
        assert!(!NOTHING_IN_SCOPE_NOTE.contains("no enabled include rule"));
        assert!(NOTHING_IN_SCOPE_WHY.contains("never-matching marker"));
        // What the strip renders: the note and the reason when the scope is
        // empty, and neither otherwise.
        assert_eq!(
            strip_text("In scope".into(), true),
            format!("In scope{NOTHING_IN_SCOPE_NOTE}")
        );
        assert_eq!(strip_text("In scope".into(), false), "In scope");
        let hover = strip_hover(0, 5, true);
        assert!(hover.starts_with("0 of 5 items shown."), "{hover}");
        assert!(hover.contains("never-matching marker"), "{hover}");
        assert_eq!(
            strip_hover(3, 5, false),
            "3 of 5 items shown. Click to change the filter."
        );
        // Rows on screen, or no capture at all: no reason needed.
        assert!(!f.explains_empty(Some(&marker), 3, 5));
        assert!(!f.explains_empty(Some(&marker), 0, 0));
        // The filter is off: the scope is not an input.
        assert!(!HistoryFilter::default().explains_empty(Some(&marker), 0, 5));
    }

    /// #1666: every source is shown by default; a cleared source box
    /// hides that tool's rows, "Show all" brings them back, and with the
    /// filter switched off the boxes do nothing.
    #[test]
    fn the_source_boxes_filter_rows_by_the_tool_they_came_from() {
        use crate::net::HistSource;
        let sh = shared();
        let row = |source: HistSource| {
            let mut e = entry("GET", "a", "/", "200", Some("text/html"));
            e.source = source;
            e
        };
        let all = [HistSource::Proxy, HistSource::Scanner, HistSource::Crawler];
        let shown = |f: &HistoryFilter| -> Vec<HistSource> {
            all.iter()
                .copied()
                .filter(|s| f.matches(&row(*s), &sh))
                .collect()
        };
        let mut f = HistoryFilter::default();
        assert_eq!(f.show_sources, [true; 3]);
        assert_eq!(shown(&f), all, "the default shows every source");
        let default_key = f.key();
        let default_summary = f.summary();

        // Hide the Scanner's rows (the boxes follow HistSource::ALL).
        f.show_sources[1] = false;
        assert_eq!(shown(&f), [HistSource::Proxy, HistSource::Crawler]);
        assert_ne!(f.key(), default_key, "the view cache sees the change");
        assert!(
            f.summary().ends_with("hiding Scanner requests"),
            "{}",
            f.summary()
        );
        // Only the Scanner's.
        f.show_sources = [false, true, false];
        assert_eq!(shown(&f), [HistSource::Scanner]);
        // A source this build does not know has no box and stays shown.
        assert!(f.matches(&row(HistSource::Other), &sh));
        // The compiled filter the table uses agrees.
        let compiled = f.compile(None);
        assert!(compiled.matches(&row(HistSource::Scanner)));
        assert!(!compiled.matches(&row(HistSource::Proxy)));
        // Filter off: every row.
        f.enabled = false;
        assert_eq!(shown(&f), all);
        f.enabled = true;
        f.show_all();
        assert_eq!(f.show_sources, [true; 3]);
        assert_eq!(shown(&f), all);
        assert_eq!(HistoryFilter::default().summary(), default_summary);
    }

    /// #2104: the ticks hide methods, "Other" the ones without a tick, and
    /// the text field for one method works beside them.
    #[test]
    fn methods_that_are_not_ticked_are_hidden() {
        let sh = shared();
        let row = |method: &str| entry(method, "a", "/", "200", Some("text/html"));
        let shown = |f: &HistoryFilter| -> Vec<&str> {
            ["GET", "OPTIONS", "PROPFIND"]
                .into_iter()
                .filter(|m| f.matches(&row(m), &sh))
                .collect()
        };
        let mut f = HistoryFilter::default();
        assert_eq!(shown(&f), ["GET", "OPTIONS", "PROPFIND"]);
        let key = f.key();
        f.by_method.show_options = false;
        assert_eq!(shown(&f), ["GET", "PROPFIND"]);
        assert_ne!(f.key(), key, "the view cache sees the change");
        assert!(f.summary().ends_with("hiding OPTIONS requests"));
        f.by_method.show_other = false;
        assert_eq!(shown(&f), ["GET"]);
        f.enabled = false;
        assert_eq!(shown(&f).len(), 3, "\"Filter on\" switches it off");
        f.method = "OPTIONS".into();
        assert_eq!(shown(&f), ["OPTIONS"]);
        f.show_all();
        assert!(f.by_method.is_all());
    }

    #[test]
    fn burp_default_filter_hides_css_images_and_listed_extensions() {
        let sh = shared();
        let f = HistoryFilter::default();
        assert_eq!(
            f.summary(),
            "Hiding CSS and image content; hiding specific extensions"
        );
        assert!(!f.matches(&entry("GET", "a", "/s.css", "200", Some("text/css")), &sh));
        assert!(!f.matches(&entry("GET", "a", "/i", "200", Some("image/png")), &sh));
        let mut js = entry("GET", "a", "/app.js", "200", Some("application/javascript"));
        js.extension = "js".into();
        assert!(
            !f.matches(&js, &sh),
            "js is in Burp's default hidden extensions"
        );
        assert!(f.matches(&entry("GET", "a", "/", "200", Some("text/html")), &sh));
        // Filter off shows everything.
        let off = HistoryFilter {
            enabled: false,
            ..Default::default()
        };
        assert!(off.matches(&js, &sh));
        assert_eq!(off.summary(), "Showing all items");
    }

    #[test]
    fn only_annotated_items_can_be_shown() {
        let sh = shared();
        let mut noted = entry("GET", "a", "/", "200", Some("text/html"));
        noted.note = Some("look here".into());
        let mut marked = entry("GET", "a", "/", "200", Some("text/html"));
        marked.highlight = Some(1);
        let filter = |only_commented, only_highlighted| HistoryFilter {
            only_commented,
            only_highlighted,
            ..Default::default()
        };
        let f = filter(true, false);
        assert!(f.matches(&noted, &sh) && !f.matches(&marked, &sh));
        assert_ne!(f.key(), filter(false, true).key());
        let f = filter(false, true);
        assert!(!f.matches(&noted, &sh) && f.matches(&marked, &sh));
        assert!(!filter(true, true).matches(&noted, &sh));
        noted.note = Some(" ".into());
        assert!(!filter(true, false).matches(&noted, &sh));
    }

    #[test]
    fn only_the_listed_extensions_can_be_shown() {
        let sh = shared();
        let row = |path: &str, extension: &str| {
            let mut e = entry("GET", "a", path, "200", Some("text/html"));
            e.extension = extension.into();
            e
        };
        let mut f = HistoryFilter {
            show_specific: true,
            show_items: "php, .JSON".into(),
            hide_specific: false,
            ..Default::default()
        };
        assert!(f.summary().contains("showing only specific extensions"));
        assert!(f.matches(&row("/a.php", "php"), &sh) && f.matches(&row("/b.json", "json"), &sh));
        assert!(!f.matches(&row("/c.asp", "asp"), &sh) && !f.matches(&row("/", ""), &sh));
        let before = f.key();
        f.show_items = "asp".into();
        assert_ne!(before, f.key(), "the table is made again");
        assert!(f.matches(&row("/c.asp", "asp"), &sh));
    }

    #[test]
    fn count_label_is_shown_of_total() {
        assert_eq!(HistoryFilter::count_label(3, 10), "3 of 10");
        assert_eq!(HistoryFilter::count_label(0, 0), "0 of 0");
    }

    #[test]
    fn empty_hint_distinguishes_an_empty_capture_from_all_hidden() {
        // Nothing captured: say so, and offer no filter action.
        let (message, action) = HistoryFilter::empty_hint(0, 0).expect("empty capture");
        assert!(message.starts_with("No traffic captured"), "{message}");
        assert_eq!(action, None);

        // Captured but filtered away: name the count and offer the reset.
        let (message, action) = HistoryFilter::empty_hint(7, 0).expect("all hidden");
        assert!(message.contains("7 items captured"), "{message}");
        assert_eq!(action, Some("Show all items"));

        // Singular stays singular.
        let (message, _) = HistoryFilter::empty_hint(1, 0).expect("all hidden");
        assert!(message.contains("1 item captured"), "{message}");

        // Rows on screen: no empty state at all.
        assert!(HistoryFilter::empty_hint(7, 3).is_none());
        assert!(HistoryFilter::empty_hint(7, 7).is_none());
    }

    #[test]
    fn show_all_restores_visibility_and_keeps_the_popup_state() {
        let mut f = HistoryFilter {
            text: "users".into(),
            method: "POST".into(),
            status: "200".into(),
            mime: "json".into(),
            in_scope_only: true,
            enabled: false,
            show_css: false,
            show_images: false,
            hide_specific: true,
            open: true,
            ..Default::default()
        };
        f.show_all();
        assert!(f.text.is_empty() && f.method.is_empty());
        assert!(f.status.is_empty() && f.mime.is_empty());
        assert!(!f.in_scope_only);
        assert!(f.enabled && f.show_css && f.show_images);
        assert!(!f.hide_specific);
        assert!(f.open, "resetting from the popup must not close it");
    }

    /// #1698: Escape closes the filter window.
    #[test]
    fn escape_closes_the_filter_window() {
        let ctx = egui::Context::default();
        let shared = net::Shared::in_memory();
        let mut filter = HistoryFilter {
            open: true,
            ..Default::default()
        };
        crate::dialog::testing::frame(&ctx, vec![], |ui| {
            filter.ui(ui, &shared, 3, 17, false);
        });
        assert!(filter.open);
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            filter.ui(ui, &shared, 3, 17, false);
        });
        assert!(!filter.open);
    }

    #[test]
    fn filter_bar_paints_the_live_result_count_without_hover() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let shared = net::Shared::in_memory();
        let mut filter = HistoryFilter::default();
        let mut painted_text = Vec::new();

        for _ in 0..2 {
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, 3, 17, false);
                    });
                },
            );
            painted_text.extend(out.shapes.iter().filter_map(|clipped| {
                if let egui::Shape::Text(text) = &clipped.shape {
                    Some(text.galley.job.text.clone())
                } else {
                    None
                }
            }));
            out.drop_without_applying_deltas();
        }

        assert!(
            painted_text
                .iter()
                .any(|text| text == "3 shown of 17 captured"),
            "result count should be painted without hover, got {painted_text:?}"
        );
    }

    #[test]
    fn narrow_filter_bar_places_the_count_below_the_controls() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(320.0, 600.0));
        let shared = net::Shared::in_memory();
        let mut filter = HistoryFilter {
            text: "admin".into(),
            ..Default::default()
        };
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    filter.ui(ui, &shared, 3, 17, false);
                });
            },
        );
        let positions: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((text.galley.job.text.clone(), text.pos.y)),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();

        assert!(
            positions.iter().any(|(text, _)| text == "×"),
            "the narrow search field should retain its clear-search control: {positions:?}"
        );
        let filter_on_y = positions
            .iter()
            .find(|(text, _)| text == "Filter on")
            .map(|(_, y)| *y)
            .expect("filter toggle label should be painted");
        let count_y = positions
            .iter()
            .find(|(text, _)| text == "3 shown of 17 captured")
            .map(|(_, y)| *y)
            .expect("the live count should be painted");
        assert!(
            count_y > filter_on_y + 4.0,
            "narrow layouts should put the count on its own line: {positions:?}"
        );
    }

    #[test]
    fn longer_result_count_uses_a_separate_row_when_inline_controls_wont_fit() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(500.0, 600.0));
        let shared = net::Shared::in_memory();
        let positions = |shown: usize, total: usize| {
            let mut filter = HistoryFilter {
                text: "admin".into(),
                ..Default::default()
            };
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, shown, total, false);
                    });
                },
            );
            let positions: Vec<_> = out
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some((text.galley.job.text.clone(), text.pos.y)),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            let filter_on_y = positions
                .iter()
                .find(|(text, _)| text == "Filter on")
                .map(|(_, y)| *y)
                .expect("filter toggle label should be painted");
            let count = format!("{shown} shown of {total} captured");
            let count_y = positions
                .iter()
                .find(|(text, _)| text == &count)
                .map(|(_, y)| *y)
                .expect("the live count should be painted");
            (filter_on_y, count_y)
        };

        let modest_count = positions(3, 17);
        let long_count = positions(usize::MAX, usize::MAX);

        assert!(
            (modest_count.1 - modest_count.0).abs() <= 4.0,
            "a short count should remain inline when there is room: {modest_count:?}"
        );
        assert!(
            long_count.1 > long_count.0 + 4.0,
            "a long count should move below the controls when measured widths do not fit: {long_count:?}"
        );
    }

    #[test]
    fn long_count_at_360pt_keeps_settings_usable_and_count_below() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(376.0, 240.0));
        let shared = net::Shared::in_memory();
        let count = format!("{} shown of {} captured", usize::MAX, usize::MAX);
        let mut filter = HistoryFilter {
            text: "admin".into(),
            ..Default::default()
        };
        let mut filter_on_y = None;
        let mut count_y = None;
        let mut settings_bounds = None;
        for _ in 0..2 {
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, usize::MAX, usize::MAX, false);
                    });
                },
            );
            for clipped in &out.shapes {
                if let egui::Shape::Text(text) = &clipped.shape {
                    match text.galley.job.text.as_str() {
                        "Filter on" => filter_on_y = Some(text.pos.y),
                        value if value == count => count_y = Some(text.pos.y),
                        _ => {}
                    }
                }
            }
            if let Some(update) = &out.platform_output.accesskit_update {
                for (_, node) in &update.nodes {
                    if node.role() == egui::accesskit::Role::Button
                        && node.label().is_some_and(|label| label == "Filter settings")
                    {
                        settings_bounds = node.bounds();
                    }
                }
            }
            out.drop_without_applying_deltas();
        }

        let filter_on_y = filter_on_y.expect("filter toggle label should be painted");
        let count_y = count_y.expect("the long count should be painted");
        assert!(
            count_y > filter_on_y + 4.0,
            "the long count belongs below controls"
        );
        let bounds = settings_bounds.expect("filter settings should be accessible");
        assert!(bounds.x1 <= f64::from(screen.right()) - 7.5);
        assert!(
            bounds.x1 - bounds.x0 >= 80.0,
            "settings must retain a usable hitbox: {bounds:?}"
        );

        let center = egui::pos2(
            ((bounds.x0 + bounds.x1) / 2.0) as f32,
            ((bounds.y0 + bounds.y1) / 2.0) as f32,
        );
        let run = |filter: &mut HistoryFilter, events| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, usize::MAX, usize::MAX, false);
                    });
                },
            )
            .drop_without_applying_deltas();
        };
        let click = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        run(&mut filter, vec![egui::Event::PointerMoved(center)]);
        run(&mut filter, vec![click(true)]);
        run(&mut filter, vec![click(false)]);
        assert!(
            filter.open,
            "the settings action stays clickable with a long count"
        );
    }

    #[test]
    fn filter_clear_button_stays_inside_compact_and_wide_toolbars() {
        for width in [180.0, 800.0] {
            let ctx = egui::Context::default();
            ctx.enable_accesskit();
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(width, 240.0));
            let shared = net::Shared::in_memory();
            let mut filter = HistoryFilter {
                text: "admin".into(),
                ..Default::default()
            };
            let mut clear_button_bounds = None;

            for _ in 0..2 {
                let out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        egui::CentralPanel::default().show(ui, |ui| {
                            filter.ui(ui, &shared, 3, 17, false);
                        });
                    },
                );
                if let Some(update) = &out.platform_output.accesskit_update {
                    for (_, node) in &update.nodes {
                        if node.role() == egui::accesskit::Role::Button
                            && node.label().is_some_and(|label| label == "×")
                        {
                            clear_button_bounds = node.bounds();
                        }
                    }
                }
                out.drop_without_applying_deltas();
            }

            let bounds = clear_button_bounds.expect("clear-search button should be accessible");
            assert!(
                bounds.x1 <= f64::from(screen.right()) - 7.5,
                "clear-search control should fit the {width}px toolbar: {bounds:?}"
            );
        }
    }

    #[test]
    fn search_focus_survives_switch_to_compact_filter_layout() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(380.0, 240.0));
        let shared = net::Shared::in_memory();
        let mut filter = HistoryFilter::default();
        let search_bounds = |filter: &mut HistoryFilter, events| {
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, 3, 17, false);
                    });
                },
            );
            let bounds = out
                .platform_output
                .accesskit_update
                .as_ref()
                .and_then(|update| {
                    update.nodes.iter().find_map(|(_, node)| {
                        if node.role() == egui::accesskit::Role::TextInput {
                            node.bounds()
                        } else {
                            None
                        }
                    })
                })
                .map(|bounds| {
                    egui::Rect::from_min_max(
                        egui::pos2(bounds.x0 as f32, bounds.y0 as f32),
                        egui::pos2(bounds.x1 as f32, bounds.y1 as f32),
                    )
                });
            out.drop_without_applying_deltas();
            bounds
        };

        let wide_bounds =
            search_bounds(&mut filter, vec![]).expect("wide search input is accessible");
        let search_center = wide_bounds.center();
        let click = |pressed| egui::Event::PointerButton {
            pos: search_center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        search_bounds(&mut filter, vec![egui::Event::PointerMoved(search_center)]);
        search_bounds(&mut filter, vec![click(true)]);
        search_bounds(&mut filter, vec![click(false)]);

        search_bounds(&mut filter, vec![egui::Event::Text("a".into())]);
        assert_eq!(
            filter.text, "a",
            "the focused search field accepts its first character"
        );
        let compact_bounds =
            search_bounds(&mut filter, vec![]).expect("compact search input is accessible");
        assert_ne!(
            compact_bounds.min.y, wide_bounds.min.y,
            "typing the first character should exercise the wide-to-compact layout switch"
        );

        search_bounds(&mut filter, vec![egui::Event::Text("b".into())]);
        assert_eq!(
            filter.text, "ab",
            "keyboard focus must stay on the search field after the layout switch"
        );
    }

    #[test]
    fn narrow_filter_settings_remain_clickable_when_the_toolbar_is_tiny() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(180.0, 600.0));
        let shared = net::Shared::in_memory();
        let mut filter = HistoryFilter::default();
        let button = |pressed| egui::Event::PointerButton {
            pos: egui::pos2(40.0, 18.0),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let run = |filter: &mut HistoryFilter, events| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        filter.ui(ui, &shared, 0, 0, false);
                    });
                },
            )
            .drop_without_applying_deltas();
        };

        run(&mut filter, vec![]);
        run(
            &mut filter,
            vec![egui::Event::PointerMoved(egui::pos2(40.0, 18.0))],
        );
        run(&mut filter, vec![button(true)]);
        run(&mut filter, vec![button(false)]);

        assert!(
            filter.open,
            "tiny toolbars must retain a clickable settings target"
        );
    }

    #[test]
    fn show_all_clears_every_filter_while_preserving_the_popup_state() {
        let mut filter = HistoryFilter {
            text: "admin".into(),
            regex: true,
            case_sensitive: true,
            negative: true,
            method: "POST".into(),
            status: "500".into(),
            mime: "json".into(),
            in_scope_only: true,
            enabled: false,
            show_html: false,
            show_script: false,
            show_xml: false,
            show_css: false,
            show_other_text: false,
            show_images: false,
            show_flash: false,
            show_other_binary: false,
            show_status: [false; 4],
            hide_specific: true,
            hide_items: "tmp".into(),
            show_specific: true,
            show_items: "php".into(),
            only_commented: true,
            only_highlighted: true,
            hide_without_response: true,
            only_parameterized: true,
            listener: "8081".into(),
            show_sources: [false, true, false],
            by_method: webprobe_core::method_filter::MethodFilter {
                show_get: false,
                ..Default::default()
            },
            open: true,
        };

        filter.show_all();
        assert_eq!(filter.show_sources, [true; 3]);

        assert_eq!(filter.summary(), "Showing all items");
        assert!(
            filter.open,
            "resetting filters must not close the settings popup"
        );
        assert!(filter.method.is_empty() && filter.status.is_empty() && filter.mime.is_empty());
        assert!(!filter.regex && !filter.in_scope_only);
        assert!(!filter.case_sensitive && !filter.negative);
        assert!(!filter.hide_without_response && !filter.only_parameterized);
        assert!(filter.listener.is_empty());
        assert!(filter.show_html && filter.show_script && filter.show_xml);
        assert!(filter.show_css && filter.show_other_text && filter.show_images);
        assert!(filter.show_flash && filter.show_other_binary);
        assert_eq!(filter.show_status, [true; 4]);
        assert!(!filter.hide_specific && !filter.show_specific);
    }

    #[test]
    fn show_all_keeps_a_closed_settings_popup_closed() {
        let mut filter = HistoryFilter {
            text: "admin".into(),
            method: "POST".into(),
            open: false,
            ..Default::default()
        };

        filter.show_all();

        assert!(
            !filter.open,
            "showing all should not open the settings popup"
        );
        assert!(filter.method.is_empty());
    }

    #[test]
    fn burp_mime_families() {
        assert_eq!(burp_mime("text/html; charset=utf-8", b""), "HTML");
        assert_eq!(burp_mime("application/json", b""), "JSON");
        assert_eq!(burp_mime("application/javascript", b""), "script");
        assert_eq!(burp_mime("image/png", b""), "PNG");
        assert_eq!(burp_mime("application/octet-stream", b""), "app");
        assert_eq!(burp_mime("", b"<!DOCTYPE html><html>"), "HTML");
    }
}

/// Name what a display filter under `key` says of file extensions and is not
/// taken from it.
pub(crate) fn note_extensions(key: &str, filter: &serde_json::Value, notes: &mut Vec<String>) {
    let list = |name: &str| {
        let list = filter.pointer(&format!("/by_file_extension/{name}"));
        list.and_then(serde_json::Value::as_array)
    };
    for name in ["hide_items", "show_items"] {
        if list(name).is_some_and(|items| items.iter().any(|i| !i.is_string())) {
            notes.push(format!(
                "{key}.by_file_extension.{name}: what is not text is left out"
            ));
        }
    }
}

/// Burp's `proxy.http_history_display_filter` in project options (shape and
/// defaults from a Burp 2026.7 export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`).
impl HistoryFilter {
    /// The filter as Burp writes it. Settings WebProbe does not offer are
    /// written with Burp's defaults.
    pub fn to_burp_options(&self) -> serde_json::Value {
        use serde_json::json;
        let list = |items: &str| -> Vec<String> {
            let items = items.split(',').map(|s| s.trim().to_string());
            items.filter(|s| !s.is_empty()).collect()
        };
        json!({
            "by_annotation": {
                "show_only_commented_items": self.only_commented,
                "show_only_highlighted_items": self.only_highlighted
            },
            "by_file_extension": {
                "hide_items": list(&self.hide_items),
                "hide_specific": self.hide_specific,
                "show_items": list(&self.show_items),
                "show_only_specific": self.show_specific
            },
            "by_listener": { "port": self.listener.trim() },
            "by_method": self.by_method.to_burp_options(),
            "by_mime_type": {
                "show_css": self.show_css,
                "show_flash": self.show_flash,
                "show_html": self.show_html,
                "show_images": self.show_images,
                "show_other_binary": self.show_other_binary,
                "show_other_text": self.show_other_text,
                "show_script": self.show_script,
                "show_xml": self.show_xml
            },
            "by_request_type": {
                "hide_items_without_responses": self.hide_without_response,
                "show_only_in_scope_items": self.in_scope_only,
                "show_only_parameterized_requests": self.only_parameterized
            },
            "by_search": {
                "case_sensitive": self.case_sensitive,
                "negative_search": self.negative,
                "regex": self.regex,
                "term": self.text
            },
            "by_status_code": {
                "show_2xx": self.show_status[0],
                "show_3xx": self.show_status[1],
                "show_4xx": self.show_status[2],
                "show_5xx": self.show_status[3]
            },
            "filter_disabled": !self.enabled,
            "filter_mode": "SETTINGS"
        })
    }

    /// Takes the settings a Burp options file holds. Absent keys keep their
    /// value; settings WebProbe does not offer, when switched on, are
    /// reported in `notes` and ignored.
    pub fn apply_burp_options(&mut self, v: &serde_json::Value, notes: &mut Vec<String>) {
        let flag = |path: &str| v.pointer(path).and_then(serde_json::Value::as_bool);
        let set = |slot: &mut bool, path: &str| {
            if let Some(b) = flag(path) {
                *slot = b;
            }
        };
        if let Some(b) = flag("/filter_disabled") {
            self.enabled = !b;
        }
        self.by_method.apply_burp_options(v);
        set(&mut self.show_css, "/by_mime_type/show_css");
        set(&mut self.show_flash, "/by_mime_type/show_flash");
        set(&mut self.show_html, "/by_mime_type/show_html");
        set(&mut self.show_images, "/by_mime_type/show_images");
        set(
            &mut self.show_other_binary,
            "/by_mime_type/show_other_binary",
        );
        set(&mut self.show_other_text, "/by_mime_type/show_other_text");
        set(&mut self.show_script, "/by_mime_type/show_script");
        set(&mut self.show_xml, "/by_mime_type/show_xml");
        for (i, code) in ["2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
            set(
                &mut self.show_status[i],
                &format!("/by_status_code/show_{code}"),
            );
        }
        set(&mut self.hide_specific, "/by_file_extension/hide_specific");
        set(
            &mut self.show_specific,
            "/by_file_extension/show_only_specific",
        );
        for (slot, name) in [
            (&mut self.hide_items, "hide_items"),
            (&mut self.show_items, "show_items"),
        ] {
            let items = v.pointer(&format!("/by_file_extension/{name}"));
            if let Some(items) = items.and_then(serde_json::Value::as_array) {
                let items: Vec<&str> = items.iter().filter_map(serde_json::Value::as_str).collect();
                *slot = items.join(",");
            }
        }
        set(
            &mut self.hide_without_response,
            "/by_request_type/hide_items_without_responses",
        );
        set(
            &mut self.in_scope_only,
            "/by_request_type/show_only_in_scope_items",
        );
        set(
            &mut self.only_parameterized,
            "/by_request_type/show_only_parameterized_requests",
        );
        set(
            &mut self.only_commented,
            "/by_annotation/show_only_commented_items",
        );
        set(
            &mut self.only_highlighted,
            "/by_annotation/show_only_highlighted_items",
        );
        set(&mut self.regex, "/by_search/regex");
        set(&mut self.case_sensitive, "/by_search/case_sensitive");
        set(&mut self.negative, "/by_search/negative_search");
        if let Some(t) = v
            .pointer("/by_search/term")
            .and_then(serde_json::Value::as_str)
        {
            self.text = t.to_string();
        }
        note_extensions("proxy.http_history_display_filter", v, notes);
        if let Some(port) = v
            .pointer("/by_listener/port")
            .and_then(serde_json::Value::as_str)
        {
            self.listener = port.trim().to_string();
        }
        if v.pointer("/filter_mode")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m != "SETTINGS")
        {
            notes.push("proxy.http_history_display_filter.filter_mode: a script is not run from an options file; add it to the Bambda library. The settings filter is used".to_string());
        }
    }
}

#[cfg(test)]
mod burp_options_tests {
    use super::HistoryFilter;

    /// A Burp 2026.7 export, read back and written again, gives the same
    /// `proxy.http_history_display_filter` object.
    #[test]
    fn burp_export_round_trips() {
        let text = include_str!("../../qa/burp-comparison-2026-12-07/mcp/project-options.json");
        let json: serde_json::Value = serde_json::from_str(text).unwrap();
        let mut burp = json["proxy"]["http_history_display_filter"].clone();
        // What Burp 2026.12.4 added to it.
        let added: serde_json::Value = serde_json::from_str(include_str!(
            "../../qa/burp-captures-2026-12-25/burp-2026.12.4/project-options-new.json"
        ))
        .unwrap();
        burp["by_method"] = added["proxy"]["http_history_display_filter"]["by_method"].clone();
        let burp = &burp;
        let mut f = HistoryFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(&f.to_burp_options(), burp);
        // A fresh WebProbe filter writes Burp's defaults.
        assert_eq!(&HistoryFilter::default().to_burp_options(), burp);
    }

    /// #2366: by the port of the proxy listener.
    #[test]
    fn rows_of_one_listener_can_be_shown_alone() {
        let v = serde_json::json!({"by_listener": {"port": "8081"}});
        let mut f = HistoryFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(&v, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(f.to_burp_options()["by_listener"]["port"], "8081");
        assert!(
            f.summary().contains("listener port 8081"),
            "{}",
            f.summary()
        );
        let shared = crate::net::Shared::in_memory();
        let row = |listener_port| crate::net::HistEntry {
            listener_port,
            ..Default::default()
        };
        assert!(f.matches(&row(8081), &shared));
        assert!(!f.matches(&row(8080), &shared) && !f.matches(&row(0), &shared));
        f.listener = " ".into();
        assert!(f.matches(&row(8080), &shared));
    }

    #[test]
    fn settings_are_read_and_unsupported_ones_reported() {
        let v = serde_json::json!({
            "filter_disabled": true,
            "by_status_code": { "show_4xx": false },
            "by_request_type": { "show_only_in_scope_items": true },
            "by_annotation": { "show_only_commented_items": true },
            "by_file_extension": {
                "hide_items": ["map", "txt"], "show_items": ["do", "json"], "show_only_specific": true
            },
            "by_search": { "term": "admin", "regex": true, "negative_search": true }
        });
        let mut f = HistoryFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(&v, &mut notes);
        assert!(!f.enabled && !f.show_status[2] && f.in_scope_only && f.regex);
        assert!(f.negative && !f.case_sensitive);
        assert_eq!(
            (f.hide_items.as_str(), f.text.as_str()),
            ("map,txt", "admin")
        );
        assert_eq!((f.show_specific, f.show_items.as_str()), (true, "do,json"));
        let out = f.to_burp_options();
        assert_eq!(out["by_file_extension"]["show_items"][1], "json");
        assert_eq!(out["by_file_extension"]["show_only_specific"], true);
        assert!(f.show_status[0], "absent keys keep their value");
        assert!(f.only_commented && !f.only_highlighted);
        assert_eq!(out["by_annotation"]["show_only_commented_items"], true);
        assert!(notes.is_empty(), "{notes:?}");
        let script = serde_json::json!({"filter_mode": "BAMBDA"});
        f.apply_burp_options(&script, &mut notes);
        assert!(
            notes.len() == 1 && notes[0].contains("not run"),
            "{notes:?}"
        );
    }
}
