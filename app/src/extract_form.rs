//! Where a value is in a response: between a start and an end, or a regex
//! group. Intruder's "Grep - Extract" and Sequencer's custom token location.

use eframe::egui::{self, Ui};
use webprobe_core::intruder_run::{ExtractEnd, ExtractItem, ExtractStart};

/// The fields of the form; those of the kind that is not chosen are kept.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExtractForm {
    pub regex_mode: bool,
    pub start_after: bool,
    pub start_expr: String,
    pub start_offset: usize,
    pub end_delim: bool,
    pub end_expr: String,
    pub end_len: usize,
    pub regex: String,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

impl Default for ExtractForm {
    fn default() -> Self {
        Self {
            regex_mode: false,
            start_after: true,
            start_expr: String::new(),
            start_offset: 0,
            end_delim: true,
            end_expr: String::new(),
            end_len: 10,
            regex: String::new(),
            case_sensitive: false,
            exclude_headers: false,
        }
    }
}

impl ExtractForm {
    /// A regular expression over the body, as Sequencer starts with.
    pub fn of_regex(regex: impl Into<String>) -> Self {
        Self {
            regex_mode: true,
            regex: regex.into(),
            case_sensitive: true,
            exclude_headers: true,
            ..Self::default()
        }
    }

    pub fn item(&self) -> ExtractItem {
        ExtractItem {
            start: if self.start_after {
                ExtractStart::After(self.start_expr.clone())
            } else {
                ExtractStart::Offset(self.start_offset)
            },
            end: if self.end_delim {
                ExtractEnd::Delimiter(self.end_expr.clone())
            } else {
                ExtractEnd::Length(self.end_len)
            },
            regex: self.regex_mode.then(|| self.regex.clone()),
            case_sensitive: self.case_sensitive,
            exclude_headers: self.exclude_headers,
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.regex_mode, false, "Define start and end");
            ui.radio_value(&mut self.regex_mode, true, "Extract from regex group");
        });
        if self.regex_mode {
            ui.add(
                egui::TextEdit::singleline(&mut self.regex)
                    .hint_text("e.g. name=\"csrf\" value=\"([^\"]+)\"")
                    .desired_width(ui.available_width() - 8.0),
            );
        } else {
            self.start_and_end(ui);
        }
        ui.checkbox(&mut self.case_sensitive, "Case sensitive");
        ui.checkbox(&mut self.exclude_headers, "Exclude HTTP headers");
    }

    fn start_and_end(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.start_after, true, "Start after expression:");
            let text = egui::TextEdit::singleline(&mut self.start_expr).desired_width(150.0);
            ui.add_enabled(self.start_after, text);
        });
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.start_after, false, "Start at offset:");
            let offset = egui::DragValue::new(&mut self.start_offset);
            ui.add_enabled(!self.start_after, offset);
        });
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.end_delim, true, "End at delimiter:");
            let text = egui::TextEdit::singleline(&mut self.end_expr).desired_width(150.0);
            ui.add_enabled(self.end_delim, text);
        });
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.end_delim, false, "End at fixed length:");
            let length = egui::DragValue::new(&mut self.end_len).range(1..=100_000);
            ui.add_enabled(!self.end_delim, length);
        });
    }
}
