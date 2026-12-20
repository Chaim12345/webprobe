//! #517: the issue-count pill of the Dashboard task cards, as a widget
//! instead of a frame and label painted inline for each severity.

use crate::theme::c;
use eframe::egui;

/// An issue severity, in the order Burp shows the counts: High first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// High, Medium, Low, Information: the order of a card's pills.
    pub(crate) const ALL: [Severity; 4] = [Self::High, Self::Medium, Self::Low, Self::Info];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Info => "Information",
        }
    }

    /// The pill colours of the task cards (the same in both themes: white
    /// digits on a saturated fill read on either background).
    fn fill(self) -> egui::Color32 {
        c(match self {
            Self::High => 0xD6213F,
            Self::Medium => 0xFF6633,
            Self::Low => 0x26649D,
            Self::Info => 0xB0AFAF,
        })
    }
}

/// A rounded pill with the count of issues of one severity. It takes no
/// clicks (a card under it still gets them). AccessKit reads it as a label
/// such as "High issues: 3", where the digit alone would say nothing.
pub(crate) struct SeverityBadge {
    severity: Severity,
    count: usize,
}

impl SeverityBadge {
    pub(crate) fn new(severity: Severity, count: usize) -> Self {
        Self { severity, count }
    }

    fn accessible_name(&self) -> String {
        format!("{} issues: {}", self.severity.name(), self.count)
    }
}

impl egui::Widget for SeverityBadge {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let text = egui::WidgetText::from(
            egui::RichText::new(self.count.to_string())
                .size(11.5)
                .strong()
                .color(egui::Color32::WHITE),
        );
        let galley = text.into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Body,
        );
        let pad = egui::vec2(9.0, 1.0);
        let (rect, resp) = ui.allocate_exact_size(galley.size() + 2.0 * pad, egui::Sense::hover());
        let name = self.accessible_name();
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Label, true, &name));
        if ui.is_rect_visible(rect) {
            ui.painter().rect_filled(rect, 8.0, self.severity.fill());
            ui.painter()
                .galley(rect.min + pad, galley, egui::Color32::WHITE);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each pill names its severity and count to assistive technology, and
    /// a wider count gets a wider pill.
    #[test]
    fn a_badge_names_its_severity_and_count() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(400.0, 200.0));
        let mut widths = Vec::new();
        let mut labels = Vec::new();
        for _ in 0..2 {
            widths.clear();
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for (sev, n) in [(Severity::High, 3), (Severity::Info, 120)] {
                                widths.push(ui.add(SeverityBadge::new(sev, n)).rect.width());
                            }
                        });
                    });
                },
            );
            labels.clear();
            if let Some(update) = &out.platform_output.accesskit_update {
                for (_, node) in &update.nodes {
                    if let Some(l) = node
                        .label()
                        .or(node.value())
                        .filter(|l| l.contains("issues"))
                    {
                        labels.push(l.to_string());
                    }
                }
            }
            out.drop_without_applying_deltas();
        }
        labels.sort();
        assert_eq!(labels, ["High issues: 3", "Information issues: 120"]);
        assert!(
            widths[1] > widths[0],
            "three digits are wider than one: {widths:?}"
        );
    }
}
