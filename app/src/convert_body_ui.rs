//! "Convert body" in the request editors' menus. The conversion itself is
//! `webprobe_core::body_convert`.

use crate::feedback::{Level, toast};
use eframe::egui::Ui;
use webprobe_core::body_convert::{self, BodyFormat};

/// The submenu for an editor that is not the Repeater menu table.
pub(crate) fn menu(ui: &mut Ui, picked: &mut Option<BodyFormat>) {
    ui.menu_button("Convert body", |ui| {
        for (label, to) in [
            ("URL-encoded form", BodyFormat::Form),
            ("JSON", BodyFormat::Json),
            ("XML", BodyFormat::Xml),
        ] {
            if ui.button(label).clicked() {
                *picked = Some(to);
                ui.close();
            }
        }
    });
}

/// Convert the request in an editor, or say why it was left as it is.
/// Returns whether the text changed.
pub(crate) fn apply(request: &mut String, to: BodyFormat) -> bool {
    let binary = crate::util::binary_body_of(request.as_bytes()).is_some();
    convert(request, to, binary)
}

/// As [`apply`], for a caller that knows whether the body is `binary`.
pub(crate) fn convert(request: &mut String, to: BodyFormat, binary: bool) -> bool {
    if binary {
        toast(Level::Warn, "The request body is binary");
        return false;
    }
    match body_convert::convert_request(request, to) {
        Ok(converted) => {
            let changed = converted != *request;
            *request = converted;
            changed
        }
        Err(e) => {
            toast(Level::Warn, e.to_string());
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repeater_ops::{MenuEntry, REQUEST_MENU};

    fn labels(entries: &[MenuEntry], prefix: &str, out: &mut Vec<String>) {
        for entry in entries {
            match entry {
                MenuEntry::Item(label, ..) => out.push(format!("{prefix}{label}")),
                MenuEntry::Sub(label, rows) => {
                    labels(rows, &format!("{prefix}{label} > "), out);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn the_request_menu_offers_the_three_conversions_and_parameter_guessing() {
        let mut got = Vec::new();
        labels(REQUEST_MENU, "", &mut got);
        for want in [
            "Convert body > URL-encoded form",
            "Convert body > JSON",
            "Convert body > XML",
            "Engagement tools > Guess parameters",
        ] {
            assert!(got.iter().any(|l| l == want), "{want} in {got:?}");
        }
    }

    #[test]
    fn a_refused_conversion_leaves_the_editor_text_alone() {
        let before =
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\n\r\n{\"a\":null}";
        let mut text = before.to_string();
        assert!(!apply(&mut text, BodyFormat::Form));
        assert_eq!(text, before);
        // The same format again is not a change.
        assert!(!apply(&mut text, BodyFormat::Json));
        assert_eq!(text, before);
    }
}
