//! #2025: the fields of the request signing schemes (AWS Signature
//! Version 4, OAuth 1.0a, Hawk, Akamai EdgeGrid), for the API client's
//! auth and for the session rule action "sign request".

use eframe::egui::{self, Ui};
use webprobe_core::signing::{AwsSigV4, EdgeGrid, Hawk, OAUTH1_METHODS, OAuth1, Signing};

/// One labelled text field of a two-column grid; a secret is masked.
fn text_row(ui: &mut Ui, label: &str, text: &mut String, secret: bool) -> bool {
    ui.label(label);
    let changed = ui
        .add(
            egui::TextEdit::singleline(text)
                .password(secret)
                .desired_width(360.0),
        )
        .changed();
    ui.end_row();
    changed
}

fn choice_row(ui: &mut Ui, label: &str, value: &mut String, choices: &[&str]) -> bool {
    let mut changed = false;
    ui.label(label);
    ui.horizontal(|ui| {
        for choice in choices {
            let on = value.eq_ignore_ascii_case(choice);
            if ui.selectable_label(on, *choice).clicked() && !on {
                *value = choice.to_string();
                changed = true;
            }
        }
    });
    ui.end_row();
    changed
}

fn tick_row(ui: &mut Ui, label: &str, value: &mut bool, what: &str) -> bool {
    ui.label(label);
    let changed = ui.checkbox(value, what).changed();
    ui.end_row();
    changed
}

pub fn aws_fields(ui: &mut Ui, c: &mut AwsSigV4) -> bool {
    let mut changed = text_row(ui, "AccessKey", &mut c.access_key, true);
    changed |= text_row(ui, "SecretKey", &mut c.secret_key, true);
    changed |= text_row(ui, "Session Token", &mut c.session_token, true);
    changed |= text_row(ui, "AWS Region", &mut c.region, false);
    changed |= text_row(ui, "Service Name", &mut c.service, false);
    changed
}

pub fn oauth1_fields(ui: &mut Ui, c: &mut OAuth1) -> bool {
    let mut changed = choice_row(
        ui,
        "Signature method",
        &mut c.signature_method,
        &OAUTH1_METHODS,
    );
    changed |= text_row(ui, "Consumer key", &mut c.consumer_key, false);
    changed |= text_row(ui, "Consumer secret", &mut c.consumer_secret, true);
    changed |= text_row(ui, "Token", &mut c.token, false);
    changed |= text_row(ui, "Token secret", &mut c.token_secret, true);
    if c.signature_method.to_ascii_uppercase().starts_with("RSA") {
        ui.label("Private key")
            .on_hover_text("The PEM private key (PKCS#8, or PKCS#1 for RSA)");
        changed |= ui
            .add(
                egui::TextEdit::multiline(&mut c.private_key)
                    .password(true)
                    .desired_rows(2)
                    .desired_width(360.0),
            )
            .changed();
        ui.end_row();
    }
    changed |= text_row(ui, "Realm", &mut c.realm, false);
    changed |= tick_row(ui, "Version", &mut c.version, "Send oauth_version 1.0");
    changed |= tick_row(
        ui,
        "Body hash",
        &mut c.body_hash,
        "Send oauth_body_hash for a body that is not a form",
    );
    ui.label("Add to");
    ui.horizontal(|ui| {
        changed |= ui
            .selectable_value(&mut c.in_query, false, "Header")
            .changed();
        changed |= ui
            .selectable_value(&mut c.in_query, true, "Query")
            .changed();
    });
    ui.end_row();
    changed |= text_row(ui, "Callback", &mut c.callback, false);
    changed |= text_row(ui, "Verifier", &mut c.verifier, false);
    changed
}

pub fn hawk_fields(ui: &mut Ui, c: &mut Hawk) -> bool {
    let mut changed = text_row(ui, "Hawk Auth ID", &mut c.id, false);
    changed |= text_row(ui, "Hawk Auth Key", &mut c.key, true);
    changed |= choice_row(ui, "Algorithm", &mut c.algorithm, &["sha256", "sha1"]);
    changed |= tick_row(
        ui,
        "Payload",
        &mut c.payload_hash,
        "Sign a hash of the body too",
    );
    changed |= text_row(ui, "Extra data (ext)", &mut c.ext, false);
    changed |= text_row(ui, "App ID", &mut c.app, false);
    changed |= text_row(ui, "Delegation (dlg)", &mut c.dlg, false);
    changed
}

pub fn edgegrid_fields(ui: &mut Ui, c: &mut EdgeGrid) -> bool {
    let mut changed = text_row(ui, "Access token", &mut c.access_token, true);
    changed |= text_row(ui, "Client token", &mut c.client_token, true);
    changed |= text_row(ui, "Client secret", &mut c.client_secret, true);
    let mut headers = c.headers_to_sign.join(", ");
    if text_row(ui, "Headers to sign", &mut headers, false) {
        c.headers_to_sign = headers_of(&headers);
        changed = true;
    }
    let mut max_body = c.max_body.to_string();
    if text_row(ui, "Max body (bytes)", &mut max_body, false)
        && let Ok(n) = max_body.trim().parse()
    {
        c.max_body = n;
        changed = true;
    }
    changed
}

/// The header names in a comma-separated field.
pub fn headers_of(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

/// The fields of whichever scheme `signing` is.
pub fn fields(ui: &mut Ui, signing: &mut Signing) -> bool {
    match signing {
        Signing::AwsSigV4(c) => aws_fields(ui, c),
        Signing::OAuth1(c) => oauth1_fields(ui, c),
        Signing::Hawk(c) => hawk_fields(ui, c),
        Signing::EdgeGrid(c) => edgegrid_fields(ui, c),
    }
}

/// A picker for the scheme; a new choice starts from that scheme's
/// defaults.
pub fn scheme_picker(ui: &mut Ui, signing: &mut Option<Signing>) -> bool {
    let mut changed = false;
    let shown = signing.as_ref().map_or("choose a scheme", Signing::label);
    egui::ComboBox::from_id_salt("signing_scheme")
        .selected_text(shown)
        .width(190.0)
        .show_ui(ui, |ui| {
            for key in Signing::KEYS {
                let Some(fresh) = Signing::of_key(key) else {
                    continue;
                };
                let on = signing.as_ref().is_some_and(|s| s.key() == key);
                if ui.selectable_label(on, fresh.label()).clicked() && !on {
                    *signing = Some(fresh);
                    changed = true;
                }
            }
        });
    changed
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_headers_field_is_a_list_of_names() {
        assert_eq!(
            super::headers_of(" X-A ,, x-b,"),
            ["X-A".to_string(), "x-b".to_string()]
        );
        assert!(super::headers_of("  ").is_empty());
    }
}
