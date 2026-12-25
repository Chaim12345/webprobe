//! #2098: the methods of the session rule action "apply authentication" and
//! their fields.

use eframe::egui::{self, Ui};
use webprobe_core::authn::{Credential, JWT_ALGORITHMS, JwtBearer};

use crate::api_client::auth::{oauth_fields, text_row};

pub const HINT: &str = "The credential is written into each request in the rule's turn, in the place of the one the request has. An OAuth 2.0 token is asked for once, kept in memory and renewed before it ends, and when a server answers 401. While the token endpoint refuses, it is not asked again for a minute, and the requests are not sent.";

pub fn method_picker(ui: &mut Ui, credential: &mut Option<Credential>) {
    let shown = (credential.as_ref()).map_or("choose a method", Credential::label);
    egui::ComboBox::from_id_salt("rule_auth_method")
        .selected_text(shown)
        .width(190.0)
        .show_ui(ui, |ui| {
            for key in Credential::KEYS {
                let Some(fresh) = Credential::of_key(key) else {
                    continue;
                };
                let on = credential.as_ref().is_some_and(|c| c.key() == key);
                if ui.selectable_label(on, fresh.label()).clicked() && !on {
                    *credential = Some(fresh);
                }
            }
        });
}

fn jwt_fields(ui: &mut Ui, c: &mut JwtBearer) {
    ui.label("Algorithm");
    egui::ComboBox::from_id_salt("rule_auth_jwt_algorithm")
        .selected_text(c.algorithm.as_str())
        .show_ui(ui, |ui| {
            for algorithm in JWT_ALGORITHMS {
                ui.selectable_value(&mut c.algorithm, algorithm.to_string(), algorithm);
            }
        });
    ui.end_row();
    if c.algorithm.to_ascii_uppercase().starts_with("HS") {
        text_row(ui, "Secret", &mut c.key, true);
        ui.label("");
        ui.checkbox(&mut c.key_base64, "The secret is written in base64");
        ui.end_row();
    } else {
        ui.label("Private key")
            .on_hover_text("The PEM private key (PKCS#8, or PKCS#1 for RSA)");
        ui.add(
            egui::TextEdit::multiline(&mut c.key)
                .password(true)
                .desired_rows(2)
                .desired_width(360.0),
        );
        ui.end_row();
    }
    ui.label("Claims").on_hover_text("A JSON object");
    ui.add(
        egui::TextEdit::multiline(&mut c.claims)
            .desired_rows(3)
            .desired_width(360.0),
    );
    ui.end_row();
    ui.label("Header fields").on_hover_text(
        "A JSON object with more header fields, for example {\"kid\": \"1\"}; may be empty",
    );
    ui.add(egui::TextEdit::singleline(&mut c.headers).desired_width(360.0));
    ui.end_row();
    ui.label("Lifetime in seconds")
        .on_hover_text("Adds iat and exp where the claims do not have them; 0 adds neither");
    ui.add(egui::DragValue::new(&mut c.lifetime_secs));
    ui.end_row();
}

/// The settings of the method, in a two-column grid.
pub fn fields(ui: &mut Ui, credential: &mut Credential) {
    match credential {
        Credential::Basic(c) => {
            text_row(ui, "Username", &mut c.username, false);
            text_row(ui, "Password", &mut c.password, true);
        }
        Credential::Bearer(c) => {
            text_row(ui, "Token", &mut c.token, true);
        }
        Credential::ApiKey(c) => {
            text_row(ui, "Name", &mut c.name, false);
            text_row(ui, "Value", &mut c.value, true);
            ui.label("Add to");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut c.in_query, false, "Header");
                ui.selectable_value(&mut c.in_query, true, "Query");
            });
            ui.end_row();
        }
        Credential::OAuth2(c) => {
            oauth_fields(ui, c);
        }
        Credential::Jwt(c) => jwt_fields(ui, c),
    }
}
