//! #2098: the kinds of the session rule action "apply authentication" and
//! their fields.

use eframe::egui::{self, Ui};
use webprobe_core::authn::{
    ASAP_MAX_SECS, Asap, Authentication, Credential, Fetch, JWT_ALGORITHMS, JwtBearer,
};

use crate::api_client::auth::{oauth_fields, text_row};

pub const HINT: &str = "The credential is written into each request in the rule's turn, in the place of the one the request has. A token that is asked for or fetched is kept in memory and renewed before it ends, at the interval, and when a server answers 401. While the server that gives it refuses, it is not asked again for a minute, and the requests are not sent.";

/// Two kinds are the same when their fields are.
fn same_kind(a: &Credential, b: &Credential) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

pub fn method_picker(ui: &mut Ui, auth: &mut Option<Authentication>) {
    let shown = auth
        .as_ref()
        .map_or("choose a method", |a| a.method.label());
    egui::ComboBox::from_id_salt("rule_auth_method")
        .selected_text(shown)
        .width(190.0)
        .show_ui(ui, |ui| {
            for kind in Credential::kinds() {
                let on = auth.as_ref().is_some_and(|a| same_kind(&a.method, &kind));
                if ui.selectable_label(on, kind.label()).clicked() && !on {
                    *auth = Some(kind.into());
                }
            }
        });
}

fn big_text(ui: &mut Ui, label: &str, hover: &str, text: &mut String, secret: bool) {
    ui.label(label).on_hover_text(hover);
    ui.add(
        egui::TextEdit::multiline(text)
            .password(secret)
            .desired_rows(2)
            .desired_width(360.0),
    );
    ui.end_row();
}

fn seconds(ui: &mut Ui, label: &str, hover: &str, value: &mut u64) {
    ui.label(label).on_hover_text(hover);
    ui.add(egui::DragValue::new(value).suffix(" s"));
    ui.end_row();
}

fn algorithm(ui: &mut Ui, value: &mut String, usable: &dyn Fn(&str) -> bool) {
    ui.label("Algorithm");
    egui::ComboBox::from_id_salt("rule_auth_algorithm")
        .selected_text(value.as_str())
        .show_ui(ui, |ui| {
            for name in JWT_ALGORITHMS.into_iter().filter(|a| usable(a)) {
                ui.selectable_value(value, name.to_string(), name);
            }
        });
    ui.end_row();
}

/// Names with values, a line each. The values can be secrets.
fn pairs(ui: &mut Ui, label: &str, list: &mut Vec<(String, String)>) {
    ui.label(label);
    ui.vertical(|ui| {
        let mut removed = None;
        for (at, (name, value)) in list.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text("name")
                        .desired_width(120.0),
                );
                ui.add(
                    egui::TextEdit::singleline(value)
                        .password(true)
                        .hint_text("value")
                        .desired_width(170.0),
                );
                if ui.button("Remove").clicked() {
                    removed = Some(at);
                }
            });
        }
        if let Some(at) = removed {
            list.remove(at);
        }
        if ui.button("Add").clicked() {
            list.push(Default::default());
        }
    });
    ui.end_row();
}

fn add_to(ui: &mut Ui, in_query: &mut bool) {
    ui.label("Add to");
    ui.horizontal(|ui| {
        ui.selectable_value(in_query, false, "Header");
        ui.selectable_value(in_query, true, "Query");
    });
    ui.end_row();
}

const INTERVAL: &str = "0: when the token ends, if it says when, or when a server answers 401";

/// A token that is given, or the request that fetches it.
fn token(ui: &mut Ui, label: &str, given: &mut String, fetch: &mut Option<Fetch>) {
    ui.label("Token");
    ui.horizontal(|ui| {
        if ui.selectable_label(fetch.is_none(), "Fixed").clicked() {
            *fetch = None;
        }
        if ui
            .selectable_label(fetch.is_some(), "Fetched with a request")
            .clicked()
            && fetch.is_none()
        {
            *fetch = Some(Fetch::default());
        }
    });
    ui.end_row();
    let Some(f) = fetch else {
        text_row(ui, label, given, true);
        return;
    };
    text_row(ui, "Request URL", &mut f.url, false);
    text_row(ui, "Method", &mut f.method, false);
    pairs(ui, "Headers", &mut f.headers);
    big_text(ui, "Body", "What the request sends", &mut f.body, true);
    ui.label("Token is at").on_hover_text(
        "A JSON field or dot-separated path (data.token), an XPath expression (//Token) or the name of a response header; empty: the whole body",
    );
    ui.add(egui::TextEdit::singleline(&mut f.path).desired_width(360.0));
    ui.end_row();
    seconds(ui, "Fetch again after", INTERVAL, &mut f.refresh_secs);
}

fn jwt_fields(ui: &mut Ui, c: &mut JwtBearer) {
    algorithm(ui, &mut c.algorithm, &|_| true);
    if c.algorithm.to_ascii_uppercase().starts_with("HS") {
        text_row(ui, "Secret", &mut c.key, true);
        ui.label("");
        ui.checkbox(&mut c.key_base64, "The secret is written in base64");
        ui.end_row();
    } else {
        big_text(ui, "Private key", PEM, &mut c.key, true);
    }
    big_text(
        ui,
        "Payload",
        "The claims, a JSON object",
        &mut c.claims,
        false,
    );
    big_text(
        ui,
        "JWT headers",
        "More header fields, a JSON object, for example {\"kid\": \"1\"}",
        &mut c.headers,
        false,
    );
    seconds(
        ui,
        "Lifetime",
        "Adds iat and exp where the payload does not have them; 0 adds neither",
        &mut c.lifetime_secs,
    );
    add_to(ui, &mut c.in_query);
    if c.in_query {
        text_row(ui, "Parameter", &mut c.query_name, false);
    } else {
        text_row(ui, "Prefix", &mut c.prefix, false);
    }
}

const PEM: &str = "The PEM private key (PKCS#8, or PKCS#1 for RSA)";

fn asap_fields(ui: &mut Ui, c: &mut Asap) {
    algorithm(ui, &mut c.algorithm, &|a| !a.starts_with("HS"));
    big_text(ui, "Private key", PEM, &mut c.private_key, true);
    text_row(ui, "Key ID", &mut c.key_id, false);
    text_row(ui, "Issuer", &mut c.issuer, false);
    text_row(ui, "Subject", &mut c.subject, false);
    text_row(ui, "Audience", &mut c.audience, false);
    big_text(ui, "More claims", "A JSON object", &mut c.claims, false);
    ui.label("Expires after");
    ui.add(
        egui::DragValue::new(&mut c.expiry_secs)
            .range(1..=ASAP_MAX_SECS)
            .suffix(" s"),
    );
    ui.end_row();
}

/// The settings of the method, in a two-column grid.
pub fn fields(ui: &mut Ui, auth: &mut Authentication) {
    text_row(ui, "Label", &mut auth.label, false);
    match &mut auth.method {
        Credential::Basic(c) => {
            text_row(ui, "Username", &mut c.username, false);
            text_row(ui, "Password", &mut c.password, true);
        }
        Credential::Bearer(c) => token(ui, "Value", &mut c.token, &mut c.fetch),
        Credential::ApiKey(c) => {
            text_row(ui, "Name", &mut c.name, false);
            add_to(ui, &mut c.in_query);
            token(ui, "Value", &mut c.value, &mut c.fetch);
        }
        Credential::OAuth2(c) => {
            oauth_fields(ui, c);
            pairs(ui, "More parameters", &mut c.parameters);
            seconds(ui, "Ask again after", INTERVAL, &mut c.refresh_secs);
        }
        Credential::WsSecurity(c) => {
            text_row(ui, "Username", &mut c.username, false);
            text_row(ui, "Password", &mut c.password, true);
            ui.label("Password as");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut c.digest, false, "Text");
                ui.selectable_value(&mut c.digest, true, "Digest");
            });
            ui.end_row();
            ui.label("Timestamp");
            ui.checkbox(
                &mut c.timestamp,
                "Say when the message was made and when it ends",
            );
            ui.end_row();
        }
        Credential::Jwt(c) => jwt_fields(ui, c),
        Credential::Asap(c) => asap_fields(ui, c),
    }
}
