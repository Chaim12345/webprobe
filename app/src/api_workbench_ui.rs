//! New scan > API-only scan: the Postman-style workbench around the API
//! definition. Operations to include, variables (with an environment
//! import and a bulk editor), auth, bulk parameters and headers, and
//! pre-request / post-response scripts. The same workspace JSON loads in
//! `webprobe-headless scan --api-workspace FILE`.

use crate::theme;
use crate::widgets::{RowAct, RowMenu, typed};
use egui::{RichText, Ui};
use webprobe_core::api_workbench::{self, ApiAuth, ApiVar, ApiWorkspace};

/// The workbench's state in the New scan dialog.
#[derive(Default)]
pub struct ApiWorkbenchView {
    pub ws: ApiWorkspace,
    /// The definition's operation names, from the last "Load operations".
    pub ops: Vec<String>,
    pub filter: String,
    pub env_path: String,
    pub ws_path: String,
    /// The file the workspace was last read from or saved to: saving to it
    /// again asks nothing.
    ws_file: String,
    /// What the last load, import or save said.
    pub status: String,
    pub tab: usize,
    /// The variables as `name=value` lines while bulk editing.
    pub vars_bulk: Option<String>,
}

const TABS: [&str; 5] = [
    "Operations",
    "Variables",
    "Auth",
    "Parameters & headers",
    "Scripts",
];

fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(theme::ink_hint()));
}

/// Variables as bulk-edit lines; a disabled one starts with `//`.
pub fn vars_to_bulk(vars: &[ApiVar]) -> String {
    vars.iter()
        .map(|v| {
            format!(
                "{}{}={}",
                if v.enabled { "" } else { "// " },
                v.name,
                v.value
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Bulk-edit lines as variables (`//` lines become disabled ones).
pub fn bulk_to_vars(text: &str) -> Vec<ApiVar> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (enabled, l) = match l.strip_prefix("//") {
                Some(rest) => (false, rest.trim()),
                None => (true, l),
            };
            api_workbench::parse_bulk(l)
                .into_iter()
                .next()
                .map(|(name, value)| ApiVar {
                    name,
                    value,
                    enabled,
                })
        })
        .collect()
}

impl ApiWorkbenchView {
    /// Read the definition and list its operations; a Postman collection's
    /// variables that the workspace lacks are added to it.
    pub fn load(&mut self, def_path: &str, base: &str) {
        let text = match std::fs::read_to_string(def_path) {
            Ok(t) => t,
            Err(e) => {
                self.status = format!("Could not read {def_path}: {e}");
                return;
            }
        };
        let base = (!base.trim().is_empty()).then_some(base.trim());
        match api_workbench::load_definition(&text, base, &self.ws) {
            Ok((ops, merged)) => {
                for v in merged.variables {
                    if !self.ws.variables.iter().any(|o| o.name == v.name) {
                        self.ws.variables.push(v);
                    }
                }
                if self.ws.auth == ApiAuth::None {
                    self.ws.auth = merged.auth;
                }
                // What the import left out (a curl command's local files).
                let notes: Vec<String> = ops
                    .iter()
                    .flat_map(|o| o.notes.iter().map(move |n| format!("{}: {n}", o.name)))
                    .collect();
                self.ops = ops.into_iter().map(|o| o.name).collect();
                self.status =
                    webprobe_core::util::plurals(format!("{} operation(s)", self.ops.len()));
                for n in notes {
                    self.status.push('\n');
                    self.status.push_str(&n);
                }
            }
            Err(e) => self.status = format!("{def_path}: {e}"),
        }
    }

    fn import_env(&mut self) {
        let path = self.env_path.trim().to_string();
        let got = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|t| api_workbench::environment_vars(&t).map_err(|e| e.to_string()));
        match got {
            Ok(vars) => {
                let n = vars.len();
                for v in vars {
                    self.ws.variables.retain(|o| o.name != v.name);
                    self.ws.variables.push(v);
                }
                self.vars_bulk = None;
                self.status =
                    webprobe_core::util::plurals(format!("{n} variable(s) imported from {path}"));
            }
            Err(e) => self.status = format!("{path}: {e}"),
        }
    }

    fn save(&mut self) {
        let path = self.ws_path.trim().to_string();
        let json = serde_json::to_string_pretty(&self.ws).unwrap_or_default();
        self.status = match std::fs::write(&path, json) {
            Ok(()) => {
                self.ws_file.clone_from(&path);
                format!("Workspace saved to {path}")
            }
            Err(e) => format!("Could not save {path}: {e}"),
        };
    }

    fn open(&mut self) {
        let path = self.ws_path.trim().to_string();
        let got = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str::<ApiWorkspace>(&t).map_err(|e| e.to_string()));
        match got {
            Ok(ws) => {
                self.ws = ws;
                self.ws_file.clone_from(&path);
                self.vars_bulk = None;
                self.status = format!("Workspace loaded from {path}");
            }
            Err(e) => self.status = format!("{path}: {e}"),
        }
    }
}

/// The workbench, under the definition and base URL fields.
pub fn show(ui: &mut Ui, v: &mut ApiWorkbenchView, def_path: &str, base: &str) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui
            .button("Load operations")
            .on_hover_text("Read the definition and list its operations")
            .clicked()
        {
            v.load(def_path, base);
        }
        if !v.status.is_empty() {
            ui.label(RichText::new(&v.status).size(12.0).color(theme::ink_dim()));
        }
    });
    ui.horizontal(|ui| {
        for (i, name) in TABS.iter().enumerate() {
            if ui.selectable_label(v.tab == i, *name).clicked() {
                v.tab = i;
            }
        }
    });
    ui.separator();
    match v.tab {
        0 => operations(ui, v),
        1 => variables(ui, v),
        2 => {
            auth(ui, &mut v.ws.auth);
            ui.add_space(8.0);
            session_refresh(ui, &mut v.ws.session);
        }
        3 => {
            ui.label(
                RichText::new("Bulk parameters")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.add(
                egui::TextEdit::multiline(&mut v.ws.params)
                    .code_editor()
                    .hint_text("id=42\nuser_id: {{uid}}\n// page=2   (off)")
                    .desired_rows(4)
                    .desired_width(520.0),
            );
            hint(
                ui,
                "Each line sets that parameter's value wherever it appears: the query string, a form body, or a JSON body at any depth. name=value or name:value; // or # turns a line off.",
            );
            ui.label(RichText::new("Headers").size(12.5).color(theme::ink_dim()));
            ui.add(
                egui::TextEdit::multiline(&mut v.ws.headers)
                    .code_editor()
                    .hint_text("X-Tenant: {{tenant}}\nAccept-Language: en")
                    .desired_rows(3)
                    .desired_width(520.0),
            );
            hint(
                ui,
                "Added to every request, replacing a header of the same name.",
            );
        }
        _ => scripts(ui, &mut v.ws),
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Workspace file")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        crate::file_chooser::path_field(
            ui,
            "api_ws_file",
            &mut v.ws_path,
            "/path/to/api-workspace.json",
            300.0,
            crate::file_chooser::Mode::Save,
        );
        let has = !v.ws_path.trim().is_empty();
        if ui.add_enabled(has, egui::Button::new("Save")).clicked()
            && (v.ws_path.trim() == v.ws_file
                || crate::export_guard::may_write(ui.ctx(), "api-workspace", v.ws_path.trim()))
        {
            v.save();
        }
        if ui.add_enabled(has, egui::Button::new("Load")).clicked() {
            v.open();
        }
    });
    hint(
        ui,
        "The workspace (variables, auth, parameters, headers, scripts, operations left out) is saved as JSON, the file webprobe-headless scan --api-workspace reads. Secrets in it are stored in plain text.",
    );
}

fn operations(ui: &mut Ui, v: &mut ApiWorkbenchView) {
    if v.ops.is_empty() {
        hint(
            ui,
            "Load operations to choose which of the definition's operations are scanned. Without it, all are.",
        );
        return;
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut v.filter)
                .hint_text("Filter")
                .desired_width(200.0),
        );
        if ui.button("Select all").clicked() {
            v.ws.disabled.clear();
        }
        if ui.button("Select none").clicked() {
            v.ws.disabled = v.ops.iter().cloned().collect();
        }
        let on = v.ops.iter().filter(|o| !v.ws.disabled.contains(*o)).count();
        ui.label(
            RichText::new(format!("{on} of {} selected", v.ops.len()))
                .size(12.0)
                .color(theme::ink_dim()),
        );
    });
    let filter = v.filter.to_lowercase();
    egui::ScrollArea::vertical()
        .id_salt("api_ops")
        .max_height(200.0)
        .show(ui, |ui| {
            for name in &v.ops {
                if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                    continue;
                }
                let mut on = !v.ws.disabled.contains(name);
                if ui
                    .checkbox(&mut on, RichText::new(name).monospace())
                    .changed()
                {
                    if on {
                        v.ws.disabled.remove(name);
                    } else {
                        v.ws.disabled.insert(name.clone());
                    }
                }
            }
        });
}

fn variables(ui: &mut Ui, v: &mut ApiWorkbenchView) {
    ui.horizontal(|ui| {
        let bulk = v.vars_bulk.is_some();
        if ui
            .button(if bulk { "Key-value edit" } else { "Bulk edit" })
            .clicked()
        {
            v.vars_bulk = match v.vars_bulk.take() {
                Some(text) => {
                    v.ws.variables = bulk_to_vars(&text);
                    None
                }
                None => Some(vars_to_bulk(&v.ws.variables)),
            };
        }
        if !bulk && ui.button("Add variable").clicked() {
            v.ws.variables.push(ApiVar {
                enabled: true,
                ..ApiVar::default()
            });
        }
    });
    if let Some(text) = v.vars_bulk.as_mut() {
        if ui
            .add(
                egui::TextEdit::multiline(text)
                    .code_editor()
                    .hint_text("baseUrl=https://api.test\ntoken=\n// old=1   (off)")
                    .desired_rows(6)
                    .desired_width(520.0),
            )
            .changed()
        {
            v.ws.variables = bulk_to_vars(text);
        }
    } else {
        let mut remove = None;
        let mut menu = RowMenu::new("api_vars");
        egui::Grid::new("api_vars")
            .num_columns(4)
            .striped(crate::ui_prefs::striped())
            .show(ui, |ui| {
                ui.label("");
                ui.label(RichText::new("Variable").strong());
                ui.label(RichText::new("Value").strong());
                ui.label("");
                ui.end_row();
                for (i, var) in v.ws.variables.iter_mut().enumerate() {
                    ui.checkbox(&mut var.enabled, "");
                    ui.add_sized([150.0, 20.0], egui::TextEdit::singleline(&mut var.name));
                    ui.add_sized([280.0, 20.0], egui::TextEdit::singleline(&mut var.value));
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    menu.row(ui, i, || format!("{}={}", var.name, var.value));
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            v.ws.variables.remove(i);
        }
        if let Some(chosen) = menu.show(ui, v.ws.variables.len(), RowAct::SWITCHED) {
            chosen.apply(&mut v.ws.variables, |r| r.enabled = !r.enabled);
        }
    }
    hint(
        ui,
        "{{name}} anywhere in a request (URL, headers, body, auth) is replaced when it is sent. Scripts can set variables too. Postman's {{$guid}}, {{$timestamp}}, {{$isoTimestamp}}, {{$randomInt}} and {{$randomEmail}} also work.",
    );
    ui.horizontal(|ui| {
        crate::file_chooser::path_field(
            ui,
            "api_env",
            &mut v.env_path,
            "/path/to/environment.json",
            380.0,
            crate::file_chooser::Mode::Open,
        );
        if ui
            .add_enabled(
                !v.env_path.trim().is_empty(),
                egui::Button::new("Import environment"),
            )
            .on_hover_text("A Postman environment export, or a JSON object of names to values")
            .clicked()
        {
            v.import_env();
        }
    });
}

fn auth(ui: &mut Ui, a: &mut ApiAuth) {
    let kinds = [
        ("none", "No auth (the requests' own headers)"),
        ("bearer", "Bearer token"),
        ("basic", "Basic auth"),
        ("api_key", "API key"),
        ("jwt", "JWT Bearer (signed per request)"),
        ("cookie", "Cookies"),
    ];
    let mut kind = a.kind();
    egui::ComboBox::from_id_salt("api_auth_kind")
        .selected_text(kinds.iter().find(|k| k.0 == kind).map_or("", |k| k.1))
        .width(280.0)
        .show_ui(ui, |ui| {
            for (k, label) in kinds {
                ui.selectable_value(&mut kind, k, label);
            }
        });
    if kind != a.kind() {
        *a = match kind {
            "bearer" => ApiAuth::Bearer {
                token: "{{token}}".into(),
            },
            "basic" => ApiAuth::Basic {
                username: String::new(),
                password: String::new(),
            },
            "api_key" => ApiAuth::ApiKey {
                name: "X-Api-Key".into(),
                value: String::new(),
                in_query: false,
            },
            "jwt" => ApiAuth::Jwt {
                algorithm: "HS256".into(),
                secret: String::new(),
                secret_base64: false,
                payload: "{\"sub\": \"{{user}}\", \"iat\": {{$timestamp}}}".into(),
                prefix: "Bearer".into(),
            },
            "cookie" => ApiAuth::Cookie {
                cookies: "session={{session}}".into(),
            },
            _ => ApiAuth::None,
        };
    }
    egui::Grid::new("api_auth")
        .num_columns(2)
        .show(ui, |ui| match a {
            ApiAuth::None => {}
            ApiAuth::Bearer { token } => {
                let hidden_token = !token.contains("{{");
                ui.label("Token");
                ui.add(
                    egui::TextEdit::singleline(token)
                        .password(hidden_token)
                        .desired_width(360.0),
                );
                ui.end_row();
            }
            ApiAuth::Basic { username, password } => {
                ui.label("Username");
                ui.add(egui::TextEdit::singleline(username).desired_width(260.0));
                ui.end_row();
                ui.label("Password");
                ui.add(
                    egui::TextEdit::singleline(password)
                        .password(true)
                        .desired_width(260.0),
                );
                ui.end_row();
            }
            ApiAuth::Jwt {
                algorithm,
                secret,
                secret_base64,
                payload,
                prefix,
            } => {
                ui.label("Algorithm");
                egui::ComboBox::from_id_salt("api_jwt_alg")
                    .selected_text(algorithm.as_str())
                    .show_ui(ui, |ui| {
                        for a in [
                            "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384",
                            "PS512", "ES256", "ES384", "ES512", "EdDSA",
                        ] {
                            ui.selectable_value(algorithm, a.to_string(), a);
                        }
                    });
                ui.end_row();
                if algorithm.starts_with("HS") {
                    let hidden = !secret.contains("{{");
                    ui.label("Secret");
                    ui.add(
                        egui::TextEdit::singleline(secret)
                            .password(hidden)
                            .desired_width(260.0),
                    );
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(secret_base64, "Secret is base64 encoded");
                    ui.end_row();
                } else {
                    ui.label("Private key");
                    ui.add(
                        egui::TextEdit::multiline(secret)
                            .code_editor()
                            .hint_text("-----BEGIN PRIVATE KEY-----  or {{private_key}}")
                            .desired_rows(4)
                            .desired_width(360.0),
                    );
                    ui.end_row();
                }
                ui.label("Payload");
                ui.add(
                    egui::TextEdit::multiline(payload)
                        .code_editor()
                        .desired_rows(3)
                        .desired_width(360.0),
                );
                ui.end_row();
                ui.label("Header prefix");
                ui.add(egui::TextEdit::singleline(prefix).desired_width(120.0));
                ui.end_row();
            }
            ApiAuth::Cookie { cookies } => {
                ui.label("Cookies");
                ui.add(
                    egui::TextEdit::singleline(cookies)
                        .hint_text("session={{sid}}; lang=en")
                        .desired_width(360.0),
                );
                ui.end_row();
            }
            ApiAuth::ApiKey {
                name,
                value,
                in_query,
            } => {
                ui.label("Key");
                ui.add(egui::TextEdit::singleline(name).desired_width(260.0));
                ui.end_row();
                let hidden_value = !value.contains("{{");
                ui.label("Value");
                ui.add(
                    egui::TextEdit::singleline(value)
                        .password(hidden_value)
                        .desired_width(260.0),
                );
                ui.end_row();
                ui.label("Add to");
                ui.horizontal(|ui| {
                    ui.radio_value(in_query, false, "Header");
                    ui.radio_value(in_query, true, "Query params");
                });
                ui.end_row();
            }
        });
    hint(
        ui,
        "Applied to every request, replacing its Authorization header (or the key's header or parameter). Values may use {{variables}}, such as a token a login script sets. A Postman collection's own auth is used when this is left at No auth.",
    );
}

/// Keeping the credential fresh during the audit.
fn session_refresh(ui: &mut Ui, r: &mut webprobe_core::api_workbench::SessionRefresh) {
    let mut on = !r.off;
    ui.checkbox(&mut on, "Refresh an expired credential during the audit");
    r.off = !on;
    if r.off {
        return;
    }
    egui::Grid::new("api_session_refresh")
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Login operations");
            let id = ui.make_persistent_id("api_login_operations");
            let read = |text: &str| {
                let names = text.split(',').map(str::trim).filter(|n| !n.is_empty());
                Some(names.map(str::to_string).collect())
            };
            typed(
                ui,
                id,
                &mut r.operations,
                |n| n.join(", "),
                read,
                |ui, text| {
                    let edit = egui::TextEdit::singleline(text)
                        .hint_text("automatic: those whose script sets the token");
                    ui.add_sized([360.0, 20.0], edit)
                },
            );
            ui.end_row();
            ui.label("Expired when the status is");
            let id = ui.make_persistent_id("api_expired_status");
            let show = |codes: &Vec<u16>| {
                let codes: Vec<String> = codes.iter().map(u16::to_string).collect();
                codes.join(", ")
            };
            let read = |text: &str| {
                let codes = text.split(',').filter_map(|n| n.trim().parse().ok());
                Some(codes.collect::<Vec<u16>>())
            };
            typed(ui, id, &mut r.on_status, show, read, |ui, text| {
                let edit = egui::TextEdit::singleline(text).hint_text("401");
                ui.add_sized([160.0, 20.0], edit)
            });
            ui.end_row();
            ui.label("Also refresh every (seconds)");
            ui.add(egui::DragValue::new(&mut r.every_secs).range(0..=86_400));
            ui.end_row();
        });
    hint(
        ui,
        "A scanner request that carries a credential this scan issued gets the current one. A refused request (401 unless set here) runs the login operations again and is sent once more. A check that removed or forged the credential keeps its own. 0 seconds: refresh only when refused.",
    );
}

fn scripts(ui: &mut Ui, ws: &mut ApiWorkspace) {
    ui.label(
        RichText::new("Pre-request script")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    ui.add(
        egui::TextEdit::multiline(&mut ws.pre_request_script)
            .code_editor()
            .hint_text("pm.variables.set(\"ts\", Date.now());\npm.request.headers.add({key: \"X-Sig\", value: btoa(pm.environment.get(\"key\"))});")
            .desired_rows(5)
            .desired_width(520.0),
    );
    ui.label(
        RichText::new("Post-response script")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    ui.add(
        egui::TextEdit::multiline(&mut ws.post_response_script)
            .code_editor()
            .hint_text("// a login answering with a token:\nconst data = pm.response.json();\npm.environment.set(\"token\", data.access_token);")
            .desired_rows(5)
            .desired_width(520.0),
    );
    hint(
        ui,
        "JavaScript, run before and after every request, in definition order, before the request's own Postman scripts. Postman's pm API: pm.environment / variables / collectionVariables, pm.response, pm.request.headers, pm.test and pm.expect, with pm.crypto and CryptoJS hashes for signing. A script is stopped after 5 seconds. Each test's result (PASS, FAIL, NOT RUN) and each script error is written to the event log.",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn painted(v: &mut ApiWorkbenchView, def: &str) -> Vec<String> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 1600.0));
        let mut texts = Vec::new();
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| show(ui, v, def, ""));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    /// Every tab draws, and loading a Postman collection lists its
    /// operations and brings in its variables and auth.
    #[test]
    fn the_workbench_tabs_draw_and_a_collection_loads() {
        let dir = std::env::temp_dir().join(format!("wp-apiws-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let def = dir.join("c.json");
        std::fs::write(
            &def,
            r#"{"info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
              "variable": [{"key": "base", "value": "http://api.test"}],
              "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
              "item": [{"name": "list", "request": {"method": "GET", "url": "{{base}}/items"}},
                       {"name": "drop", "request": {"method": "DELETE", "url": "{{base}}/items/1"}}]}"#,
        )
        .unwrap();
        let def = def.to_string_lossy().into_owned();
        let mut v = ApiWorkbenchView::default();
        let none = painted(&mut v, &def);
        assert!(
            none.iter().any(|t| t.contains("Load operations to choose")),
            "{none:?}"
        );
        v.load(&def, "");
        assert_eq!(v.ops, ["GET list", "DELETE drop"]);
        assert_eq!(v.ws.variables[0].name, "base");
        assert_eq!(v.ws.auth.kind(), "bearer");
        v.ws.disabled.insert("DELETE drop".into());
        let ops = painted(&mut v, &def);
        assert!(ops.iter().any(|t| t == "1 of 2 selected"), "{ops:?}");
        assert!(ops.iter().any(|t| t == "GET list"), "{ops:?}");
        for (tab, want) in [
            (1, "Variable"),
            (2, "Token"),
            (3, "Bulk parameters"),
            (4, "Pre-request script"),
        ] {
            v.tab = tab;
            let texts = painted(&mut v, &def);
            assert!(texts.iter().any(|t| t == want), "tab {tab}: {texts:?}");
        }
        v.tab = 1;
        v.vars_bulk = Some(vars_to_bulk(&v.ws.variables));
        let bulk = painted(&mut v, &def);
        assert!(bulk.iter().any(|t| t == "Key-value edit"), "{bulk:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn variables_survive_a_bulk_edit_round_trip() {
        let vars = vec![
            ApiVar {
                name: "a".into(),
                value: "1=2".into(),
                enabled: true,
            },
            ApiVar {
                name: "b".into(),
                value: String::new(),
                enabled: false,
            },
        ];
        let text = vars_to_bulk(&vars);
        assert_eq!(text, "a=1=2\n// b=");
        assert_eq!(bulk_to_vars(&text), vars);
    }
}
