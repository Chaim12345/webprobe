//! The "JSON Web Token" view of the message editor: header and claims as
//! JSON, signing, checking a signature, one-step forgeries, a weak-secret
//! run and the project's keys. The token logic is in
//! `webprobe_core::jwt_editor`; this file is its state and its widgets.
//!
//! A pane offers the view only when its message holds a token. The tokens
//! are found once per message: a read-only pane keeps them with its other
//! caches, an editable one looks again only when its text changed.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::jwt_editor::{self as editor, Attack, Forged, Found, Signer};
use webprobe_core::jwt_keys::{self, JwtKey, JwtKeyStore, ProjectJwtKeys};
use webprobe_core::util::plurals;

use crate::theme;

/// The pane's view number for this tab (0 to 3 are Pretty to Render).
pub const VIEW: usize = 100;
/// The tab's name.
pub const LABEL: &str = "JSON Web Token";

const STORE: &str = "webprobe-jwt-keys";

/// Let the message panes reach the project's keys: they are given a `Ui`,
/// not the session.
pub fn publish(ctx: &egui::Context, shared: &webprobe_core::net::Shared) {
    let store = jwt_keys::store(shared);
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique(STORE), store));
}

/// The tokens of the message a pane shows. A token cut off by the preview
/// limit is left out.
pub fn tokens(shown: &[u8], clipped: bool) -> Vec<Found> {
    let mut found = editor::find(shown);
    if clipped {
        found.retain(|f| f.end < shown.len());
    }
    found
}

/// How the edited token is signed, as picked in the tab.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum How {
    #[default]
    Keep,
    Secret,
    Key,
    Unsigned,
}

impl How {
    const ALL: [(How, &'static str); 4] = [
        (How::Keep, "Keep the signature"),
        (How::Secret, "HMAC secret"),
        (How::Key, "Project key"),
        (How::Unsigned, "None algorithm"),
    ];
}

const ATTACKS: [&str; 5] = [
    "None algorithm",
    "Embedded JWK",
    "Algorithm confusion",
    "Key ID (kid) injection",
    "Zero ECDSA signature",
];

/// What the tester typed; it stays when the message or token changes.
#[derive(Clone, Default)]
struct Form {
    how: How,
    alg: String,
    secret: String,
    base64: bool,
    key_id: String,
    check: String,
    attack: usize,
    public: String,
    kid: String,
    wordlist: String,
    key_name: String,
    key_text: String,
    key_is_secret: bool,
    key_base64: bool,
    /// The key the remove question is about.
    remove: String,
}

/// What a weak-secret run ends with.
#[derive(Clone)]
enum Cracked {
    Secret(String),
    NotFound(usize),
    Failed(String),
}

type CrackSlot = Arc<Mutex<Option<Cracked>>>;

/// The token being edited.
#[derive(Clone)]
struct Draft {
    /// The token the texts came from.
    token: String,
    header: String,
    claims: String,
    note: String,
    /// The last token signed in a read-only pane.
    signed: Option<String>,
    forged: Vec<Forged>,
    running: Option<CrackSlot>,
}

impl Draft {
    fn of(found: &Found) -> Self {
        Draft {
            token: found.jwt.raw.clone(),
            header: editor::header_text(&found.jwt),
            claims: editor::claims_text(&found.jwt),
            note: String::new(),
            signed: None,
            forged: Vec::new(),
            running: None,
        }
    }
}

/// The tab's state in one message pane.
#[derive(Clone, Default)]
pub struct Pane {
    /// An editable pane's text the tokens were found in: (hash, length).
    seen: Option<(u64, usize)>,
    tokens: Arc<Vec<Found>>,
    pick: usize,
    draft: Option<Box<Draft>>,
    form: Box<Form>,
}

/// Never prints what was typed: secrets and keys.
impl std::fmt::Debug for Pane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pane")
            .field("tokens", &self.tokens.len())
            .finish_non_exhaustive()
    }
}

/// What a frame of the tab works with.
struct Frame<'a> {
    found: &'a Found,
    store: Option<&'a JwtKeyStore>,
    keys: &'a ProjectJwtKeys,
    /// The message can be written back.
    editable: bool,
    id: &'a str,
}

impl Pane {
    /// A read-only pane's tokens for this frame; whether there are any.
    pub fn show(&mut self, tokens: Arc<Vec<Found>>) -> bool {
        if !Arc::ptr_eq(&self.tokens, &tokens) {
            self.tokens = tokens;
            self.draft = None;
        }
        !self.tokens.is_empty()
    }

    /// An editable pane's text for this frame; whether it holds a token.
    pub fn scan(&mut self, text: &[u8]) -> bool {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut h);
        let seen = Some((h.finish(), text.len()));
        if self.seen != seen {
            self.seen = seen;
            let limit = SCAN_MAX_BYTES;
            let shown = &text[..text.len().min(limit)];
            self.tokens = Arc::new(tokens(shown, text.len() > limit));
        }
        self.has_tokens()
    }

    /// Whether the text looked at last holds a token.
    pub fn has_tokens(&self) -> bool {
        !self.tokens.is_empty()
    }

    /// The tab over a message that cannot be edited.
    pub fn read_only(&mut self, ui: &mut Ui, id: &str) {
        self.ui(ui, id, None);
    }

    /// The tab over an editable message: the new message when a token was
    /// written into it.
    pub fn editor(&mut self, ui: &mut Ui, id: &str, message: &[u8]) -> Option<Vec<u8>> {
        self.ui(ui, id, Some(message))
    }

    fn ui(&mut self, ui: &mut Ui, id: &str, message: Option<&[u8]>) -> Option<Vec<u8>> {
        let tokens = self.tokens.clone();
        self.pick = self.pick.min(tokens.len().saturating_sub(1));
        let found = tokens.get(self.pick)?;
        let store: Option<JwtKeyStore> = ui.ctx().data(|d| d.get_temp(egui::Id::unique(STORE)));
        let keys = store.as_ref().map(JwtKeyStore::keys).unwrap_or_default();
        let mut write = None;
        ui.push_id((id, "jwt"), |ui| {
            let width = (ui.clip_rect().width() - 28.0).max(200.0);
            ui.set_max_width(width);
            ui.horizontal(|ui| {
                let name = |f: &Found| format!("{} ({})", f.location.label(), f.jwt.alg());
                if tokens.len() > 1 {
                    egui::ComboBox::from_id_salt("token")
                        .selected_text(name(found))
                        .show_ui(ui, |ui| {
                            for (i, f) in tokens.iter().enumerate() {
                                ui.selectable_value(&mut self.pick, i, name(f));
                            }
                        });
                    ui.label(plurals(format!(
                        "{} token(s) in this message",
                        tokens.len()
                    )));
                } else {
                    ui.label(name(found));
                }
            });
            // A pick made just now shows on the next frame.
            let fresh = self.draft.as_ref().is_none_or(|d| d.token != found.jwt.raw);
            if fresh {
                self.draft = Some(Box::new(Draft::of(found)));
            }
            let Some(mut draft) = self.draft.take() else {
                return;
            };
            let frame = Frame {
                found,
                store: store.as_ref(),
                keys: &keys,
                editable: message.is_some(),
                id,
            };
            poll(&mut self.form, &mut draft);
            let mut token = None;
            token_text(ui, &frame, &mut draft, width);
            sign(ui, &frame, &mut self.form, &mut draft, &mut token);
            verify(ui, &frame, &mut self.form, &mut draft, width);
            attacks(ui, &frame, &mut self.form, &mut draft, &mut token, width);
            weak_secret(ui, &frame, &mut self.form, &mut draft, width);
            project_keys(ui, &frame, &mut self.form, &mut draft, width);
            if let (Some(token), Some(message)) = (token, message) {
                // An unchanged token is not rewritten.
                if token == found.jwt.raw {
                    draft.note = "The token is unchanged; the message was not rewritten.".into();
                } else {
                    write = Some(editor::replace(message, found, &token));
                    // Show what was written: signing may have set "alg".
                    if let Some(jwt) = editor::Jwt::parse(&token) {
                        draft.header = editor::header_text(&jwt);
                        draft.claims = editor::claims_text(&jwt);
                    }
                    draft.token = token;
                    draft.note = "Written into the message.".into();
                }
            }
            self.draft = Some(draft);
        });
        write
    }
}

/// Most bytes of an editable message searched for tokens.
pub const SCAN_MAX_BYTES: usize = 1 << 20;

/// A multiline JSON field with an accessible name.
fn json_field(ui: &mut Ui, name: &str, text: &mut String, width: f32, rows: usize) {
    ui.label(RichText::new(name).strong());
    let out = ui.add(
        egui::TextEdit::multiline(text)
            .id_salt(name)
            .code_editor()
            .desired_width(width)
            .desired_rows(rows),
    );
    out.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::MultilineTextInput, true, name)
    });
}

fn line_field(ui: &mut Ui, name: &str, text: &mut String, width: f32) {
    ui.horizontal(|ui| {
        ui.label(name);
        let out = ui.add(
            egui::TextEdit::singleline(text)
                .id_salt(name)
                .desired_width(width)
                .font(egui::TextStyle::Monospace),
        );
        out.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, name));
    });
}

fn token_text(ui: &mut Ui, frame: &Frame<'_>, draft: &mut Draft, width: f32) {
    json_field(ui, "Header", &mut draft.header, width, 4);
    json_field(ui, "Claims", &mut draft.claims, width, 7);
    ui.label(RichText::new("Signature (base64url)").strong());
    let signature = &frame.found.jwt.signature_b64;
    ui.add(
        egui::Label::new(
            RichText::new(if signature.is_empty() {
                "(none)"
            } else {
                signature.as_str()
            })
            .monospace()
            .color(theme::ink_dim()),
        )
        .wrap(),
    );
    if ui.button("Revert edits").clicked() {
        draft.header = editor::header_text(&frame.found.jwt);
        draft.claims = editor::claims_text(&frame.found.jwt);
        draft.note.clear();
    }
}

/// A list of the algorithms that fit, holding `alg` to one of them.
fn algorithm(ui: &mut Ui, alg: &mut String, fits: &[&str], own: &str) {
    if !fits.contains(&alg.as_str()) {
        *alg = if fits.contains(&own) {
            own.to_string()
        } else {
            fits.first().copied().unwrap_or_default().to_string()
        };
    }
    egui::ComboBox::from_id_salt("algorithm")
        .selected_text(alg.as_str())
        .show_ui(ui, |ui| {
            for &a in fits {
                ui.selectable_value(alg, a.to_string(), a);
            }
        });
}

/// The project keys that can sign, as a list to pick from.
fn key_picker(ui: &mut Ui, keys: &ProjectJwtKeys, picked: &mut String) {
    if keys.find(picked).is_none() {
        *picked = keys
            .keys
            .iter()
            .find(|k| k.private)
            .map(|k| k.id.clone())
            .unwrap_or_default();
    }
    let name = |k: &JwtKey| format!("{} ({})", k.name, k.kind);
    let shown = keys.find(picked).map_or_else(
        || "No key yet: add one under Project keys".to_string(),
        name,
    );
    egui::ComboBox::from_id_salt("key")
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for k in keys.keys.iter().filter(|k| k.private) {
                ui.selectable_value(picked, k.id.clone(), name(k));
            }
        });
}

fn build(frame: &Frame<'_>, draft: &Draft, signer: Signer<'_>) -> Result<String, String> {
    editor::rebuild(&frame.found.jwt, &draft.header, &draft.claims, signer)
        .map_err(|e| e.to_string())
}

/// The token signed as the form says.
fn signed(frame: &Frame<'_>, form: &Form, draft: &Draft) -> Result<String, String> {
    match form.how {
        How::Keep => build(frame, draft, Signer::Keep),
        How::Unsigned => build(frame, draft, Signer::Unsigned),
        How::Secret => {
            let secret =
                jwt_keys::secret_bytes(&form.secret, form.base64).map_err(|e| e.to_string())?;
            build(
                frame,
                draft,
                Signer::Secret {
                    alg: &form.alg,
                    secret: &secret,
                },
            )
        }
        How::Key => {
            let key = frame.keys.find(&form.key_id).ok_or("pick a project key")?;
            match key.secret() {
                Some(secret) => build(
                    frame,
                    draft,
                    Signer::Secret {
                        alg: &form.alg,
                        secret: &secret,
                    },
                ),
                None => {
                    let key = key.asymmetric().map_err(|e| e.to_string())?;
                    build(
                        frame,
                        draft,
                        Signer::Key {
                            alg: &form.alg,
                            key: &key,
                        },
                    )
                }
            }
        }
    }
}

fn sign(
    ui: &mut Ui,
    frame: &Frame<'_>,
    form: &mut Form,
    draft: &mut Draft,
    token: &mut Option<String>,
) {
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Sign").strong());
        for (how, label) in How::ALL {
            ui.radio_value(&mut form.how, how, label);
        }
    });
    let own = frame.found.jwt.alg();
    match form.how {
        How::Secret => {
            line_field(ui, "Secret", &mut form.secret, 260.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut form.base64, "Secret is base64");
                algorithm(ui, &mut form.alg, &["HS256", "HS384", "HS512"], &own);
            });
        }
        How::Key => {
            ui.horizontal(|ui| {
                key_picker(ui, frame.keys, &mut form.key_id);
                let fits = frame
                    .keys
                    .find(&form.key_id)
                    .map_or(&[][..], JwtKey::algorithms);
                algorithm(ui, &mut form.alg, fits, &own);
            });
        }
        How::Keep | How::Unsigned => {}
    }
    let label = if frame.editable {
        "Apply to message"
    } else {
        "Sign"
    };
    ui.horizontal(|ui| {
        if ui.button(label).clicked() {
            match signed(frame, form, draft) {
                Ok(new) if frame.editable => *token = Some(new),
                Ok(new) => {
                    draft.note = if new == frame.found.jwt.raw {
                        "The token is unchanged.".into()
                    } else {
                        "New token below.".into()
                    };
                    draft.signed = Some(new);
                }
                Err(e) => draft.note = e,
            }
        }
        if !frame.editable {
            ui.label(
                RichText::new("This view is read-only: copy the token, or send to Repeater.")
                    .color(theme::ink_faint()),
            );
        }
    });
    if !draft.note.is_empty() {
        ui.label(draft.note.as_str());
    }
    if let Some(new) = &draft.signed {
        ui.horizontal(|ui| {
            if ui.button("Copy token").clicked() {
                ui.ctx().copy_text(new.clone());
            }
            ui.add(egui::Label::new(RichText::new(new.as_str()).monospace()).truncate());
        });
    }
}

/// What a secret or key says about the token's signature.
fn verdict(result: Result<bool, editor::JwtError>) -> String {
    match result {
        Ok(true) => "The signature is valid.".into(),
        Ok(false) => "The signature does not match.".into(),
        Err(e) => e.to_string(),
    }
}

fn verify(ui: &mut Ui, frame: &Frame<'_>, form: &mut Form, draft: &mut Draft, width: f32) {
    ui.separator();
    ui.label(RichText::new("Verify").strong());
    line_field(
        ui,
        "Secret or public key",
        &mut form.check,
        (width - 160.0).max(120.0),
    );
    let t = &frame.found.jwt;
    ui.horizontal(|ui| {
        if ui.button("Verify signature").clicked() {
            let text = form.check.trim();
            let is_key = text.starts_with('{') || text.contains("-----BEGIN");
            draft.note = if is_key {
                match editor::parse_key(text) {
                    Ok(key) => verdict(editor::verify_key(t, &key)),
                    Err(e) => e.to_string(),
                }
            } else {
                verdict(editor::verify_secret(t, form.check.as_bytes()))
            };
        }
        if ui
            .add_enabled(
                frame.keys.find(&form.key_id).is_some(),
                egui::Button::new("Verify with project key"),
            )
            .clicked()
            && let Some(key) = frame.keys.find(&form.key_id)
        {
            draft.note = match key.secret() {
                Some(secret) => verdict(editor::verify_secret(t, &secret)),
                None => match key.asymmetric() {
                    Ok(key) => verdict(editor::verify_key(t, &key)),
                    Err(e) => e.to_string(),
                },
            };
        }
    });
}

fn run(frame: &Frame<'_>, attack: Attack<'_>) -> Result<Vec<Forged>, String> {
    editor::attack(&frame.found.jwt, attack).map_err(|e| e.to_string())
}

/// The chosen attack's tokens.
fn forge(frame: &Frame<'_>, form: &Form) -> Result<Vec<Forged>, String> {
    let project = frame.keys.find(&form.key_id);
    let own = project.filter(|k| !k.is_secret()).map(JwtKey::asymmetric);
    match form.attack {
        0 => run(frame, Attack::NoneAlgorithm),
        1 => {
            let key = own.and_then(Result::ok).filter(|k| k.is_private());
            run(frame, Attack::EmbeddedJwk { key: key.as_ref() })
        }
        2 => {
            let text = form.public.trim();
            let public = if text.is_empty() {
                own.ok_or("give the server's public key, or pick an RSA or EC project key")?
                    .map_err(|e| e.to_string())?
            } else {
                editor::parse_key(text).map_err(|e| e.to_string())?
            };
            run(
                frame,
                Attack::Confusion {
                    public: &public,
                    pem: (!text.is_empty()).then_some(form.public.as_str()),
                },
            )
        }
        3 => run(
            frame,
            Attack::Kid {
                kid: Some(form.kid.as_str()).filter(|k| !k.is_empty()),
                secret: form.secret.as_bytes(),
            },
        ),
        _ => run(frame, Attack::ZeroSignature),
    }
}

fn attacks(
    ui: &mut Ui,
    frame: &Frame<'_>,
    form: &mut Form,
    draft: &mut Draft,
    token: &mut Option<String>,
    width: f32,
) {
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Attack").strong());
        egui::ComboBox::from_id_salt("attack")
            .selected_text(ATTACKS[form.attack.min(ATTACKS.len() - 1)])
            .show_ui(ui, |ui| {
                for (i, name) in ATTACKS.iter().enumerate() {
                    ui.selectable_value(&mut form.attack, i, *name);
                }
            });
        if ui.button("Create").clicked() {
            match forge(frame, form) {
                Ok(forged) => {
                    draft.forged = forged;
                    draft.note.clear();
                }
                Err(e) => draft.note = e,
            }
        }
    });
    match form.attack {
        1 => {
            ui.label("Signs with the picked RSA or EC project key, else WebProbe's test key.");
        }
        2 => {
            ui.label("The server's public key (PEM or JWK); empty uses the picked project key.");
            json_field(ui, "Server public key", &mut form.public, width, 3);
        }
        3 => {
            line_field(ui, "kid", &mut form.kid, 260.0);
            line_field(ui, "Signed with secret", &mut form.secret, 200.0);
            ui.label("An empty kid gives the usual path and SQL forgeries.");
        }
        _ => {}
    }
    for forged in &draft.forged {
        ui.horizontal(|ui| {
            if frame.editable && ui.button("Use").clicked() {
                *token = Some(forged.token.clone());
            }
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(forged.token.clone());
            }
            ui.add(egui::Label::new(forged.label.as_str()).truncate());
        });
    }
}

/// Take the result of a finished weak-secret run.
fn poll(form: &mut Form, draft: &mut Draft) {
    let done = draft
        .running
        .as_ref()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take());
    let Some(done) = done else {
        return;
    };
    draft.running = None;
    draft.note = match done {
        Cracked::Secret(secret) => {
            let note = format!("The secret is \"{secret}\".");
            form.secret = secret;
            form.base64 = false;
            form.how = How::Secret;
            note
        }
        Cracked::NotFound(n) => plurals(format!("The secret is not among the {n} word(s).")),
        Cracked::Failed(e) => e,
    };
}

fn weak_secret(ui: &mut Ui, frame: &Frame<'_>, form: &mut Form, draft: &mut Draft, width: f32) {
    ui.separator();
    ui.label(RichText::new("Weak secret").strong());
    crate::file_chooser::path_field(
        ui,
        &format!("{}-jwt-words", frame.id),
        &mut form.wordlist,
        "word list file (empty: the built-in list)",
        width.min(460.0),
        crate::file_chooser::Mode::Open,
    );
    ui.horizontal(|ui| {
        let idle = draft.running.is_none();
        if ui
            .add_enabled(idle, egui::Button::new("Try word list"))
            .clicked()
        {
            let slot = CrackSlot::default();
            draft.running = Some(slot.clone());
            draft.note.clear();
            let jwt = frame.found.jwt.clone();
            let path = form.wordlist.trim().to_string();
            let ctx = ui.ctx().clone();
            webprobe_core::util::spawn_contained("jwt-weak-secret", move || {
                let path = (!path.is_empty()).then(|| std::path::PathBuf::from(path));
                let done = match editor::crack(&jwt, path.as_deref(), &|| {
                    // Nobody waits for it: stopped, or another token shown.
                    Arc::strong_count(&slot) == 1
                }) {
                    Ok(c) => c.secret.map_or(Cracked::NotFound(c.words), Cracked::Secret),
                    Err(e) => Cracked::Failed(e.to_string()),
                };
                *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(done);
                ctx.request_repaint();
            });
        }
        if !idle {
            ui.spinner();
            ui.label("Trying secrets...");
            if ui.button("Stop").clicked() {
                draft.running = None;
                draft.note = "Stopped.".into();
            }
        }
    });
}

fn project_keys(ui: &mut Ui, frame: &Frame<'_>, form: &mut Form, draft: &mut Draft, width: f32) {
    let Some(store) = frame.store else {
        return;
    };
    ui.separator();
    egui::CollapsingHeader::new("Project keys").show(ui, |ui| {
        let confirm = egui::Id::unique((frame.id, "jwt-remove-key"));
        for key in &frame.keys.keys {
            ui.horizontal(|ui| {
                let half = if key.private { "" } else { ", public only" };
                ui.label(format!("{} ({}{half})", key.name, key.kind));
                if ui.small_button("Remove").clicked() {
                    form.remove.clone_from(&key.id);
                    crate::confirm::open(ui.ctx(), confirm);
                }
            });
        }
        if crate::confirm::show(ui.ctx(), confirm, || {
            crate::confirm::Confirm::remove("Remove JWT key", 1, "key", "keys")
        }) {
            let _ = store.update(|k| Ok::<_, ()>(k.remove(&form.remove)));
        }
        line_field(ui, "Name", &mut form.key_name, 200.0);
        json_field(ui, "Key (PEM, JWK or secret)", &mut form.key_text, width, 3);
        ui.horizontal(|ui| {
            ui.checkbox(&mut form.key_is_secret, "HMAC secret");
            if form.key_is_secret {
                ui.checkbox(&mut form.key_base64, "base64");
            }
            if ui.button("Add key").clicked() {
                match store.update(|k| {
                    k.add(
                        &form.key_name,
                        &form.key_text,
                        form.key_is_secret,
                        form.key_base64,
                    )
                }) {
                    Ok(id) => {
                        form.key_id = id;
                        form.key_name.clear();
                        form.key_text.clear();
                        draft.note = "Key added to the project.".into();
                    }
                    Err(e) => draft.note = e.to_string(),
                }
            }
        });
        ui.label(
            RichText::new("Keys are saved in the project file and left out of reports.")
                .color(theme::ink_faint()),
        );
    });
}
