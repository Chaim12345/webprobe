//! The "JSON Web Token" view of the message editor: header and claims as
//! JSON, signing, checking a signature, one-step forgeries, a weak-secret
//! run, decrypting and encrypting (JWE) and the stored keys. The token logic
//! is in `webprobe_core::jwt_editor`; this file is its state and its widgets.
//!
//! A pane offers the view only when its message holds a token. The tokens
//! are found once per message: a read-only pane keeps them with its other
//! caches, an editable one looks again only when its text changed.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::jwt_editor::{self as editor, Attack, Forged, Found, Signer};
use webprobe_core::jwt_keys::{self, Home, JwtKey, JwtKeyStore, Keys};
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
        (How::Key, "Stored key"),
        (How::Unsigned, "None algorithm"),
    ];
}

const ATTACKS: [&str; 7] = [
    "None algorithm",
    "Embedded JWK",
    "Algorithm confusion",
    "Key ID (kid) injection",
    "Zero ECDSA signature",
    "Empty key",
    "Key URL (jku, x5u)",
];

/// Where the key that decrypts or encrypts comes from.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum KeyFrom {
    #[default]
    Stored,
    Typed,
}

/// The key types the Keys section generates, with their names in the list.
const GENERATED: [(&str, &str); 6] = [
    ("EC P-256", "EC P-256"),
    ("EC P-384", "EC P-384"),
    ("EC P-521", "EC P-521"),
    ("Ed25519", "Ed25519"),
    ("RSA 2048", "RSA 2048"),
    (jwt_keys::SECRET, "HMAC secret (32 random bytes)"),
];

type GenerateSlot = Arc<Mutex<Option<Result<String, String>>>>;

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
    /// The attack's jku or x5u address, and which of the two.
    url: String,
    x5u: bool,
    /// Decrypting and encrypting: the key's source, the stored key, the
    /// typed secret, password or key, and the two algorithms of a new token.
    jwe_from: KeyFrom,
    jwe_key_id: String,
    jwe_secret: String,
    jwe_base64: bool,
    jwe_alg: String,
    jwe_enc: String,
    /// The password of the key to add, when it is an encrypted PEM block.
    key_password: String,
    /// The type of key to generate, and a generation under way.
    generate: String,
    generating: Option<GenerateSlot>,
    /// An encrypted key being opened beside the frame.
    adding: Option<Adding>,
}

/// An encrypted key that is being opened and added: where the result
/// comes, and what was in the fields when "Add key" was pressed.
#[derive(Clone)]
struct Adding {
    slot: GenerateSlot,
    name: String,
    text: String,
    password: String,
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
    /// An encrypted token's plaintext, once it was decrypted.
    plain: Option<String>,
    /// The plaintext is not text: it is shown, and not encrypted again.
    binary: bool,
}

impl Draft {
    fn of(found: &Found) -> Self {
        let (header, claims) = match &found.jwe {
            Some(jwe) => (editor::jwe_header_text(jwe), String::new()),
            None => (
                editor::header_text(&found.jwt),
                editor::claims_text(&found.jwt),
            ),
        };
        Draft {
            token: found.jwt.raw.clone(),
            header,
            claims,
            note: String::new(),
            signed: None,
            forged: Vec::new(),
            running: None,
            plain: None,
            binary: false,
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
    keys: &'a Keys,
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
        let keys = store.as_ref().map(JwtKeyStore::all).unwrap_or_default();
        let mut write = None;
        ui.push_id((id, "jwt"), |ui| {
            let width = (ui.clip_rect().width() - 28.0).max(200.0);
            ui.set_max_width(width);
            ui.horizontal(|ui| {
                let name = |f: &Found| format!("{} ({})", f.location.label(), f.algorithm());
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
            if found.jwe.is_some() {
                encrypted(ui, &frame, &mut self.form, &mut draft, &mut token, width);
            } else {
                token_text(ui, &frame, &mut draft, width);
                sign(ui, &frame, &mut self.form, &mut draft, &mut token);
                verify(ui, &frame, &mut self.form, &mut draft, width);
                attacks(ui, &frame, &mut self.form, &mut draft, &mut token, width);
                weak_secret(ui, &frame, &mut self.form, &mut draft, width);
                wrap(ui, &frame, &mut self.form, &mut draft, &mut token);
            }
            stored_keys(ui, &frame, &mut self.form, &mut draft, width);
            if let (Some(token), Some(message)) = (token, message) {
                // An unchanged token is not rewritten.
                if token == found.jwt.raw {
                    draft.note = "The token is unchanged; the message was not rewritten.".into();
                } else {
                    write = Some(editor::replace(message, found, &token));
                    // Show what was written: signing may have set "alg", and
                    // encrypting the members its algorithm needs.
                    if let Some(jwe) = editor::Jwe::parse(&token) {
                        draft.header = editor::jwe_header_text(&jwe);
                        draft.claims.clear();
                    } else if let Some(jwt) = editor::Jwt::parse(&token) {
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

/// The stored keys as a list to pick from: those that can sign, or with
/// `public` the public keys too (they encrypt). `salt` tells two lists apart.
fn key_picker(ui: &mut Ui, keys: &Keys, picked: &mut String, public: bool, salt: &str) {
    let fits = |k: &JwtKey| public || k.private;
    if keys.find(picked).is_none_or(|k| !fits(k)) {
        *picked = keys
            .iter()
            .find(|(_, k)| fits(k))
            .map(|(_, k)| k.id.clone())
            .unwrap_or_default();
    }
    let name = |k: &JwtKey| format!("{} ({})", k.name, k.kind);
    let shown = keys
        .find(picked)
        .map_or_else(|| "No key yet: add one under Keys".to_string(), name);
    egui::ComboBox::from_id_salt(salt)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for (_, k) in keys.iter().filter(|(_, k)| fits(k)) {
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
            let key = frame.keys.find(&form.key_id).ok_or("pick a stored key")?;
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
                key_picker(ui, frame.keys, &mut form.key_id, false, "key");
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
                egui::Button::new("Verify with stored key"),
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
                own.ok_or("give the server's public key, or pick an RSA or EC stored key")?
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
        4 => run(frame, Attack::ZeroSignature),
        5 => run(frame, Attack::EmptyKey),
        _ => {
            let url = form.url.trim();
            if url.is_empty() {
                return Err("give the URL the server is sent to".into());
            }
            let key = own.and_then(Result::ok).filter(|k| k.is_private());
            run(
                frame,
                Attack::KeyUrl {
                    header: if form.x5u { "x5u" } else { "jku" },
                    url,
                    key: key.as_ref(),
                },
            )
        }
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
            ui.label("Signs with the picked RSA or EC stored key, else WebProbe's test key.");
        }
        2 => {
            ui.label("The server's public key (PEM or JWK); empty uses the picked stored key.");
            json_field(ui, "Server public key", &mut form.public, width, 3);
        }
        3 => {
            line_field(ui, "kid", &mut form.kid, 260.0);
            line_field(ui, "Signed with secret", &mut form.secret, 200.0);
            ui.label("An empty kid gives the usual path and SQL forgeries.");
        }
        5 => {
            ui.label(
                "Signs with a key of no bytes, for a server that looks a key up and finds none.",
            );
        }
        6 => {
            line_field(ui, "URL", &mut form.url, (width - 80.0).clamp(120.0, 460.0));
            ui.horizontal(|ui| {
                ui.radio_value(&mut form.x5u, false, "jku");
                ui.radio_value(&mut form.x5u, true, "x5u");
            });
            ui.label(
                "With an RSA or EC stored key picked under Sign, the token is signed with it; \
                 serve the key set at the URL. Without one the signature is kept: watch whether \
                 the server fetches the URL (a Collaborator address).",
            );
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
            if let Some(serve) = &forged.serve
                && ui.button("Copy key set").clicked()
            {
                ui.ctx().copy_text(serve.clone());
            }
            ui.add(egui::Label::new(forged.label.as_str()).truncate());
        });
    }
}

/// Take the result of an encrypted key that was being opened: what to tell
/// the user, when it is done. The password is not kept once it was used;
/// what the user typed since "Add key" was pressed stays.
fn take_added(form: &mut Form) -> Option<String> {
    let was = form.adding.clone()?;
    let done = was
        .slot
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()?;
    form.adding = None;
    if form.key_password == was.password {
        form.key_password.clear();
    }
    Some(match done {
        Ok(id) => {
            form.key_id.clone_from(&id);
            form.jwe_key_id = id;
            if form.key_name == was.name {
                form.key_name.clear();
            }
            if form.key_text == was.text {
                form.key_text.clear();
            }
            "Key added to your keys.".into()
        }
        Err(e) => e,
    })
}

/// Take the result of a finished weak-secret run or key generation.
fn poll(form: &mut Form, draft: &mut Draft) {
    let made = form
        .generating
        .as_ref()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take());
    if let Some(note) = take_added(form) {
        draft.note = note;
    }
    if let Some(made) = made {
        form.generating = None;
        draft.note = match made {
            Ok(id) => {
                form.key_id.clone_from(&id);
                form.jwe_key_id = id;
                form.key_name.clear();
                "Key generated and added to your keys.".into()
            }
            Err(e) => e,
        };
    }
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

/// What decrypts or encrypts, as the form gives it.
enum Held {
    Secret(Vec<u8>),
    Key(editor::Key),
}

impl Held {
    fn of(frame: &Frame<'_>, form: &Form) -> Result<Held, String> {
        match form.jwe_from {
            KeyFrom::Stored => {
                let key = frame
                    .keys
                    .find(&form.jwe_key_id)
                    .ok_or("pick a stored key, or add one under Keys")?;
                match key.secret() {
                    Some(secret) => Ok(Held::Secret(secret)),
                    None => key.asymmetric().map(Held::Key).map_err(|e| e.to_string()),
                }
            }
            KeyFrom::Typed => {
                let text = form.jwe_secret.trim();
                if text.starts_with('{') || text.contains("-----BEGIN") {
                    editor::parse_key(text)
                        .map(Held::Key)
                        .map_err(|e| e.to_string())
                } else {
                    jwt_keys::secret_bytes(&form.jwe_secret, form.jwe_base64)
                        .map(Held::Secret)
                        .map_err(|e| e.to_string())
                }
            }
        }
    }

    fn with(&self) -> editor::With<'_> {
        match self {
            Held::Secret(s) => editor::With::Secret(s),
            Held::Key(k) => editor::With::Key(k),
        }
    }
}

/// The widgets that say which key decrypts or encrypts.
fn key_source(ui: &mut Ui, frame: &Frame<'_>, form: &mut Form, width: f32) {
    ui.horizontal_wrapped(|ui| {
        ui.label("Key");
        ui.radio_value(&mut form.jwe_from, KeyFrom::Stored, "Stored key");
        ui.radio_value(
            &mut form.jwe_from,
            KeyFrom::Typed,
            "Shared key, password or key text",
        );
    });
    match form.jwe_from {
        KeyFrom::Stored => {
            key_picker(ui, frame.keys, &mut form.jwe_key_id, true, "jwe-key");
        }
        KeyFrom::Typed => {
            line_field(
                ui,
                "Shared key, password, PEM or JWK",
                &mut form.jwe_secret,
                (width - 260.0).max(120.0),
            );
            ui.checkbox(&mut form.jwe_base64, "Shared key is base64");
        }
    }
}

/// A token made in a pane that cannot be written to, with a way to copy it.
fn made_token(ui: &mut Ui, draft: &Draft) {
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

/// Hand a new token to the message, or keep it to copy.
fn deliver(frame: &Frame<'_>, draft: &mut Draft, token: &mut Option<String>, new: String) {
    if frame.editable {
        *token = Some(new);
    } else {
        draft.note = "New token below.".into();
        draft.signed = Some(new);
    }
}

/// The view of an encrypted token: its header, decrypting, and encrypting
/// the edited plaintext again.
fn encrypted(
    ui: &mut Ui,
    frame: &Frame<'_>,
    form: &mut Form,
    draft: &mut Draft,
    token: &mut Option<String>,
    width: f32,
) {
    let Some(jwe) = &frame.found.jwe else {
        return;
    };
    json_field(ui, "Header", &mut draft.header, width, 4);
    let bytes = |b64: &str| b64.len() * 3 / 4;
    ui.label(
        RichText::new(plurals(format!(
            "Encrypted: key {} byte(s), IV {} byte(s), ciphertext {} byte(s), tag {} byte(s).",
            bytes(&jwe.key_b64),
            bytes(&jwe.iv_b64),
            bytes(&jwe.ciphertext_b64),
            bytes(&jwe.tag_b64)
        )))
        .color(theme::ink_dim()),
    );
    ui.separator();
    ui.label(RichText::new("Decryption").strong());
    key_source(ui, frame, form, width);
    ui.label(
        RichText::new(format!(
            "{} takes {}.",
            jwe.alg(),
            editor::jwe::needs(&jwe.alg())
        ))
        .color(theme::ink_faint()),
    );
    if ui.button("Decrypt").clicked() {
        let plain = Held::of(frame, form)
            .and_then(|held| editor::decrypt(jwe, held.with()).map_err(|e| e.to_string()));
        match plain {
            Ok(plain) => {
                draft.binary = std::str::from_utf8(&plain).is_err();
                draft.plain = Some(String::from_utf8_lossy(&plain).into_owned());
                draft.note = "Decrypted.".into();
            }
            Err(e) => draft.note = e,
        }
    }
    if let Some(mut plain) = draft.plain.take() {
        json_field(ui, "Plaintext", &mut plain, width, 7);
        if draft.binary {
            ui.label("The plaintext is not text. It is shown with replacement characters and cannot be encrypted again from here.");
        } else if editor::Jwt::parse(plain.trim()).is_some() {
            ui.label("The plaintext is a signed token. Copy it into a request to edit and sign it, then paste it back here.");
        }
        ui.horizontal(|ui| {
            if ui.button("Copy plaintext").clicked() {
                ui.ctx().copy_text(plain.clone());
            }
            if ui.button("Revert header").clicked() {
                draft.header = editor::jwe_header_text(jwe);
            }
        });
        ui.separator();
        ui.label(RichText::new("Encryption").strong());
        ui.label(
            RichText::new("Encrypts the plaintext under the header above with the key picked. \"alg\" and \"enc\" in the header choose the algorithms.")
                .color(theme::ink_faint()),
        );
        let label = if frame.editable {
            "Encrypt and apply to message"
        } else {
            "Encrypt"
        };
        if ui
            .add_enabled(!draft.binary, egui::Button::new(label))
            .clicked()
        {
            let made = Held::of(frame, form).and_then(|held| {
                editor::encrypt(&draft.header, plain.as_bytes(), held.with())
                    .map_err(|e| e.to_string())
            });
            match made {
                Ok(new) => deliver(frame, draft, token, new),
                Err(e) => draft.note = e,
            }
        }
        draft.plain = Some(plain);
    }
    made_token(ui, draft);
}

/// A list of names holding `picked` to one of them.
fn pick_one(ui: &mut Ui, salt: &str, picked: &mut String, names: &[&str], first: &str) {
    if !names.contains(&picked.as_str()) {
        *picked = if names.contains(&first) {
            first.to_string()
        } else {
            names.first().copied().unwrap_or_default().to_string()
        };
    }
    egui::ComboBox::from_id_salt(salt)
        .selected_text(picked.as_str())
        .show_ui(ui, |ui| {
            for &name in names {
                ui.selectable_value(picked, name.to_string(), name);
            }
        });
}

/// Wrap the signed token in an encrypted one (a nested token).
fn wrap(
    ui: &mut Ui,
    frame: &Frame<'_>,
    form: &mut Form,
    draft: &mut Draft,
    token: &mut Option<String>,
) {
    ui.separator();
    egui::CollapsingHeader::new("Encrypt (JWE)").show(ui, |ui| {
        ui.label("Puts the token, signed as chosen under Sign, inside an encrypted token.");
        key_source(ui, frame, form, 520.0);
        let stored = frame
            .keys
            .find(&form.jwe_key_id)
            .filter(|_| form.jwe_from == KeyFrom::Stored)
            .map(JwtKey::encryption_algorithms);
        let fits = stored.as_deref().unwrap_or(editor::jwe::KEY_ALGORITHMS);
        ui.horizontal(|ui| {
            pick_one(ui, "jwe-alg", &mut form.jwe_alg, fits, "");
            pick_one(
                ui,
                "jwe-enc",
                &mut form.jwe_enc,
                editor::jwe::CONTENT_ALGORITHMS,
                "A256GCM",
            );
        });
        ui.label(
            RichText::new(format!(
                "{} takes {}.",
                form.jwe_alg,
                editor::jwe::needs(&form.jwe_alg)
            ))
            .color(theme::ink_faint()),
        );
        let label = if frame.editable {
            "Encrypt and apply to message"
        } else {
            "Encrypt"
        };
        if ui.button(label).clicked() {
            let made = signed(frame, form, draft).and_then(|inner| {
                let held = Held::of(frame, form)?;
                let header = editor::jwe_header(None, &form.jwe_alg, &form.jwe_enc, true);
                let new = editor::encrypt(&header, inner.as_bytes(), held.with())
                    .map_err(|e| e.to_string())?;
                Ok((inner, new))
            });
            match made {
                Ok((inner, new)) => {
                    draft.plain = Some(inner);
                    draft.binary = false;
                    deliver(frame, draft, token, new);
                }
                Err(e) => draft.note = e,
            }
        }
    });
}

fn stored_keys(ui: &mut Ui, frame: &Frame<'_>, form: &mut Form, draft: &mut Draft, width: f32) {
    let Some(store) = frame.store else {
        return;
    };
    ui.separator();
    egui::CollapsingHeader::new("Keys").show(ui, |ui| {
        if let Some(problem) = store.user_problem() {
            ui.colored_label(theme::warn(), problem);
        }
        let confirm = egui::Id::unique((frame.id, "jwt-remove-key"));
        for (home, key) in frame.keys.iter() {
            ui.horizontal(|ui| {
                let half = if key.private { "" } else { ", public only" };
                let place = match home {
                    Home::User => "",
                    Home::Project => ", in the project file",
                };
                ui.label(format!("{} ({}{half}{place})", key.name, key.kind));
                if home == Home::Project && ui.small_button("Move to my keys").clicked() {
                    draft.note = match store.move_to_user(&key.id) {
                        Ok(()) => "Key moved out of the project file into your keys.".into(),
                        Err(e) => e.to_string(),
                    };
                }
                if ui.small_button("Remove").clicked() {
                    form.remove.clone_from(&key.id);
                    crate::confirm::open(ui.ctx(), confirm);
                }
            });
        }
        if crate::confirm::show(ui.ctx(), confirm, || {
            crate::confirm::Confirm::remove("Remove JWT key", 1, "key", "keys")
        }) && let Err(e) = store.remove(&form.remove)
        {
            draft.note = e.to_string();
        }
        line_field(ui, "Name", &mut form.key_name, 200.0);
        json_field(ui, "Key (PEM, JWK or secret)", &mut form.key_text, width, 3);
        // An encrypted PEM file is opened with its password and kept as the
        // plain key, in the user's own store.
        let encrypted = !form.key_is_secret && editor::is_encrypted(&form.key_text);
        if encrypted {
            ui.horizontal(|ui| {
                ui.label("Password of the key");
                ui.add(
                    egui::TextEdit::singleline(&mut form.key_password)
                        .password(true)
                        .desired_width(200.0),
                )
                .on_hover_text(
                    "The key is encrypted. It is opened with this password and kept \
                     decrypted in your key store, a file only you can read",
                );
            });
        }
        ui.horizontal(|ui| {
            ui.checkbox(&mut form.key_is_secret, "Secret, shared key or password");
            if form.key_is_secret {
                ui.checkbox(&mut form.key_base64, "base64");
            }
            let opening = form.adding.is_some();
            let add = ui.add_enabled(!opening, egui::Button::new("Add key"));
            if opening {
                ui.spinner();
            }
            if add.clicked() && encrypted {
                // The file says how much work its password takes, up to
                // some ten seconds: not on the frame.
                let adding = Adding {
                    slot: GenerateSlot::default(),
                    name: form.key_name.clone(),
                    text: form.key_text.clone(),
                    password: form.key_password.clone(),
                };
                form.adding = Some(adding.clone());
                let (store, ctx) = (store.clone(), ui.ctx().clone());
                webprobe_core::util::spawn_contained("jwt-open-key", move || {
                    let added = store
                        .add_key(&adding.name, &adding.text, Some(&adding.password))
                        .map_err(|e| e.to_string());
                    *adding.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(added);
                    ctx.request_repaint();
                });
            } else if add.clicked() {
                let added = store.add(
                    &form.key_name,
                    &form.key_text,
                    form.key_is_secret,
                    form.key_base64,
                );
                match added {
                    Ok(id) => {
                        form.key_id.clone_from(&id);
                        form.jwe_key_id = id;
                        form.key_name.clear();
                        form.key_text.clear();
                        draft.note = "Key added to your keys.".into();
                    }
                    Err(e) => draft.note = e.to_string(),
                }
            }
        });
        ui.horizontal(|ui| {
            let shown = |kind: &str| {
                GENERATED
                    .iter()
                    .find(|(k, _)| *k == kind)
                    .map_or(GENERATED[0], |g| *g)
            };
            if form.generate.is_empty() {
                form.generate = GENERATED[0].0.to_string();
            }
            egui::ComboBox::from_id_salt("generate")
                .selected_text(shown(&form.generate).1)
                .show_ui(ui, |ui| {
                    for (kind, label) in GENERATED {
                        ui.selectable_value(&mut form.generate, kind.to_string(), label);
                    }
                });
            let idle = form.generating.is_none();
            if ui
                .add_enabled(idle, egui::Button::new("Generate key"))
                .clicked()
            {
                // An RSA key takes a moment: not on the frame.
                let slot = GenerateSlot::default();
                form.generating = Some(slot.clone());
                let (store, ctx) = (store.clone(), ui.ctx().clone());
                let (name, kind) = (form.key_name.clone(), form.generate.clone());
                webprobe_core::util::spawn_contained("jwt-generate-key", move || {
                    let made = store.generate(&name, &kind).map_err(|e| e.to_string());
                    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(made);
                    ctx.request_repaint();
                });
            }
            if !idle {
                ui.spinner();
            }
            ui.label("under the name above");
        });
        let kept = match store.user_file() {
            Some(file) => format!(
                "Your keys are kept in {}, which only you can read. No project file or report holds them.",
                file.display()
            ),
            None => "Your keys are kept for this session only: there is no settings folder.".into(),
        };
        ui.label(RichText::new(kept).color(theme::ink_faint()));
        if !frame.keys.project.is_empty() {
            ui.label(
                RichText::new("A key \"in the project file\" came with this project and is saved in it, not encrypted. Move it to your keys to take it out of the file.")
                    .color(theme::ink_faint()),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adding(form: &mut Form, done: Option<Result<String, String>>) {
        let was = Adding {
            slot: GenerateSlot::default(),
            name: "mine".into(),
            text: "-----BEGIN ENCRYPTED PRIVATE KEY-----".into(),
            password: "pw".into(),
        };
        *was.slot.lock().unwrap() = done;
        form.key_name.clone_from(&was.name);
        form.key_text.clone_from(&was.text);
        form.key_password.clone_from(&was.password);
        form.adding = Some(was);
    }

    /// #1752: an encrypted key is opened beside the frame. When it is done
    /// the password goes, and the fields are cleared only if they still
    /// hold what was submitted.
    #[test]
    fn an_opened_key_clears_the_fields_it_was_made_from_and_no_others() {
        let mut form = Form::default();
        adding(&mut form, None);
        assert!(take_added(&mut form).is_none(), "still opening");
        assert!(form.adding.is_some() && form.key_password == "pw");

        adding(&mut form, Some(Ok("jwt-1".into())));
        assert_eq!(take_added(&mut form).unwrap(), "Key added to your keys.");
        assert!(form.adding.is_none());
        assert_eq!(form.key_id, "jwt-1");
        assert!(form.key_name.is_empty() && form.key_text.is_empty());
        assert!(form.key_password.is_empty());

        // The user went on typing while the key was opened.
        adding(&mut form, Some(Ok("jwt-2".into())));
        form.key_name = "next".into();
        form.key_text = "another key".into();
        form.key_password = "its password".into();
        assert!(take_added(&mut form).is_some());
        assert_eq!(form.key_name, "next");
        assert_eq!(form.key_text, "another key");
        assert_eq!(form.key_password, "its password");

        // A wrong password: said, the password gone, the key text kept.
        adding(
            &mut form,
            Some(Err("the password does not open the key".into())),
        );
        let said = take_added(&mut form).unwrap();
        assert!(said.contains("does not open"), "{said}");
        assert!(form.key_password.is_empty());
        assert_eq!(form.key_name, "mine");
        assert!(form.key_text.starts_with("-----BEGIN"));
    }
}
