//! The fields of the Digest, AWS, HMAC and OAuth 2.0 auth kinds, and getting
//! an OAuth 2.0 token. The token request and the wait for the browser run on
//! a worker thread.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{
    self as engine, Auth, AwsSigV4, CancelToken, Grant, HmacAuth, OAuth2, OAuthError, SendAuth,
};
use webprobe_core::net;

use crate::theme;

use super::tabs::RequestTab;

/// How long the browser has to come back with a code.
const SIGN_IN_WAIT: Duration = Duration::from_secs(300);

/// The fetch in progress: where its result arrives, and how to stop it.
type Pending = (Receiver<Result<(), OAuthError>>, Arc<CancelToken>);

/// A token being fetched, and how the last try ended.
#[derive(Default)]
pub struct TokenState {
    pending: Option<Pending>,
    /// Whether it worked, and the words for it.
    said: Option<(bool, String)>,
}

impl Drop for TokenState {
    fn drop(&mut self) {
        if let Some((_, cancel)) = &self.pending {
            cancel.cancel();
        }
    }
}

impl TokenState {
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some((rx, _)) = &self.pending else { return };
        match rx.try_recv() {
            Ok(done) => {
                self.said = Some(match done {
                    Ok(()) => (true, "An access token is held for this session.".into()),
                    Err(e) => (false, e.to_string()),
                });
                self.pending = None;
            }
            Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
            Err(TryRecvError::Disconnected) => self.pending = None,
        }
    }
}

/// The kinds the picker offers beside the fixed-header ones, empty.
pub fn kinds() -> [Auth; 4] {
    [
        Auth::Digest {
            username: String::new(),
            password: String::new(),
        },
        Auth::AwsSigV4(Box::new(AwsSigV4 {
            region: "us-east-1".into(),
            service: "execute-api".into(),
            ..AwsSigV4::default()
        })),
        Auth::Hmac(Box::default()),
        Auth::OAuth2(Box::default()),
    ]
}

pub fn text_row(ui: &mut Ui, label: &str, text: &mut String, secret: bool) -> bool {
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

pub fn aws_fields(ui: &mut Ui, c: &mut AwsSigV4) -> bool {
    let mut changed = text_row(ui, "AccessKey", &mut c.access_key, true);
    changed |= text_row(ui, "SecretKey", &mut c.secret_key, true);
    changed |= text_row(ui, "Session Token", &mut c.session_token, true);
    changed |= text_row(ui, "AWS Region", &mut c.region, false);
    changed |= text_row(ui, "Service Name", &mut c.service, false);
    changed
}

pub fn hmac_fields(ui: &mut Ui, c: &mut HmacAuth) -> bool {
    let mut changed = text_row(ui, "Key", &mut c.key, true);
    ui.label("Algorithm");
    ui.horizontal(|ui| {
        for a in engine::HMAC_ALGORITHMS {
            changed |= ui
                .selectable_value(&mut c.algorithm, a.to_string(), a)
                .changed();
        }
    });
    ui.end_row();
    ui.label("Signed message").on_hover_text(
        "{method}, {path}, {query}, {host}, {timestamp}, {body} and {body_sha256} are replaced",
    );
    changed |= ui
        .add(
            egui::TextEdit::multiline(&mut c.message)
                .desired_rows(3)
                .desired_width(360.0),
        )
        .changed();
    ui.end_row();
    changed |= text_row(ui, "Header", &mut c.header, false);
    changed |= text_row(ui, "Prefix", &mut c.prefix, false);
    changed |= text_row(ui, "Timestamp header", &mut c.timestamp_header, false);
    ui.label("Encoding");
    ui.horizontal(|ui| {
        changed |= ui.selectable_value(&mut c.base64, false, "Hex").changed();
        changed |= ui.selectable_value(&mut c.base64, true, "Base64").changed();
    });
    ui.end_row();
    changed
}

pub fn oauth_fields(ui: &mut Ui, c: &mut OAuth2) -> bool {
    let mut changed = false;
    ui.label("Grant type");
    egui::ComboBox::from_id_salt("api_oauth_grant")
        .selected_text(c.grant.label())
        .width(220.0)
        .show_ui(ui, |ui| {
            for g in Grant::ALL {
                changed |= ui.selectable_value(&mut c.grant, g, g.label()).changed();
            }
        });
    ui.end_row();
    if c.grant == Grant::AuthorizationCode {
        changed |= text_row(ui, "Auth URL", &mut c.auth_url, false);
    }
    changed |= text_row(ui, "Access Token URL", &mut c.token_url, false);
    changed |= text_row(ui, "Client ID", &mut c.client_id, false);
    changed |= text_row(ui, "Client Secret", &mut c.client_secret, true);
    if c.grant == Grant::Password {
        changed |= text_row(ui, "Username", &mut c.username, false);
        changed |= text_row(ui, "Password", &mut c.password, true);
    }
    if c.grant == Grant::RefreshToken {
        changed |= text_row(ui, "Refresh token", &mut c.refresh_token, true);
    }
    changed |= text_row(ui, "Scope", &mut c.scope, false);
    ui.label("Client authentication");
    ui.horizontal(|ui| {
        changed |= ui
            .selectable_value(&mut c.client_in_body, false, "Basic Auth header")
            .changed();
        changed |= ui
            .selectable_value(&mut c.client_in_body, true, "In body")
            .changed();
    });
    ui.end_row();
    changed
}

/// "Get new access token" for a request whose auth in force is OAuth 2.0.
pub fn token_row(tab: &mut RequestTab, shared: &Arc<net::Shared>, ui: &mut Ui) {
    let oauth = match &tab.draft.auth {
        Auth::Inherit => &tab.context.inherited,
        own => own,
    };
    if !matches!(oauth.structured().as_ref(), Auth::OAuth2(_)) {
        return;
    }
    let mut start = false;
    ui.horizontal(|ui| {
        if let Some((_, cancel)) = &tab.token.pending {
            ui.label(RichText::new("Waiting for the token...").color(theme::ink_dim()));
            if ui.button("Cancel").clicked() {
                cancel.cancel();
            }
        } else {
            start = ui.button("Get new access token").clicked();
        }
    });
    if let Some((ok, words)) = &tab.token.said {
        let ink = if *ok { theme::good() } else { theme::bad() };
        ui.label(RichText::new(words.as_str()).color(ink));
    }
    if start {
        get_token(tab, shared, ui.ctx());
    }
}

fn get_token(tab: &mut RequestTab, shared: &Arc<net::Shared>, ctx: &egui::Context) {
    // Only the token is wanted: no file of the body is read.
    let prepared = match tab.prepare(&Default::default()) {
        Ok(p) => p,
        Err(e) => {
            tab.token.said = Some((false, e.to_string()));
            return;
        }
    };
    let Some(SendAuth::OAuth2(cfg)) = prepared.signing else {
        return;
    };
    let environment = prepared.environment;
    let cancel = Arc::new(CancelToken::new());
    let sign_in = if cfg.grant == Grant::AuthorizationCode {
        match engine::start_sign_in(&cfg, &environment) {
            Ok(s) => {
                ctx.open_url(egui::OpenUrl::new_tab(s.url.clone()));
                Some(s)
            }
            Err(e) => {
                tab.token.said = Some((false, e.to_string()));
                return;
            }
        }
    } else {
        None
    };
    let (tx, rx) = channel();
    tab.token.pending = Some((rx, cancel.clone()));
    tab.token.said = None;
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("api-oauth", move || {
        let allow = |p: &engine::Prepared| engine::scope_refusal(&shared, p);
        let done = match sign_in {
            Some(s) => s
                .wait(&cancel, SIGN_IN_WAIT)
                .and_then(|code| s.finish(&shared, &code, &allow)),
            None => engine::access_token(&shared, &cfg, &environment, true, &allow).map(|_| ()),
        };
        // Nobody listens once the tab is closed.
        let _ = tx.send(done);
        shared.wake();
    });
}
