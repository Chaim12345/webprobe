//! The request tabs: what each open request holds, and the strip that
//! switches between them.

use std::collections::{BTreeMap, BTreeSet};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{
    self as engine, ApiClientError, Auth, Body, Prepared, ProjectApiClient, SavedRequest,
    SessionVars,
};
use webprobe_core::api_workbench::{Vars, resolve};

use crate::theme;

use super::ApiView;
use super::auth::TokenState;
use super::graphql::SchemaState;
use super::response::SendState;
use super::stream::StreamState;

/// What a request gets from where it is saved, derived once per change.
#[derive(Default)]
pub struct Context {
    pub vars: Vars,
    /// For each variable: the value as shown (secrets masked) and where it
    /// comes from.
    pub sources: BTreeMap<String, (String, String)>,
    /// The auth of the folder or collection above, and its name.
    pub inherited: Auth,
    pub inherited_from: String,
    /// "Collection / folder / folder".
    pub path: String,
    /// The active environment's id, and the names of the secret variables in
    /// force.
    pub environment: String,
    pub secret_names: Vec<String>,
    /// The collection or a folder above has a script.
    pub inherited_scripts: bool,
}

fn has_script(pre: &str, post: &str) -> bool {
    !pre.trim().is_empty() || !post.trim().is_empty()
}

/// `session` is what scripts set for this collection with no environment.
fn context(
    section: &ProjectApiClient,
    session: &SessionVars,
    collection: &str,
    id: &str,
) -> Option<Context> {
    let c = section.collections.iter().find(|c| c.id == collection)?;
    let mut above = Vec::new();
    engine::find_request(&c.items, id, &mut above)?;
    let env = engine::active_environment(section);
    let mut sources = BTreeMap::new();
    for v in c.variables.iter().filter(|v| v.enabled) {
        let from = format!("collection {}", c.name);
        sources.insert(v.name.clone(), (v.value.clone(), from));
    }
    for v in env
        .into_iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.enabled)
    {
        let from = format!("environment {}", env.map_or("", |e| e.name.as_str()));
        let shown = if v.secret {
            "********".to_string()
        } else {
            v.value.clone()
        };
        sources.insert(v.name.clone(), (shown, from));
    }
    let mut vars = engine::variables(c, env);
    let mut secret_names: Vec<String> = env
        .into_iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.secret)
        .map(|v| v.name.clone())
        .collect();
    if env.is_none() {
        engine::overlay_session(&mut vars, session);
        for (name, var) in session {
            let Some(var) = var else {
                sources.remove(name);
                continue;
            };
            let shown = if var.secret {
                secret_names.push(name.clone());
                "********".to_string()
            } else {
                var.value.clone()
            };
            sources.insert(name.clone(), (shown, "scripts of this session".to_string()));
        }
    }
    let inherited_scripts = has_script(&c.pre_request_script, &c.post_response_script)
        || above
            .iter()
            .any(|f| has_script(&f.pre_request_script, &f.post_response_script));
    let inherited_from = above
        .iter()
        .rev()
        .find(|f| f.auth != Auth::Inherit)
        .map_or_else(|| c.name.clone(), |f| f.name.clone());
    let mut path = c.name.clone();
    for f in &above {
        path.push_str(" / ");
        path.push_str(&f.name);
    }
    Some(Context {
        vars,
        sources,
        inherited: engine::inherited_auth(c, &above).clone(),
        inherited_from,
        path,
        environment: env.map(|e| e.id.clone()).unwrap_or_default(),
        secret_names,
        inherited_scripts,
    })
}

/// The Raw view's text, and the request it was made from: every edit is
/// compared with that one, so half-typed states leave nothing behind.
pub struct RawEdit {
    pub base: SavedRequest,
    pub text: String,
    /// The bytes are not text: shown, not editable.
    pub read_only: bool,
}

/// One open request.
#[derive(Default)]
pub struct RequestTab {
    pub collection: String,
    pub id: String,
    /// The request as edited here.
    pub draft: SavedRequest,
    /// The request as the collection holds it.
    saved: SavedRequest,
    pub dirty: bool,
    /// The collection no longer has it: it cannot be saved back.
    pub orphan: bool,
    pub context: Context,
    /// Params, Auth, Headers, Body, Raw, (Messages,) Scripts.
    pub sub: usize,
    /// The user switched "Run scripts on Send" off.
    pub skip_scripts: bool,
    /// The URL field's text: the URL with its query.
    pub url: String,
    pub params_bulk: Option<String>,
    pub headers_bulk: Option<String>,
    pub raw: Option<RawEdit>,
    pub raw_error: Option<String>,
    /// What the other body modes held, so switching back loses nothing.
    pub body_stash: Vec<Body>,
    pub send: SendState,
    pub stream: StreamState,
    pub token: TokenState,
    pub schema: SchemaState,
}

impl RequestTab {
    pub fn new(
        section: &ProjectApiClient,
        session: &SessionVars,
        collection: &str,
        id: &str,
    ) -> Option<RequestTab> {
        let c = section.collections.iter().find(|c| c.id == collection)?;
        let r = engine::find_request(&c.items, id, &mut Vec::new())?.clone();
        Some(RequestTab {
            collection: collection.to_string(),
            id: id.to_string(),
            url: engine::full_url(&r),
            saved: r.clone(),
            draft: r,
            context: context(section, session, collection, id)?,
            ..RequestTab::default()
        })
    }

    /// The unsaved changes of a request, as a project keeps them.
    pub fn unsaved(&self) -> Option<engine::Draft> {
        (self.dirty && !self.orphan).then(|| engine::Draft {
            collection: self.collection.clone(),
            request: self.draft.clone(),
        })
    }

    /// The tab of a request with the unsaved changes `draft`. `None` when
    /// the request is gone or says the same.
    pub fn with_draft(
        section: &ProjectApiClient,
        session: &SessionVars,
        draft: &engine::Draft,
    ) -> Option<RequestTab> {
        let mut tab = RequestTab::new(section, session, &draft.collection, &draft.request.id)?;
        tab.draft = draft.request.clone();
        tab.url = engine::full_url(&tab.draft);
        tab.edited();
        tab.dirty.then_some(tab)
    }

    /// Take over what changed in the collection. False: close the tab (its
    /// request is gone and nothing typed here would be lost).
    pub fn refresh(&mut self, section: &ProjectApiClient, session: &SessionVars) -> bool {
        let found = section
            .collections
            .iter()
            .find(|c| c.id == self.collection)
            .and_then(|c| engine::find_request(&c.items, &self.id, &mut Vec::new()));
        let Some(stored) = found else {
            self.orphan = true;
            return self.dirty;
        };
        self.orphan = false;
        if !self.dirty && self.draft != *stored {
            self.draft = stored.clone();
            self.url = engine::full_url(&self.draft);
            self.params_bulk = None;
            self.headers_bulk = None;
        }
        // A rename in the tree is not an edit of the request.
        self.draft.name.clone_from(&stored.name);
        if self.saved != *stored {
            self.saved = stored.clone();
        }
        self.dirty = self.draft != self.saved;
        if let Some(context) = context(section, session, &self.collection, &self.id) {
            self.context = context;
        }
        // Variables may have changed: the Raw view is made again.
        self.raw = None;
        self.raw_error = None;
        true
    }

    /// The request, its collection or a folder above has a script.
    pub fn has_scripts(&self) -> bool {
        let r = &self.draft;
        self.context.inherited_scripts || has_script(&r.pre_request_script, &r.post_response_script)
    }

    /// Send runs them.
    pub fn runs_scripts(&self) -> bool {
        !self.skip_scripts && self.has_scripts()
    }

    /// After an edit of the draft in a structured field.
    pub fn edited(&mut self) {
        self.dirty = self.draft != self.saved;
        self.raw = None;
        self.raw_error = None;
    }

    /// The Raw view's text, made from the draft unless it is there already.
    pub fn raw_edit(&mut self, allowed: &BTreeSet<String>) {
        // Made once, and once tried: a failure is not retried every frame.
        if self.raw.is_some() || self.raw_error.is_some() {
            return;
        }
        let read = super::response::reader(allowed);
        match engine::raw_template(&self.draft, &self.context.vars, &read) {
            Ok(bytes) => {
                self.raw = Some(RawEdit {
                    base: self.draft.clone(),
                    read_only: std::str::from_utf8(&bytes).is_err(),
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                });
            }
            Err(e) => self.raw_error = Some(e.to_string()),
        }
    }

    /// After typing in the Raw view.
    pub fn raw_typed(&mut self, allowed: &BTreeSet<String>) {
        let Some(edit) = &self.raw else { return };
        let read = super::response::reader(allowed);
        self.draft = engine::apply_raw_edit(&edit.base, &self.context.vars, &read, &edit.text);
        self.url = engine::full_url(&self.draft);
        self.params_bulk = None;
        self.headers_bulk = None;
        self.dirty = self.draft != self.saved;
    }

    /// The bytes and target a Send of this tab uses.
    pub fn prepare(&self, allowed: &BTreeSet<String>) -> Result<Prepared, ApiClientError> {
        let read = super::response::reader(allowed);
        let mut prepared = engine::prepare(
            &self.draft,
            &self.context.inherited,
            &self.context.vars,
            &read,
        )?;
        prepared.environment.clone_from(&self.context.environment);
        Ok(prepared)
    }

    /// [`RequestTab::prepare`] with secret variables left as `{{name}}` and
    /// the secrets typed into the auth hidden, for code that is shown.
    pub fn prepare_masked(&self, allowed: &BTreeSet<String>) -> Result<Prepared, ApiClientError> {
        let mut vars = self.context.vars.clone();
        for name in &self.context.secret_names {
            vars.set(name, &format!("{{{{{name}}}}}"));
        }
        let mut draft = self.draft.clone();
        draft.auth.hide_secrets("********");
        let mut inherited = self.context.inherited.clone();
        inherited.hide_secrets("********");
        let read = super::response::reader(allowed);
        engine::prepare(&draft, &inherited, &vars, &read)
    }

    /// [`RequestTab::prepare`] without the body: for a token only the URL
    /// and the auth count, and no file is read.
    pub fn prepare_for_token(&self) -> Result<Prepared, ApiClientError> {
        let mut draft = self.draft.clone();
        draft.body = Body::None;
        let none = BTreeSet::new();
        let read = super::response::reader(&none);
        engine::prepare(&draft, &self.context.inherited, &self.context.vars, &read)
    }

    /// `path` as the request builder will ask for it.
    pub fn resolved_path(&self, path: &str) -> String {
        resolve(path, &self.context.vars)
    }

    /// Write the draft back into its collection.
    pub fn save(&mut self, shared: &webprobe_core::net::Shared) {
        let (collection, id, draft) = (&self.collection, &self.id, &self.draft);
        let done = engine::update(shared, |section| {
            let c = section.collections.iter_mut().find(|c| c.id == *collection);
            let slot = c.and_then(|c| super::tree::request_mut(&mut c.items, id));
            let slot = slot.ok_or(())?;
            *slot = draft.clone();
            Ok::<_, ()>(())
        });
        match done {
            Ok(()) => {
                self.saved = self.draft.clone();
                self.dirty = false;
            }
            Err(()) => crate::feedback::toast(
                crate::feedback::Level::Error,
                "The collection no longer has this request",
            ),
        }
    }
}

fn close_id() -> egui::Id {
    egui::Id::unique("api_close_tab")
}

/// The strip of open requests, with a dot on the ones not saved.
pub fn bar(view: &mut ApiView, ui: &mut Ui) {
    let mut close = None;
    egui::ScrollArea::horizontal()
        .id_salt("api_tab_strip")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for (i, tab) in view.tabs.iter().enumerate() {
                    let name = if tab.draft.name.is_empty() {
                        "Request"
                    } else {
                        tab.draft.name.as_str()
                    };
                    let dot = if tab.dirty { "\u{2022} " } else { "" };
                    let label = ui.selectable_label(i == view.current, format!("{dot}{name}"));
                    if label.clicked() {
                        view.current = i;
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("\u{d7}").color(theme::ink_dim()))
                                .frame(false),
                        )
                        .on_hover_text("Close tab")
                        .clicked()
                    {
                        close = Some(i);
                    }
                    ui.add_space(8.0);
                }
            });
        });
    ui.separator();
    if let Some(i) = close {
        if view.tabs[i].dirty {
            let tab = &view.tabs[i];
            view.closing = Some((tab.collection.clone(), tab.id.clone()));
            crate::confirm::open(ui.ctx(), close_id());
        } else {
            view.tabs.remove(i);
            if i < view.current {
                view.current -= 1;
            }
            view.current = view.current.min(view.tabs.len().saturating_sub(1));
        }
    }
    let discard = crate::confirm::show(ui.ctx(), close_id(), || crate::confirm::Confirm {
        title: "Close tab".into(),
        question: "Discard the unsaved changes?".into(),
        detail: String::new(),
        action: "Discard".into(),
    });
    if discard
        && let Some((collection, id)) = view.closing.take()
        && let Some(i) = view.tab_of(&collection, &id)
    {
        view.tabs.remove(i);
        view.current = view.current.min(view.tabs.len().saturating_sub(1));
    }
}
