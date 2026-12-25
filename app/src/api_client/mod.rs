//! The API tab (docs/specs/API-CLIENT-plan.md, phase 2): the collection
//! tree, request tabs, the builder, Send and the response view. One module
//! per pane.
//!
//! The collections are the engine's live copy, the one the agent tools
//! change. The tab keeps what it derives from it (tree rows, variables in
//! force) until the copy's revision moves, and builds and sends requests
//! with the functions the tools use.
//!
//! What needs another tool (Repeater, Intruder, the scanner) is handed back
//! to the caller as a [`Command`]: this module does not depend on `ui`.

use std::collections::BTreeSet;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Prepared, SavedRequest};
use webprobe_core::net;

use crate::{feedback, theme};

pub(crate) mod auth;
mod body;
mod builder;
mod dialogs;
mod environments;
mod graphql;
mod response;
mod rows;
pub mod runner;
pub mod scripts;
mod stream;
mod tabs;
pub mod tree;

pub use scripts::save_level_scripts;
pub use tabs::RequestTab;
pub use tree::poll_undo;

/// What the API tab asks another tool to do with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Repeater,
    Intruder,
    ActiveScan,
    CopyCurl,
    /// Intruder with `request`'s marked template and these payloads.
    Fuzz,
}

pub struct Command {
    pub target: Target,
    /// The request as it would be sent.
    pub request: Prepared,
    /// One per line, for [`Target::Fuzz`].
    pub payloads: String,
}

/// The API tab's state.
#[derive(Default)]
pub struct ApiView {
    /// The revision of the engine's copy this state was derived from.
    seen: Option<u64>,
    /// The same for the variables scripts keep for the session.
    seen_session: u64,
    pub tree: tree::TreeState,
    /// The open requests, in the order they were opened.
    pub tabs: Vec<RequestTab>,
    pub current: usize,
    /// Files the user named or allowed here. A collection from someone else
    /// may name any path, so no other file is read.
    pub allowed_files: BTreeSet<String>,
    /// (id, name) of every environment, and the active one's id.
    environments: Vec<(String, String)>,
    active_environment: Option<String>,
    /// A tab with unsaved changes that asked to be closed.
    closing: Option<(String, String)>,
    commands: Vec<Command>,
    pub runner: runner::RunnerView,
    /// The collection's or folder's scripts.
    pub levels: scripts::Levels,
    /// The response pane's share of the height (`None`: half), saved with the
    /// project's layout.
    pub response_share: Option<f32>,
    pub dialogs: dialogs::Dialogs,
    environment_editor: environments::Editor,
}

impl ApiView {
    /// Catch up with the engine's copy. Does nothing while it is unchanged.
    fn sync(&mut self, shared: &net::Shared) {
        let revision = engine::revision(shared);
        let session = engine::session_revision(shared);
        if self.seen == Some(revision) && self.seen_session == session {
            return;
        }
        self.seen = Some(revision);
        self.seen_session = session;
        let section = engine::current(shared);
        self.environments = section
            .environments
            .iter()
            .map(|e| (e.id.clone(), e.name.clone()))
            .collect();
        self.active_environment = section.active_environment_id.clone();
        self.tabs.retain_mut(|t| {
            let session = engine::session_variables(shared, &t.collection);
            t.refresh(&section, &session)
        });
        self.current = self.current.min(self.tabs.len().saturating_sub(1));
        self.tree.stale = true;
    }

    /// The unsaved changes of the open requests, to save with the project.
    pub fn drafts(&self) -> Vec<engine::Draft> {
        self.tabs.iter().filter_map(RequestTab::unsaved).collect()
    }

    /// Another project was opened: its unsaved changes are open again, and
    /// the tabs of the one before are gone (their changes were saved there).
    pub fn restore(&mut self, shared: &net::Shared) {
        let section = engine::current(shared);
        let tab = |d: &engine::Draft| {
            let session = engine::session_variables(shared, &d.collection);
            RequestTab::with_draft(&section, &session, d)
        };
        self.tabs = section.drafts.iter().filter_map(tab).collect();
        self.current = 0;
        self.closing = None;
        self.seen = None;
    }

    /// Show the saved request `id` in its tab, opening one if it has none.
    pub fn open(&mut self, shared: &net::Shared, collection: &str, id: &str) {
        if let Some(i) = self.tab_of(collection, id) {
            self.current = i;
            return;
        }
        let session = engine::session_variables(shared, collection);
        if let Some(tab) = RequestTab::new(&engine::current(shared), &session, collection, id) {
            self.tabs.push(tab);
            self.current = self.tabs.len() - 1;
        }
    }

    pub fn tab_of(&self, collection: &str, id: &str) -> Option<usize> {
        self.tabs
            .iter()
            .position(|t| t.collection == collection && t.id == id)
    }

    /// The saved request as it would be sent, unsaved changes of its tab
    /// included, handed to the tool `target`.
    fn hand_over(&mut self, shared: &net::Shared, collection: &str, id: &str, target: Target) {
        let opened;
        let tab = match self.tab_of(collection, id) {
            Some(i) => &self.tabs[i],
            None => match RequestTab::new(
                &engine::current(shared),
                &engine::session_variables(shared, collection),
                collection,
                id,
            ) {
                Some(t) => {
                    opened = t;
                    &opened
                }
                None => return,
            },
        };
        match tab.prepare(&self.allowed_files) {
            Ok(request) => {
                let request = engine::with_cached_auth(shared, &request);
                if target == Target::ActiveScan {
                    let ids = [id.to_string()];
                    engine::mark(shared, collection, &ids, engine::Reached::Scanned);
                }
                self.commands.push(Command {
                    target,
                    request,
                    payloads: String::new(),
                });
            }
            Err(e) => feedback::toast(feedback::Level::Error, e.to_string()),
        }
    }
}

/// Draw the tab. Returns what the other tools are asked to do.
pub fn show(
    view: &mut ApiView,
    shared: &std::sync::Arc<net::Shared>,
    toasts: &mut feedback::Toasts,
    ui: &mut Ui,
) -> Vec<Command> {
    view.sync(shared);
    for tab in &mut view.tabs {
        tab.send.poll(ui.ctx());
        tab.stream.poll(ui.ctx());
        tab.token.poll(ui.ctx());
        tab.schema.poll(ui.ctx());
    }
    runner::poll(view, shared, ui.ctx());
    save_level_scripts(view, shared, ui.ctx());
    egui::Panel::left("api_tree")
        .resizable(true)
        .default_size(380.0)
        .size_range(260.0..=640.0)
        .show(ui, |ui| tree::show(view, shared, toasts, ui));
    egui::CentralPanel::default()
        .frame(egui::Frame::default().fill(theme::surface()))
        .show(ui, |ui| {
            // After the tree, whose click may have moved the selection.
            view.sync(shared);
            scripts::sync_levels(view, shared);
            ui.horizontal(|ui| {
                let other = view.levels.open;
                if ui
                    .selectable_label(!other && !view.runner.open, "Builder")
                    .clicked()
                {
                    view.runner.open = false;
                    view.levels.open = false;
                }
                if ui
                    .selectable_label(!other && view.runner.open, "Runner")
                    .clicked()
                {
                    view.runner.open = true;
                    view.levels.open = false;
                }
                if let Some(label) = view.levels.label()
                    && ui.selectable_label(other, label).clicked()
                {
                    view.levels.open = true;
                }
                ui.separator();
                if ui.button("Environments").clicked() {
                    view.environment_editor.open();
                }
            });
            if view.levels.open {
                scripts::show_level(view, ui);
                return;
            }
            if view.runner.open {
                runner::show(view, shared, ui);
                return;
            }
            tabs::bar(view, ui);
            if view.current >= view.tabs.len() {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Open a request from the tree, or import a collection.")
                            .color(theme::ink_dim()),
                    );
                });
                return;
            }
            // Two areas of fixed height with a divider between them. A
            // resizable panel took the height of what it held, a little more
            // every frame, and left the response a strip (#1759).
            const DIVIDER: f32 = 7.0;
            let height = ui.available_height();
            let share = view.response_share.unwrap_or(0.5);
            let mut response_h = (height * share).clamp(90.0, (height - 140.0).max(90.0));
            let area = egui::vec2(
                ui.available_width(),
                (height - response_h - DIVIDER).max(60.0),
            );
            ui.spacing_mut().item_spacing.y = 0.0;
            fixed_area(ui, "api_builder", area, |ui| {
                builder::show(view, shared, ui);
            });
            if crate::widgets::hsplitter(ui, "api_split", &mut response_h, height).dragged() {
                view.response_share = Some(response_h / height.max(1.0));
            }
            let area = ui.available_size();
            if let Some(tab) = view.tabs.get_mut(view.current) {
                if engine::stream_kind(&tab.draft, &tab.context.vars).is_some() {
                    stream::show(tab, ui);
                } else {
                    fixed_area(ui, "api_response", area, |ui| response::show(tab, ui));
                }
            }
        });
    dialogs::show(view, shared, ui.ctx());
    environments::show(view, shared, ui.ctx());
    std::mem::take(&mut view.commands)
}

/// Draw `add` in an area of exactly `size`, whatever it holds.
fn fixed_area(ui: &mut Ui, id: &str, size: egui::Vec2, add: impl FnOnce(&mut Ui)) {
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let mut inside = ui.new_child(egui::UiBuilder::new().id_salt(id).max_rect(rect));
    inside.set_clip_rect(rect.intersect(ui.clip_rect()));
    inside.spacing_mut().item_spacing = ui.ctx().global_style().spacing.item_spacing;
    add(&mut inside);
}

/// Keep a captured exchange's request in a collection (`None`: a new one).
pub fn save_history(shared: &net::Shared, collection: Option<&str>, e: &net::HistEntry) {
    let mut request = SavedRequest::from_raw(&e.req_raw, e.https, &e.host, e.port);
    request.id = engine::new_id();
    if request.name.is_empty() {
        request.name = format!("{} {}", e.method, e.path);
    }
    let name = engine::update(shared, |section| {
        let id = match collection {
            Some(id) => id.to_string(),
            None => engine::add_collection(
                section,
                engine::Collection {
                    name: "New collection".into(),
                    ..Default::default()
                },
            ),
        };
        let c = section
            .collections
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(())?;
        c.items.push(engine::Item::Request(Box::new(request)));
        Ok::<_, ()>(c.name.clone())
    });
    match name {
        Ok(name) => feedback::toast(feedback::Level::Success, format!("Saved to {name}")),
        Err(()) => feedback::toast(feedback::Level::Error, "That collection is gone"),
    }
}

/// Proxy history's "Save to collection" submenu.
pub fn save_menu(ui: &mut Ui, shared: &net::Shared, e: &net::HistEntry) {
    ui.menu_button(RichText::new("Save to collection").size(13.0), |ui| {
        let section = engine::current(shared);
        for c in &section.collections {
            if ui.button(c.name.as_str()).clicked() {
                save_history(shared, Some(&c.id), e);
                ui.close();
            }
        }
        if !section.collections.is_empty() {
            ui.separator();
        }
        if ui.button("To a new collection").clicked() {
            save_history(shared, None, e);
            ui.close();
        }
    });
}
