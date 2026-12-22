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

mod body;
mod builder;
mod environments;
mod response;
mod rows;
pub mod runner;
mod tabs;
pub mod tree;

pub use tabs::RequestTab;
pub use tree::poll_undo;

/// The least the builder and the response are given, whatever the split.
const MIN_BUILDER: f32 = 130.0;
const MIN_RESPONSE: f32 = 170.0;

/// The builder's share of the height it has with the response under it.
pub struct Split {
    pub share: f32,
}

impl Default for Split {
    fn default() -> Self {
        Split { share: 0.5 }
    }
}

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
    pub split: Split,
    environment_editor: environments::Editor,
}

impl ApiView {
    /// Catch up with the engine's copy. Does nothing while it is unchanged.
    fn sync(&mut self, shared: &net::Shared) {
        let revision = engine::revision(shared);
        if self.seen == Some(revision) {
            return;
        }
        self.seen = Some(revision);
        let section = engine::current(shared);
        self.environments = section
            .environments
            .iter()
            .map(|e| (e.id.clone(), e.name.clone()))
            .collect();
        self.active_environment = section.active_environment_id.clone();
        self.tabs.retain_mut(|t| t.refresh(&section));
        self.current = self.current.min(self.tabs.len().saturating_sub(1));
        self.tree.stale = true;
    }

    /// Show the saved request `id` in its tab, opening one if it has none.
    pub fn open(&mut self, shared: &net::Shared, collection: &str, id: &str) {
        if let Some(i) = self.tab_of(collection, id) {
            self.current = i;
            return;
        }
        if let Some(tab) = RequestTab::new(&engine::current(shared), collection, id) {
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
            None => match RequestTab::new(&engine::current(shared), collection, id) {
                Some(t) => {
                    opened = t;
                    &opened
                }
                None => return,
            },
        };
        match tab.prepare(&self.allowed_files) {
            Ok(request) => {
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
    }
    runner::poll(view, shared, ui.ctx());
    egui::Panel::left("api_tree")
        .resizable(true)
        .default_size(380.0)
        .size_range(260.0..=640.0)
        .show(ui, |ui| tree::show(view, shared, toasts, ui));
    egui::CentralPanel::default()
        .frame(egui::Frame::default().fill(theme::surface()))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut view.runner.open, false, "Builder");
                ui.selectable_value(&mut view.runner.open, true, "Runner");
                ui.separator();
                if ui.button("Environments").clicked() {
                    view.environment_editor.open();
                }
            });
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
            split_panes(view, shared, ui);
        });
    environments::show(view, shared, ui.ctx());
    std::mem::take(&mut view.commands)
}

/// The builder over the response, each in a rectangle of its own with a
/// divider to drag between them. A resizable panel took the height of what
/// it held, which grew until the response had none left.
fn split_panes(view: &mut ApiView, shared: &std::sync::Arc<net::Shared>, ui: &mut Ui) {
    let whole = ui.available_rect_before_wrap();
    let total = whole.height();
    let top = (total * view.split.share)
        .min(total - MIN_RESPONSE)
        .max(MIN_BUILDER);
    let y = whole.top() + top;
    let pane = |ui: &mut Ui, salt: &str, rect: egui::Rect| {
        let mut child = ui.new_child(egui::UiBuilder::new().id_salt(salt).max_rect(rect));
        child.set_clip_rect(rect.intersect(ui.clip_rect()));
        child
    };
    let above = egui::Rect::from_min_max(whole.min, egui::pos2(whole.right(), y - 4.0));
    builder::show(view, shared, &mut pane(ui, "api_builder", above));
    let below = egui::Rect::from_min_max(egui::pos2(whole.left(), y + 4.0), whole.max);
    if let Some(tab) = view.tabs.get_mut(view.current) {
        response::show(tab, &mut pane(ui, "api_response", below));
    }
    crate::widgets::hsplit_handle(
        ui,
        "api_split",
        y,
        whole.x_range().min..=whole.x_range().max,
        &mut view.split.share,
        total,
    );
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
