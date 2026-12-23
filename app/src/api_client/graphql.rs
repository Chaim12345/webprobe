//! A GraphQL body's operation name, and its schema: fetched by
//! introspection, then searched for the operation to write out.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Body};
use webprobe_core::graphql::{
    self, DEFAULT_DEPTH, Endpoint, GraphqlError, OperationKind, Schema,
};
use webprobe_core::net;

use crate::theme;

use super::tabs::RequestTab;

/// Operations offered at once.
const OFFERED: usize = 30;

#[derive(Default)]
pub struct SchemaState {
    pending: Option<Receiver<Result<Schema, GraphqlError>>>,
    schema: Option<Schema>,
    /// Kind, name and row text, made once per schema.
    operations: Vec<(OperationKind, String, String)>,
    filter: String,
    error: Option<String>,
}

impl SchemaState {
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(Ok(schema)) => {
                self.set(schema);
                self.pending = None;
            }
            Ok(Err(e)) => {
                self.error = Some(e.to_string());
                self.pending = None;
            }
            Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
            Err(TryRecvError::Disconnected) => self.pending = None,
        }
    }

    pub fn set(&mut self, schema: Schema) {
        self.operations = schema
            .operations()
            .into_iter()
            .map(|o| {
                let row = format!(
                    "{} {}({}): {}",
                    o.kind.keyword(),
                    o.name,
                    o.args_text(),
                    o.returns
                );
                (o.kind, o.name, row)
            })
            .collect();
        self.schema = Some(schema);
        self.error = None;
    }
}

/// Write the operation into the draft's body.
fn choose(tab: &mut RequestTab, kind: OperationKind, name: &str) {
    let Some(schema) = &tab.schema.schema else {
        return;
    };
    match schema.build(kind, name, DEFAULT_DEPTH) {
        Ok(built) => {
            tab.draft.body = Body::GraphQl {
                query: built.query,
                variables: serde_json::to_string_pretty(&built.variables)
                    .unwrap_or_else(|_| built.variables.to_string()),
                operation_name: built.name,
            };
            tab.edited();
        }
        Err(e) => tab.schema.error = Some(e.to_string()),
    }
}

/// Send the introspection query where the request goes, with its headers
/// and auth.
fn fetch(tab: &mut RequestTab, shared: &Arc<net::Shared>) {
    let prepared = match tab.prepare(&Default::default()) {
        Ok(p) => p,
        Err(e) => {
            tab.schema.error = Some(e.to_string());
            return;
        }
    };
    let (tx, rx) = channel();
    tab.schema.pending = Some(rx);
    tab.schema.error = None;
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("api-graphql-schema", move || {
        let allow = |p: &engine::Prepared| engine::scope_refusal(&shared, p);
        let p = engine::authorize(&shared, &prepared, &allow)
            .map_err(|e| GraphqlError::Send(e.to_string()));
        let found = p.and_then(|p| {
            let endpoint = Endpoint::from_request(&p.raw, p.https, &p.host, p.port);
            let scope = shared.scope.lock().clone();
            let (_, response) = graphql::fetch_introspection(&shared, &scope, &endpoint)?;
            Schema::from_response(&response)
        });
        // Nobody listens once the tab is closed.
        let _ = tx.send(found);
        shared.wake();
    });
}

pub fn show(tab: &mut RequestTab, shared: &Arc<net::Shared>, ui: &mut Ui) {
    let mut wanted = false;
    let mut changed = false;
    ui.horizontal(|ui| {
        if let Body::GraphQl { operation_name, .. } = &mut tab.draft.body {
            ui.label("Operation name");
            changed |= ui
                .add(egui::TextEdit::singleline(operation_name).desired_width(200.0))
                .changed();
        }
        if tab.schema.pending.is_some() {
            ui.label(RichText::new("Fetching the schema...").color(theme::ink_dim()));
        } else {
            wanted = ui
                .button("Fetch schema")
                .on_hover_text("Sends an introspection query to this request's URL")
                .clicked();
        }
    });
    if let Some(why) = &tab.schema.error {
        ui.label(RichText::new(why.as_str()).color(theme::bad()));
    }
    let mut picked = None;
    if !tab.schema.operations.is_empty() {
        ui.add(
            egui::TextEdit::singleline(&mut tab.schema.filter)
                .hint_text("Find an operation")
                .desired_width(280.0),
        );
        let typed = tab.schema.filter.to_lowercase();
        if !typed.is_empty() {
            let matches = tab
                .schema
                .operations
                .iter()
                .filter(|(_, name, _)| name.to_lowercase().contains(&typed))
                .take(OFFERED);
            for (kind, name, row) in matches {
                if ui.selectable_label(false, row.as_str()).clicked() {
                    picked = Some((*kind, name.clone()));
                }
            }
        }
    }
    if changed {
        tab.edited();
    }
    if wanted {
        fetch(tab, shared);
    }
    if let Some((kind, name)) = picked {
        tab.schema.filter.clear();
        choose(tab, kind, &name);
    }
}
