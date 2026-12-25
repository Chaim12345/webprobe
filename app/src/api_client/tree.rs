//! The collections tree. Its rows are built once per change of the
//! engine's copy (or of what is expanded), and only the ones in view are
//! drawn: 2,000 requests cost a frame what twenty do.

use std::collections::BTreeSet;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{
    self as engine, Collection, Coverage, Folder, Item, ProjectApiClient, SavedRequest,
};
use webprobe_core::net;

use crate::file_chooser::{self, SaveChoice};
use crate::{confirm, feedback, table, theme};

use super::{ApiView, Target};

const ROW: f32 = 22.0;
/// The coverage columns: what has been done with each request.
const COVERAGE: [(&str, f32); 3] = [("Sent", 34.0), ("Scanned", 56.0), ("Matrix", 46.0)];
const IMPORT: &str = "api_import";
const EXPORT: &str = "api_export";
/// Names the delete toast's Undo button.
const UNDO: &str = "api_tree_delete";
/// The largest document Import reads.
const IMPORT_CAP: usize = 32 << 20;

/// A collection (empty `path`), or what is under it, by the positions on the
/// way down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeKey {
    pub collection: String,
    pub path: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Collection,
    Folder,
    Request(String),
}

pub struct Row {
    /// Its place in the rows, which is what a click reports.
    index: usize,
    key: NodeKey,
    kind: Kind,
    label: String,
    method: String,
    /// The collapse state's name for a collection or folder.
    fold: String,
    open: bool,
    /// A request's coverage.
    reached: Coverage,
}

/// The tree's state.
#[derive(Default)]
pub struct TreeState {
    pub selected: Option<NodeKey>,
    /// Closed collections and folders, by name, so they stay closed when
    /// something above them is added or removed.
    collapsed: BTreeSet<String>,
    rows: Vec<Row>,
    /// The rows are out of date.
    pub stale: bool,
    table: table::TableState,
    renaming: Option<(NodeKey, String)>,
    deleting: Option<NodeKey>,
    exporting: Option<String>,
    /// How often the rows were built and how many the last frame drew, for
    /// the frame guard.
    #[cfg(test)]
    pub(crate) builds: u64,
    #[cfg(test)]
    pub(crate) drawn: usize,
}

/// Where a dragged request or folder is dropped, against the row under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Before,
    /// At the end of the collection or folder.
    Into,
    After,
}

fn request_ids(item: &Item, out: &mut Vec<String>) {
    match item {
        Item::Request(r) => out.push(r.id.clone()),
        Item::Folder(f) => f.items.iter().for_each(|i| request_ids(i, out)),
    }
}

/// Move the request or folder at `from` next to or into the node `onto`.
/// Returns the ids of the requests that went to another collection, with
/// what had been done with them. `None`: nothing was moved (a folder cannot go
/// into itself, and a collection does not move).
pub fn move_node(
    shared: &net::Shared,
    from: &NodeKey,
    onto: &NodeKey,
    place: Place,
) -> Option<Vec<String>> {
    if from.collection == onto.collection && onto.path.starts_with(&from.path) {
        return None;
    }
    change(shared, |section| {
        let (&index, parent) = from.path.split_last()?;
        item(section, from)?;
        let (mut folder, mut at) = match place {
            Place::Into => (onto.path.clone(), None),
            Place::Before | Place::After => {
                let (&i, above) = onto.path.split_last()?;
                (above.to_vec(), Some(i + usize::from(place == Place::After)))
            }
        };
        // The destination is there before anything is taken out.
        list_mut(collection_mut(section, &onto.collection)?, &folder)?;
        let moved = list_mut(collection_mut(section, &from.collection)?, parent)?.remove(index);
        // What came after the one taken out has moved up a place.
        if from.collection == onto.collection {
            if folder.len() > parent.len()
                && folder.starts_with(parent)
                && folder[parent.len()] > index
            {
                folder[parent.len()] -= 1;
            }
            if folder == parent
                && let Some(at) = &mut at
                && *at > index
            {
                *at -= 1;
            }
        }
        let mut ids = Vec::new();
        if from.collection != onto.collection {
            request_ids(&moved, &mut ids);
            for id in &ids {
                let old = engine::coverage_key(&from.collection, id);
                if let Some(reached) = section.coverage.remove(&old) {
                    let new = engine::coverage_key(&onto.collection, id);
                    section.coverage.insert(new, reached);
                }
            }
        }
        let list = list_mut(collection_mut(section, &onto.collection)?, &folder)?;
        let at = at.map_or(list.len(), |a| a.min(list.len()));
        list.insert(at, moved);
        Some(ids)
    })
}

/// The saved request `id`, to change it.
pub fn request_mut<'a>(items: &'a mut [Item], id: &str) -> Option<&'a mut SavedRequest> {
    for item in items {
        match item {
            Item::Request(r) if r.id == id => return Some(r),
            Item::Request(_) => {}
            Item::Folder(f) => {
                if let Some(found) = request_mut(&mut f.items, id) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// The items of the collection (empty `folder`) or of a folder in it.
fn list_mut<'a>(c: &'a mut Collection, folder: &[usize]) -> Option<&'a mut Vec<Item>> {
    let mut items = &mut c.items;
    for &i in folder {
        match items.get_mut(i) {
            Some(Item::Folder(f)) => items = &mut f.items,
            _ => return None,
        }
    }
    Some(items)
}

fn item<'a>(section: &'a ProjectApiClient, key: &NodeKey) -> Option<&'a Item> {
    let c = section
        .collections
        .iter()
        .find(|c| c.id == key.collection)?;
    let (&last, folders) = key.path.split_last()?;
    let mut items = &c.items;
    for &i in folders {
        match items.get(i) {
            Some(Item::Folder(f)) => items = &f.items,
            _ => return None,
        }
    }
    items.get(last)
}

fn push_items(
    rows: &mut Vec<Row>,
    section: &ProjectApiClient,
    collapsed: &BTreeSet<String>,
    items: &[Item],
    key: &NodeKey,
    fold: &str,
) {
    for (i, item) in items.iter().enumerate() {
        let mut path = key.path.clone();
        path.push(i);
        let key = NodeKey {
            collection: key.collection.clone(),
            path,
        };
        match item {
            Item::Folder(f) => {
                let fold = format!("{fold}\u{1}{}", f.name);
                let open = !collapsed.contains(&fold);
                rows.push(Row {
                    index: rows.len(),
                    key: key.clone(),
                    kind: Kind::Folder,
                    label: f.name.clone(),
                    method: String::new(),
                    fold: fold.clone(),
                    open,
                    reached: Coverage::default(),
                });
                if open {
                    push_items(rows, section, collapsed, &f.items, &key, &fold);
                }
            }
            Item::Request(r) => rows.push(Row {
                index: rows.len(),
                reached: section
                    .coverage
                    .get(&engine::coverage_key(&key.collection, &r.id))
                    .copied()
                    .unwrap_or_default(),
                key,
                kind: Kind::Request(r.id.clone()),
                label: r.name.clone(),
                method: if r.method.is_empty() {
                    "RAW".into()
                } else {
                    r.method.clone()
                },
                fold: String::new(),
                open: false,
            }),
        }
    }
}

/// A folder's path from its collection, as the runner takes it; "" for the
/// collection itself.
fn folder_path(section: &ProjectApiClient, key: &NodeKey) -> String {
    let mut names = Vec::new();
    let mut at = key.clone();
    while !at.path.is_empty() {
        if let Some(Item::Folder(f)) = item(section, &at) {
            names.push(f.name.clone());
        }
        at.path.pop();
    }
    names.reverse();
    names.join("/")
}

fn build(section: &ProjectApiClient, collapsed: &BTreeSet<String>) -> Vec<Row> {
    let mut rows = Vec::new();
    for c in &section.collections {
        let key = NodeKey {
            collection: c.id.clone(),
            path: Vec::new(),
        };
        let fold = c.id.clone();
        let open = !collapsed.contains(&fold);
        rows.push(Row {
            index: rows.len(),
            key: key.clone(),
            kind: Kind::Collection,
            label: c.name.clone(),
            method: String::new(),
            fold: fold.clone(),
            open,
            reached: Coverage::default(),
        });
        if open {
            push_items(&mut rows, section, collapsed, &c.items, &key, &fold);
        }
    }
    rows
}

/// One change to the section. `None` from it: what it names is gone.
fn change<T>(
    shared: &net::Shared,
    f: impl FnOnce(&mut ProjectApiClient) -> Option<T>,
) -> Option<T> {
    engine::update(shared, |section| f(section).ok_or(())).ok()
}

fn collection_mut<'a>(section: &'a mut ProjectApiClient, id: &str) -> Option<&'a mut Collection> {
    section.collections.iter_mut().find(|c| c.id == id)
}

/// Import a document of any format the engine reads, told apart by what it
/// holds. Returns the message for the user.
pub fn import_text(shared: &net::Shared, text: &str) -> Result<String, String> {
    let collection = match engine::detect_format(text) {
        engine::ImportFormat::Postman | engine::ImportFormat::OpenApi => {
            engine::import_postman(text).or_else(|postman| {
                engine::import_openapi(text).map_err(|openapi| format!("{postman}; {openapi}"))
            })?
        }
        format => engine::import_collection(text, format).map_err(|e| e.to_string())?,
    };
    let name = collection.name.clone();
    let (_, requests) = engine::counts(&collection.items);
    let notes = collection.import_notes.clone();
    change(shared, |section| {
        Some(engine::add_collection(section, collection))
    });
    let what = if requests == 1 { "request" } else { "requests" };
    let mut message = format!("Imported {name}: {requests} {what}");
    if let Some(first) = notes.first() {
        for note in &notes {
            shared.log(&format!("Import of {name}: {note}"));
        }
        message.push_str(&format!(". Not all of it: {first}"));
        if notes.len() > 1 {
            message.push_str(&format!(
                ". The event log has {} more like this",
                notes.len() - 1
            ));
        }
    }
    Ok(message)
}

fn import_file(shared: &net::Shared, path: &std::path::Path) {
    let done = webprobe_core::util::read_text_file_capped(path, IMPORT_CAP)
        .map_err(|e| e.to_string())
        .and_then(|text| import_text(shared, &text));
    match done {
        Ok(message) => feedback::toast(feedback::Level::Success, message),
        Err(why) => feedback::toast(feedback::Level::Error, format!("Import failed: {why}")),
    }
}

fn export_file(shared: &net::Shared, collection: &str, path: &std::path::Path) {
    let section = engine::current(shared);
    let Some(c) = section.collections.iter().find(|c| c.id == collection) else {
        return;
    };
    let doc = engine::export_without_secrets(&section, c);
    let done = serde_json::to_string_pretty(&doc)
        .map_err(std::io::Error::from)
        .and_then(|text| std::fs::write(path, text));
    match done {
        Ok(()) => {
            crate::save_dir::remember(path);
            feedback::toast(
                feedback::Level::Success,
                format!("Collection exported to {}", path.display()),
            );
            if let Some(note) = engine::export_note(c) {
                feedback::toast(feedback::Level::Info, note);
            }
        }
        Err(e) => feedback::toast(feedback::Level::Error, format!("Export failed: {e}")),
    }
}

/// What a delete took out, for Undo.
pub enum Deleted {
    Collection(usize, Box<Collection>),
    Item {
        collection: String,
        folder: Vec<usize>,
        index: usize,
        item: Box<Item>,
    },
}

/// Remove a node and offer to put it back.
pub fn delete_node(shared: &net::Shared, toasts: &mut feedback::Toasts, key: &NodeKey) {
    let taken = change(shared, |section| {
        let at = section
            .collections
            .iter()
            .position(|c| c.id == key.collection)?;
        let Some((&index, folder)) = key.path.split_last() else {
            let c = section.collections.remove(at);
            let name = c.name.clone();
            return Some((name, Deleted::Collection(at, Box::new(c))));
        };
        let items = list_mut(&mut section.collections[at], folder)?;
        if index >= items.len() {
            return None;
        }
        let item = items.remove(index);
        let name = match &item {
            Item::Folder(f) => f.name.clone(),
            Item::Request(r) => r.name.clone(),
        };
        let deleted = Deleted::Item {
            collection: key.collection.clone(),
            folder: folder.to_vec(),
            index,
            item: Box::new(item),
        };
        Some((name, deleted))
    });
    if let Some((name, deleted)) = taken {
        toasts.push_action(
            feedback::Level::Info,
            format!("Deleted {name}"),
            "Undo",
            UNDO,
            deleted,
        );
    }
}

/// Put back what the delete toast's Undo asks for. Called every frame.
pub fn poll_undo(shared: &net::Shared, toasts: &mut feedback::Toasts) {
    while let Some(deleted) = toasts.take_action::<Deleted>(UNDO) {
        let done = change(shared, |section| {
            match deleted {
                Deleted::Collection(at, c) => {
                    let at = at.min(section.collections.len());
                    section.collections.insert(at, *c);
                }
                Deleted::Item {
                    collection,
                    folder,
                    index,
                    item,
                } => {
                    let c = collection_mut(section, &collection)?;
                    let items = list_mut(c, &folder)?;
                    let index = index.min(items.len());
                    items.insert(index, *item);
                }
            }
            Some(())
        });
        if done.is_none() {
            feedback::toast(
                feedback::Level::Warn,
                "Not restored: the collection it was in is gone",
            );
        }
    }
}

/// Fresh ids for a copy.
fn renumber(items: &mut [Item]) {
    for item in items {
        match item {
            Item::Folder(f) => renumber(&mut f.items),
            Item::Request(r) => r.id = engine::new_id(),
        }
    }
}

fn duplicate(shared: &net::Shared, key: &NodeKey) {
    change(shared, |section| {
        let Some((&index, folder)) = key.path.split_last() else {
            let at = section
                .collections
                .iter()
                .position(|c| c.id == key.collection)?;
            let mut copy = section.collections[at].clone();
            copy.id = engine::new_id();
            copy.name.push_str(" copy");
            section.collections.insert(at + 1, copy);
            return Some(());
        };
        let items = list_mut(collection_mut(section, &key.collection)?, folder)?;
        let mut copy = items.get(index)?.clone();
        match &mut copy {
            Item::Folder(f) => {
                f.name.push_str(" copy");
                renumber(&mut f.items);
            }
            Item::Request(r) => {
                r.name.push_str(" copy");
                r.id = engine::new_id();
            }
        }
        items.insert(index + 1, copy);
        Some(())
    });
}

fn rename(shared: &net::Shared, key: &NodeKey, name: &str) {
    change(shared, |section| {
        let c = collection_mut(section, &key.collection)?;
        let Some((&index, folder)) = key.path.split_last() else {
            c.name = name.to_string();
            return Some(());
        };
        match list_mut(c, folder)?.get_mut(index)? {
            Item::Folder(f) => f.name = name.to_string(),
            Item::Request(r) => r.name = name.to_string(),
        }
        Some(())
    });
}

fn new_collection(shared: &net::Shared) {
    change(shared, |section| {
        Some(engine::add_collection(
            section,
            Collection {
                name: "New collection".into(),
                ..Collection::default()
            },
        ))
    });
}

/// The folder new things go into: the selected one, or the one holding the
/// selected request, in the selected (else the first) collection.
fn destination(section: &ProjectApiClient, selected: Option<&NodeKey>) -> Option<NodeKey> {
    let found = selected.filter(|k| {
        section.collections.iter().any(|c| c.id == k.collection)
            && (k.path.is_empty() || item(section, k).is_some())
    });
    let Some(key) = found else {
        return section.collections.first().map(|c| NodeKey {
            collection: c.id.clone(),
            path: Vec::new(),
        });
    };
    let mut key = key.clone();
    if matches!(item(section, &key), Some(Item::Request(_))) {
        key.path.pop();
    }
    Some(key)
}

fn new_folder(shared: &net::Shared, at: &NodeKey) {
    change(shared, |section| {
        let items = list_mut(collection_mut(section, &at.collection)?, &at.path)?;
        items.push(Item::Folder(Folder {
            name: "New folder".into(),
            ..Folder::default()
        }));
        Some(())
    });
}

/// Add a request under `at` and return its id.
fn new_request(shared: &net::Shared, at: &NodeKey) -> Option<String> {
    let id = engine::new_id();
    let request = SavedRequest {
        id: id.clone(),
        name: "New request".into(),
        method: "GET".into(),
        ..SavedRequest::default()
    };
    change(shared, |section| {
        let items = list_mut(collection_mut(section, &at.collection)?, &at.path)?;
        items.push(Item::Request(Box::new(request)));
        Some(id)
    })
}

#[derive(Clone, Copy)]
enum MenuItem {
    NewRequest,
    NewFolder,
    Scripts,
    Rename,
    Duplicate,
    Delete,
    Export,
    Compare,
    Send(Target),
    Run,
    Scan,
    Matrix,
    Fuzz,
}

enum Act {
    Click(usize),
    Menu(usize, MenuItem),
    /// What was dragged, dropped on a row.
    Drop(NodeKey, usize, Place),
}

/// Where a drop at height `y` on `row` lands. A collection takes it in; a
/// folder does too, except along its top edge.
fn place_at(row: &Row, rect: egui::Rect, y: f32) -> Place {
    match row.kind {
        Kind::Collection => Place::Into,
        Kind::Folder if y < rect.top() + rect.height() / 4.0 => Place::Before,
        Kind::Folder => Place::Into,
        Kind::Request(_) if y < rect.center().y => Place::Before,
        Kind::Request(_) => Place::After,
    }
}

fn menu(ui: &mut Ui, row: usize, kind: &Kind, acts: &mut Vec<Act>) {
    let mut entry = |ui: &mut Ui, label: &str, what: MenuItem| {
        if ui
            .add(egui::Button::new(label).wrap_mode(egui::TextWrapMode::Extend))
            .clicked()
        {
            acts.push(Act::Menu(row, what));
            ui.close();
        }
    };
    if matches!(kind, Kind::Request(_)) {
        entry(ui, "Send to Repeater", MenuItem::Send(Target::Repeater));
        entry(ui, "Send to Intruder", MenuItem::Send(Target::Intruder));
        entry(ui, "Active scan", MenuItem::Send(Target::ActiveScan));
        entry(ui, "Copy as curl command", MenuItem::Send(Target::CopyCurl));
        entry(ui, "Fuzz a variable", MenuItem::Fuzz);
        ui.separator();
    } else {
        let folder = *kind == Kind::Folder;
        entry(
            ui,
            if folder {
                "Run folder"
            } else {
                "Run collection"
            },
            MenuItem::Run,
        );
        entry(
            ui,
            if folder {
                "Scan folder"
            } else {
                "Scan collection"
            },
            MenuItem::Scan,
        );
        entry(ui, "Authorization matrix", MenuItem::Matrix);
        ui.separator();
        entry(ui, "New request", MenuItem::NewRequest);
        entry(ui, "New folder", MenuItem::NewFolder);
        entry(ui, "Scripts", MenuItem::Scripts);
        ui.separator();
    }
    entry(ui, "Duplicate", MenuItem::Duplicate);
    entry(ui, "Rename", MenuItem::Rename);
    entry(ui, "Delete", MenuItem::Delete);
    if *kind == Kind::Collection {
        ui.separator();
        entry(ui, "Export", MenuItem::Export);
        entry(ui, "Compare with a definition", MenuItem::Compare);
    }
}

/// `cells`: the name column's width, then each coverage column's left edge
/// and width.
fn draw_row(
    row: &Row,
    selected: bool,
    (name_width, cells): &(f32, [(f32, f32); 3]),
    ui: &mut Ui,
    acts: &mut Vec<Act>,
) {
    let index = row.index;
    let rect = ui.max_rect();
    if selected {
        ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
    }
    let reached = [row.reached.sent, row.reached.scanned, row.reached.matrix];
    for ((left, width), on) in cells.iter().zip(reached) {
        if on {
            ui.painter().text(
                egui::pos2(rect.left() + left + width / 2.0, rect.center().y),
                egui::Align2::CENTER_CENTER,
                "\u{2714}",
                egui::FontId::proportional(12.0),
                theme::good(),
            );
        }
    }
    let name_rect = egui::Rect::from_min_size(rect.min, egui::vec2(*name_width, rect.height()));
    let mut name_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(name_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    name_ui.set_clip_rect(name_rect.intersect(ui.clip_rect()));
    name_ui.spacing_mut().item_spacing.x = 0.0;
    let text = |ui: &mut Ui, t: RichText| {
        ui.add(egui::Label::new(t).selectable(false).truncate());
    };
    name_ui.add_space(6.0 + 14.0 * row.key.path.len() as f32);
    match row.kind {
        Kind::Request(_) => text(
            &mut name_ui,
            RichText::new(row.method.as_str())
                .monospace()
                .size(11.0)
                .color(theme::ink_dim()),
        ),
        Kind::Collection | Kind::Folder => text(
            &mut name_ui,
            RichText::new(if row.open { "\u{25be}" } else { "\u{25b8}" }).size(13.0),
        ),
    }
    name_ui.add_space(6.0);
    let name = RichText::new(row.label.as_str()).color(theme::ink());
    text(
        &mut name_ui,
        if row.kind == Kind::Collection {
            name.strong()
        } else {
            name
        },
    );
    let hit = ui.interact(
        rect,
        egui::Id::unique(("api_tree_row", index)),
        egui::Sense::click_and_drag(),
    );
    if !row.key.path.is_empty() {
        hit.dnd_set_drag_payload(row.key.clone());
    }
    let pointer = ui.input(|i| i.pointer.interact_pos());
    let place = pointer.map(|p| place_at(row, rect, p.y));
    if let Some(place) = place {
        if hit
            .dnd_hover_payload::<NodeKey>()
            .is_some_and(|from| *from != row.key)
        {
            let line = egui::Stroke::new(2.0, theme::accent());
            match place {
                Place::Before => ui.painter().hline(rect.x_range(), rect.top() + 1.0, line),
                Place::After => ui
                    .painter()
                    .hline(rect.x_range(), rect.bottom() - 1.0, line),
                Place::Into => ui.painter().rect_stroke(
                    rect,
                    egui::CornerRadius::ZERO,
                    line,
                    egui::StrokeKind::Inside,
                ),
            };
        }
        if let Some(from) = hit.dnd_release_payload::<NodeKey>() {
            acts.push(Act::Drop((*from).clone(), index, place));
        }
    }
    hit.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, row.label.as_str())
    });
    if hit.clicked() {
        acts.push(Act::Click(index));
    }
    hit.context_menu(|ui| menu(ui, index, &row.kind, acts));
}

fn delete_id() -> egui::Id {
    egui::Id::unique("api_confirm_delete")
}

/// The question a delete asks, naming what goes with it.
fn delete_question(section: &ProjectApiClient, key: &NodeKey) -> String {
    let (name, requests) = match item(section, key) {
        Some(Item::Request(r)) => return format!("Delete the request {}?", r.name),
        Some(Item::Folder(f)) => (f.name.as_str(), engine::counts(&f.items).1),
        None => section
            .collections
            .iter()
            .find(|c| c.id == key.collection)
            .map_or(("", 0), |c| (c.name.as_str(), engine::counts(&c.items).1)),
    };
    let what = if requests == 1 { "request" } else { "requests" };
    format!("Delete {name} and its {requests} {what}?")
}

pub fn show(view: &mut ApiView, shared: &net::Shared, toasts: &mut feedback::Toasts, ui: &mut Ui) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("New collection").clicked() {
            new_collection(shared);
        }
        if ui.button("New folder").clicked() {
            let section = engine::current(shared);
            match destination(&section, view.tree.selected.as_ref()) {
                Some(at) => new_folder(shared, &at),
                None => feedback::toast(feedback::Level::Warn, "Make a collection first"),
            }
        }
        if ui.button("New request").clicked() {
            if engine::current(shared).collections.is_empty() {
                new_collection(shared);
            }
            let at = destination(&engine::current(shared), view.tree.selected.as_ref());
            if let Some(at) = at
                && let Some(id) = new_request(shared, &at)
            {
                view.sync(shared);
                view.open(shared, &at.collection, &id);
            }
        }
        if ui
            .button("Import")
            .on_hover_text("Postman, OpenAPI, HAR, Insomnia, Bruno, curl or raw HTTP")
            .clicked()
        {
            file_chooser::open_save(ui.ctx(), IMPORT, crate::save_dir::default_dir(), "");
        }
        if ui
            .button("Paste")
            .on_hover_text("A curl command or a raw HTTP request")
            .clicked()
        {
            view.dialogs.paste = Some(String::new());
        }
        if ui.button("Export").clicked() {
            match destination(&engine::current(shared), view.tree.selected.as_ref()) {
                Some(at) => ask_export(view, shared, ui.ctx(), &at.collection),
                None => feedback::toast(feedback::Level::Warn, "Nothing to export"),
            }
        }
    });
    view.sync(shared);
    if view.tree.stale {
        view.tree.rows = build(&engine::current(shared), &view.tree.collapsed);
        view.tree.stale = false;
        #[cfg(test)]
        {
            view.tree.builds += 1;
        }
    }

    let mut acts = Vec::new();
    let taken: f32 = COVERAGE.iter().map(|(_, w)| w + table::DIVIDER).sum();
    let mut columns = vec![table::Column::new(
        "Collections",
        (ui.available_width() - 14.0 - table::DIVIDER - taken).max(100.0),
    )];
    columns.extend(
        COVERAGE
            .iter()
            .map(|(label, w)| table::Column::new(*label, *w)),
    );
    // Where each column falls in a row, as the header lays them out.
    let width = |i: usize| {
        if view.tree.table.is_visible(i) {
            view.tree.table.width_of(&columns, i)
        } else {
            0.0
        }
    };
    let name_width = width(0);
    let mut left = name_width + table::DIVIDER;
    let mut cells = [(0.0, 0.0); 3];
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = (left, width(i + 1));
        if cell.1 > 0.0 {
            left += cell.1 + table::DIVIDER;
        }
    }
    let layout = (name_width, cells);
    let height = (ui.available_height() - ROW - 8.0).max(60.0);
    let selected = view.tree.selected.clone();
    let tree = &mut view.tree;
    #[cfg(test)]
    let mut drawn = 0;
    table::table_body_with_empty(
        ui,
        "api_tree",
        &columns,
        &tree.rows,
        &mut tree.table,
        ROW,
        height,
        &mut |row: &Row, ui: &mut Ui| {
            #[cfg(test)]
            {
                drawn += 1;
            }
            draw_row(
                row,
                selected.as_ref() == Some(&row.key),
                &layout,
                ui,
                &mut acts,
            );
        },
        &mut |ui| {
            ui.add_space(8.0);
            ui.label(RichText::new("No collections yet.").color(theme::ink_dim()));
        },
    );

    #[cfg(test)]
    {
        view.tree.drawn = drawn;
    }

    for act in acts {
        apply(view, shared, ui.ctx(), act);
    }
    dialogs(view, shared, toasts, ui.ctx());
}

fn ask_export(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context, collection: &str) {
    let section = engine::current(shared);
    let Some(c) = section.collections.iter().find(|c| c.id == collection) else {
        return;
    };
    let file: String = c
        .name
        .chars()
        .map(|ch| {
            if ch.is_alphanumeric() || " -_.".contains(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    view.tree.exporting = Some(c.id.clone());
    file_chooser::open_save(
        ctx,
        EXPORT,
        crate::save_dir::default_dir(),
        &format!("{file}.postman_collection.json"),
    );
}

fn apply(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context, act: Act) {
    let (index, what) = match act {
        Act::Click(i) => (i, None),
        Act::Menu(i, m) => (i, Some(m)),
        Act::Drop(from, onto, place) => {
            dropped(view, shared, &from, onto, place);
            return;
        }
    };
    let Some(row) = view.tree.rows.get(index) else {
        return;
    };
    let (key, kind, fold, label) = (
        row.key.clone(),
        row.kind.clone(),
        row.fold.clone(),
        row.label.clone(),
    );
    view.tree.selected = Some(key.clone());
    let Some(what) = what else {
        match kind {
            Kind::Request(id) => {
                view.levels.open = false;
                view.open(shared, &key.collection, &id);
            }
            Kind::Collection | Kind::Folder => {
                if !view.tree.collapsed.remove(&fold) {
                    view.tree.collapsed.insert(fold);
                }
                view.tree.stale = true;
            }
        }
        return;
    };
    match what {
        MenuItem::Scripts => view.levels.open = true,
        MenuItem::NewRequest => {
            view.levels.open = false;
            if let Some(id) = new_request(shared, &key) {
                view.sync(shared);
                view.open(shared, &key.collection, &id);
            }
        }
        MenuItem::NewFolder => new_folder(shared, &key),
        MenuItem::Rename => view.tree.renaming = Some((key, label)),
        MenuItem::Duplicate => duplicate(shared, &key),
        MenuItem::Delete => {
            view.tree.deleting = Some(key);
            confirm::open(ctx, delete_id());
        }
        MenuItem::Export => ask_export(view, shared, ctx, &key.collection),
        MenuItem::Compare => view.dialogs.compare(ctx, &key.collection),
        MenuItem::Run | MenuItem::Scan | MenuItem::Matrix => {
            let folder = folder_path(&engine::current(shared), &key);
            view.levels.open = false;
            view.runner.choose(&key.collection, &folder);
            // The send needs the shared handle itself: the tab does it.
            view.runner.scan_wanted = matches!(what, MenuItem::Scan);
        }
        MenuItem::Fuzz => {
            if let Kind::Request(id) = kind {
                view.levels.open = false;
                view.runner.choose(&key.collection, "");
                view.runner.fuzz_request = id;
                view.runner.reveal_fuzz = true;
            }
        }
        MenuItem::Send(target) => {
            if let Kind::Request(id) = kind {
                view.hand_over(shared, &key.collection, &id, target);
            }
        }
    }
}

/// Move what was dragged, and take its open tabs along.
fn dropped(view: &mut ApiView, shared: &net::Shared, from: &NodeKey, onto: usize, place: Place) {
    let Some(onto) = view.tree.rows.get(onto).map(|r| r.key.clone()) else {
        return;
    };
    if *from == onto {
        return;
    }
    let Some(ids) = move_node(shared, from, &onto, place) else {
        feedback::toast(feedback::Level::Warn, "It cannot be moved there");
        return;
    };
    for tab in &mut view.tabs {
        if tab.collection == from.collection && ids.contains(&tab.id) {
            tab.collection.clone_from(&onto.collection);
        }
    }
    // Positions have changed under the selection.
    view.tree.selected = None;
}

/// The delete question, the rename dialog and the two file choosers.
fn dialogs(
    view: &mut ApiView,
    shared: &net::Shared,
    toasts: &mut feedback::Toasts,
    ctx: &egui::Context,
) {
    if let Some(key) = view.tree.deleting.clone() {
        let confirmed = confirm::show(ctx, delete_id(), || confirm::Confirm {
            title: "Delete".into(),
            question: delete_question(&engine::current(shared), &key),
            detail: "The notice that follows can undo it.".into(),
            action: "Delete".into(),
        });
        if confirmed {
            view.tree.deleting = None;
            view.tree.selected = None;
            delete_node(shared, toasts, &key);
        }
    }
    if let Some((key, mut name)) = view.tree.renaming.take() {
        let mut open = true;
        let mut done = false;
        let mut cancel = false;
        use crate::dialog::WindowExt as _;
        crate::dialog::window("Rename")
            .resizable(false)
            .default_pos(theme::window_pos(ctx))
            .show_dialog(ctx, &mut open, |ui| {
                let field = ui.text_edit_singleline(&mut name);
                if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    done = true;
                }
                ui.horizontal(|ui| {
                    done |= ui.button("Rename").clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        if done && !name.trim().is_empty() {
            rename(shared, &key, name.trim());
        } else if open && !cancel {
            view.tree.renaming = Some((key, name));
        }
    }
    if let SaveChoice::Picked(path) = file_chooser::show_open(ctx, IMPORT) {
        import_file(shared, &path);
    }
    if let SaveChoice::Picked(path) = file_chooser::show_save(ctx, EXPORT)
        && let Some(collection) = view.tree.exporting.take()
    {
        export_file(shared, &collection, &path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: &str) -> Item {
        Item::Request(Box::new(SavedRequest {
            id: id.into(),
            name: id.into(),
            ..SavedRequest::default()
        }))
    }

    fn folder(name: &str, items: Vec<Item>) -> Item {
        Item::Folder(Folder {
            name: name.into(),
            items,
            ..Folder::default()
        })
    }

    fn names(items: &[Item]) -> Vec<String> {
        items
            .iter()
            .map(|i| match i {
                Item::Request(r) => r.name.clone(),
                Item::Folder(f) => format!("{}({})", f.name, names(&f.items).join(" ")),
            })
            .collect()
    }

    fn key(collection: &str, path: &[usize]) -> NodeKey {
        NodeKey {
            collection: collection.into(),
            path: path.to_vec(),
        }
    }

    fn shared() -> std::sync::Arc<net::Shared> {
        let shared = net::Shared::in_memory();
        change(&shared, |section| {
            engine::add_collection(
                section,
                Collection {
                    id: "one".into(),
                    items: vec![request("a"), request("b"), folder("f", vec![request("c")])],
                    ..Collection::default()
                },
            );
            engine::add_collection(
                section,
                Collection {
                    id: "two".into(),
                    ..Collection::default()
                },
            );
            Some(())
        });
        shared
    }

    fn held(shared: &net::Shared, at: usize) -> String {
        names(&engine::current(shared).collections[at].items).join(" ")
    }

    #[test]
    fn a_node_moves_within_its_list_and_into_a_folder() {
        let shared = shared();
        move_node(&shared, &key("one", &[0]), &key("one", &[1]), Place::After).unwrap();
        assert_eq!(held(&shared, 0), "b a f(c)");
        // The folder's place shifts when what was above it is taken out.
        move_node(&shared, &key("one", &[0]), &key("one", &[2]), Place::Into).unwrap();
        assert_eq!(held(&shared, 0), "a f(c b)");
        move_node(
            &shared,
            &key("one", &[1, 1]),
            &key("one", &[0]),
            Place::Before,
        )
        .unwrap();
        assert_eq!(held(&shared, 0), "b a f(c)");
    }

    #[test]
    fn a_folder_does_not_go_into_itself_and_a_collection_does_not_move() {
        let shared = shared();
        assert!(
            move_node(
                &shared,
                &key("one", &[2]),
                &key("one", &[2, 0]),
                Place::After
            )
            .is_none()
        );
        assert!(move_node(&shared, &key("one", &[]), &key("two", &[]), Place::Into).is_none());
        assert_eq!(held(&shared, 0), "a b f(c)");
    }

    #[test]
    fn a_folder_moved_to_another_collection_keeps_its_coverage() {
        let shared = shared();
        engine::mark(&shared, "one", &["c".to_string()], engine::Reached::Sent);
        let ids = move_node(&shared, &key("one", &[2]), &key("two", &[]), Place::Into).unwrap();
        assert_eq!(ids, ["c"]);
        assert_eq!(held(&shared, 1), "f(c)");
        let section = engine::current(&shared);
        assert!(
            section
                .coverage
                .contains_key(&engine::coverage_key("two", "c"))
        );
        assert!(
            !section
                .coverage
                .contains_key(&engine::coverage_key("one", "c"))
        );
    }
}
