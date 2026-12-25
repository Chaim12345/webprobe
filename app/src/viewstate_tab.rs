//! The "ViewState" view of the message editor: ASP.NET `__VIEWSTATE` and
//! `__EVENTVALIDATION` as a tree, with a statement of how the value is
//! protected, a field to change the value picked in the tree, and writing
//! it back with the MAC kept, removed or made again from the validation
//! key. Reading, writing and the MAC are in `webprobe_core::viewstate`;
//! this file is the view's state and its widgets.
//!
//! A pane offers the view only when its message holds such a field. The
//! fields are found once per message: a read-only pane keeps them with its
//! other caches, an editable one looks again only when its text changed.
//! A value is decoded when the view is first opened on it, not before.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::viewstate::{
    self as vs, Field, Found, MacAlg, MacKey, Protection, Reading, Row, Seal, ViewState,
};

use crate::theme;

/// The pane's view number for this tab (0 to 3 are Pretty to Render).
pub const VIEW: usize = 101;
/// The tab's name.
pub const LABEL: &str = "ViewState";

/// Most bytes of an editable message searched for fields.
pub const SCAN_MAX_BYTES: usize = 8 << 20;
/// Most rows of a tree laid out at once. A larger tree starts with its
/// branches closed.
const ROWS_MAX: usize = 50_000;
/// A tree with more values than this starts closed below its root.
const OPEN_AT_START_MAX: usize = 5_000;

/// The kinds a value can be given, as [`vs::Node::of_kind`] names them;
/// the first entry keeps the kind it has.
const KINDS: [&str; 12] = [
    "Keep its kind",
    "null",
    "string",
    "int",
    "bool",
    "int16",
    "byte",
    "char",
    "double",
    "single",
    "datetime",
    "binary",
];

/// The fields of the message a pane shows. A field cut off by the preview
/// limit is left out.
pub fn fields(shown: &[u8], clipped: bool) -> Found {
    let mut found = vs::find(shown);
    if clipped {
        found
            .fields
            .retain(|f| f.span.is_none_or(|(_, end)| end < shown.len()));
    }
    found
}

/// What goes after the data when the value is written, as picked.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum How {
    #[default]
    Keep,
    Remove,
    Sign,
}

impl How {
    const ALL: [(How, &'static str); 3] = [
        (How::Keep, "Keep the MAC as it is"),
        (How::Remove, "No MAC"),
        (How::Sign, "Sign with the validation key"),
    ];
}

/// What the tester typed; it stays when the message or field changes.
#[derive(Clone)]
struct Form {
    how: How,
    key: String,
    alg: MacAlg,
    /// The algorithm was picked by hand, so the MAC's length no longer
    /// sets it.
    alg_picked: bool,
    generator: String,
    /// The generator was typed, so the message's own no longer sets it.
    generator_typed: bool,
    user_key: String,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            how: How::Keep,
            key: String::new(),
            alg: MacAlg::Sha1,
            alg_picked: false,
            generator: String::new(),
            generator_typed: false,
            user_key: String::new(),
        }
    }
}

impl Form {
    fn mac_key(&self) -> Result<MacKey, String> {
        MacKey::from_hex(self.alg, &self.key, &self.generator, &self.user_key)
            .map_err(|e| e.to_string())
    }
}

/// The value being looked at and changed.
#[derive(Clone)]
struct Draft {
    /// The field's value the draft came from.
    value: String,
    reading: Reading,
    /// The tree as edited; `None` when the value did not read.
    state: Option<Box<ViewState>>,
    /// The passive check would report this value as having no MAC.
    scanner: bool,
    /// Paths whose open or closed state was flipped by a click.
    toggled: HashSet<Vec<usize>>,
    /// The tree starts closed below the root.
    starts_closed: bool,
    rows: Vec<Row>,
    rows_cut: bool,
    picked: Option<Vec<usize>>,
    text: String,
    kind: usize,
    edited: bool,
    note: String,
    /// The last value built in a read-only pane.
    built: Option<String>,
}

impl Draft {
    fn of(field: &Field) -> Self {
        let reading = vs::read(&field.value);
        let state = reading.state().cloned().map(Box::new);
        let mut draft = Draft {
            value: field.value.clone(),
            scanner: state.is_some() && vs::scanner_reports(field.value.trim()),
            starts_closed: state
                .as_ref()
                .is_some_and(|s| s.tree.len() > OPEN_AT_START_MAX),
            reading,
            state,
            toggled: HashSet::new(),
            rows: Vec::new(),
            rows_cut: false,
            picked: None,
            text: String::new(),
            kind: 0,
            edited: false,
            note: String::new(),
            built: None,
        };
        draft.lay_out();
        draft
    }

    /// The rows the tree shows, after a branch was opened or closed or a
    /// value changed.
    fn lay_out(&mut self) {
        let Some(state) = &self.state else {
            return;
        };
        let (toggled, starts_closed) = (&self.toggled, self.starts_closed);
        let closed =
            |path: &vs::Path| (starts_closed && !path.is_empty()) != toggled.contains(path);
        (self.rows, self.rows_cut) = state.tree.rows_up_to(ROWS_MAX, &closed);
    }

    fn is_closed(&self, path: &[usize]) -> bool {
        (self.starts_closed && !path.is_empty()) != self.toggled.contains(path)
    }

    fn toggle(&mut self, path: &[usize]) {
        if !self.toggled.remove(path) {
            self.toggled.insert(path.to_vec());
        }
        self.lay_out();
    }

    /// Pick the row at `path` for editing.
    fn pick(&mut self, path: &[usize]) {
        self.text = self
            .state
            .as_ref()
            .and_then(|s| s.tree.text_at(path))
            .unwrap_or_default();
        self.kind = 0;
        self.picked = Some(path.to_vec());
        self.note.clear();
    }

    /// Give the picked value the text and kind of the edit field.
    fn set_picked(&mut self) {
        let (Some(path), Some(state)) = (self.picked.clone(), self.state.as_mut()) else {
            return;
        };
        let kind = (self.kind > 0).then(|| KINDS[self.kind]);
        match state.tree.set_at(&path, kind, &self.text) {
            Ok(()) => {
                self.edited = true;
                self.kind = 0;
                self.note = "Changed in the tree. Write it to the message below.".into();
                self.lay_out();
            }
            Err(e) => self.note = e.to_string(),
        }
    }

    fn revert(&mut self) {
        self.state = self.reading.state().cloned().map(Box::new);
        self.edited = false;
        self.picked = None;
        self.built = None;
        self.note.clear();
        self.lay_out();
    }

    /// The field's new value as the form says to seal it.
    fn build(&self, form: &Form) -> Result<String, String> {
        let state = self.state.as_ref().ok_or("the value could not be read")?;
        let seal = match form.how {
            How::Keep => Seal::Keep,
            How::Remove => Seal::Remove,
            How::Sign => Seal::Sign(form.mac_key()?),
        };
        state.value(&seal).map_err(|e| e.to_string())
    }
}

/// The tab's state in one message pane.
#[derive(Clone, Default)]
pub struct Pane {
    /// An editable pane's text the fields were found in: (hash, length).
    seen: Option<(u64, usize)>,
    found: Arc<Found>,
    pick: usize,
    draft: Option<Box<Draft>>,
    form: Box<Form>,
}

/// Never prints what was typed: the validation key.
impl std::fmt::Debug for Pane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pane")
            .field("fields", &self.found.fields.len())
            .finish_non_exhaustive()
    }
}

impl Pane {
    /// A read-only pane's fields for this frame; whether there are any.
    pub fn show(&mut self, found: Arc<Found>) -> bool {
        if !Arc::ptr_eq(&self.found, &found) {
            self.found = found;
            self.draft = None;
        }
        self.has_fields()
    }

    /// An editable pane's text for this frame; whether it holds a field.
    pub fn scan(&mut self, text: &[u8]) -> bool {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut h);
        let seen = Some((h.finish(), text.len()));
        if self.seen != seen {
            self.seen = seen;
            let shown = &text[..text.len().min(SCAN_MAX_BYTES)];
            self.found = Arc::new(fields(shown, text.len() > SCAN_MAX_BYTES));
        }
        self.has_fields()
    }

    /// Whether the message looked at last holds a field.
    pub fn has_fields(&self) -> bool {
        !self.found.fields.is_empty()
    }

    /// The tab over a message that cannot be edited.
    pub fn read_only(&mut self, ui: &mut Ui, id: &str) {
        self.ui(ui, id, None);
    }

    /// The tab over an editable message: the new message when a value was
    /// written into it.
    pub fn editor(&mut self, ui: &mut Ui, id: &str, message: &[u8]) -> Option<Vec<u8>> {
        self.ui(ui, id, Some(message))
    }

    /// The draft of the field picked, made when it is first needed or when
    /// the field's value is no longer the one it came from.
    fn draft_of(&mut self, field: &Field) -> Box<Draft> {
        match self.draft.take() {
            Some(d) if d.value == field.value => d,
            _ => Box::new(Draft::of(field)),
        }
    }

    fn ui(&mut self, ui: &mut Ui, id: &str, message: Option<&[u8]>) -> Option<Vec<u8>> {
        let found = self.found.clone();
        self.pick = self.pick.min(found.fields.len().saturating_sub(1));
        let field = found.fields.get(self.pick)?;
        let mut write = None;
        ui.push_id((id, "viewstate"), |ui| {
            let width = (ui.clip_rect().width() - 28.0).max(200.0);
            ui.set_max_width(width);
            ui.horizontal(|ui| {
                if found.fields.len() > 1 {
                    egui::ComboBox::from_id_salt("field")
                        .selected_text(field.label())
                        .show_ui(ui, |ui| {
                            for (i, f) in found.fields.iter().enumerate() {
                                ui.selectable_value(&mut self.pick, i, f.label());
                            }
                        });
                } else {
                    ui.label(RichText::new(field.label()).strong());
                }
            });
            // A pick made just now shows on the next frame.
            let mut draft = self.draft_of(field);
            let form = &mut *self.form;
            if !form.generator_typed {
                form.generator = found.generator.clone().unwrap_or_default();
            }
            if !form.alg_picked
                && let Some(alg) = draft
                    .state
                    .as_ref()
                    .and_then(|s| MacAlg::by_len(s.trailer.len()))
            {
                form.alg = alg;
            }
            summary(ui, &found, &draft);
            if draft.state.is_some() {
                ui.separator();
                tree(ui, &mut draft, width);
                edit_field(ui, &mut draft, width);
                let editable = message.is_some() && field.span.is_some();
                if let Some(value) = write_back(ui, form, &mut draft, editable, message.is_some()) {
                    match message.and_then(|m| vs::replace(m, field, &value)) {
                        // An unchanged value is not rewritten.
                        _ if value == field.value.trim() => {
                            draft.note =
                                "The value is unchanged; the message was not rewritten.".into();
                        }
                        Some(new) => {
                            // The draft follows what was written.
                            let mut written = Draft::of(&Field {
                                value: value.clone(),
                                ..field.clone()
                            });
                            written.toggled = std::mem::take(&mut draft.toggled);
                            written.lay_out();
                            written.note = "Written into the message.".into();
                            *draft = written;
                            write = Some(new);
                        }
                        None => draft.note = "The field could not be written.".into(),
                    }
                }
            }
            if !draft.note.is_empty() {
                ui.label(RichText::new(&draft.note).color(theme::ink_dim()));
            }
            self.draft = Some(draft);
        });
        write
    }
}

/// What the value is and how it is protected.
fn summary(ui: &mut Ui, found: &Found, draft: &Draft) {
    if let Some(state) = &draft.state {
        ui.label(
            RichText::new(format!(
                "{}, {} values",
                state.format.label(),
                state.tree.len()
            ))
            .color(theme::ink_dim()),
        );
    }
    let colour = match draft.state.as_ref().map(|s| s.protection()) {
        Some(Protection::NoMac) => theme::warn(),
        Some(Protection::Mac(_)) => theme::good(),
        _ => theme::ink(),
    };
    ui.add(
        egui::Label::new(RichText::new(draft.reading.sentence(found.says_encrypted)).color(colour))
            .wrap(),
    );
    if draft.scanner {
        ui.label(
            RichText::new(
                "The passive check \"ASP.NET ViewState without MAC enabled\" reports this value.",
            )
            .color(theme::ink_dim()),
        );
    }
    if let Some(state) = &draft.state
        && !state.writes_back_exactly()
    {
        ui.label(
            RichText::new(
                "The sender spelled some numbers the long way: writing the value back changes those bytes, not what they mean.",
            )
            .color(theme::ink_dim()),
        );
    }
    if let Some(n) = &found.split {
        ui.label(
            RichText::new(format!(
                "__VIEWSTATEFIELDCOUNT is {n}: the state is split over several fields and this is only the first piece."
            ))
            .color(theme::warn()),
        );
    }
}

/// One row's text: what it is called, its kind and its value.
fn row_text(row: &Row) -> String {
    let mut text = String::new();
    if !row.label.is_empty() {
        text.push_str(&row.label);
        text.push_str(if row.label.starts_with('[') {
            " "
        } else {
            ": "
        });
    }
    text.push_str(row.kind);
    if let Some(t) = &row.type_name {
        text.push_str(" of ");
        text.push_str(t);
    }
    match &row.value {
        Some(v) if matches!(row.kind, "String" | "IndexedString" | "Formatted") => {
            text.push_str(&format!(" {v:?}"));
        }
        Some(v) => {
            text.push(' ');
            text.push_str(v);
        }
        None => text.push_str(&format!(" ({})", row.children)),
    }
    text
}

/// The tree. Only the rows inside the visible part of the pane are laid
/// out, so a large state costs what the screen shows.
fn tree(ui: &mut Ui, draft: &mut Draft, width: f32) {
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 6.0;
    let n = draft.rows.len();
    let top = ui.cursor().top();
    let clip = ui.clip_rect();
    let first = (((clip.top() - top) / row_h).floor().max(0.0) as usize).min(n);
    let last = (((clip.bottom() - top) / row_h).ceil().max(0.0) as usize).min(n);
    let mut toggle = None;
    let mut pick = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.add_space(first as f32 * row_h);
        for row in &draft.rows[first..last] {
            ui.allocate_ui_with_layout(
                egui::vec2(width, row_h),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.add_space(row.depth as f32 * 14.0);
                    let (mark, _) =
                        ui.allocate_exact_size(egui::vec2(14.0, row_h), egui::Sense::hover());
                    if row.children > 0 {
                        let closed = draft.is_closed(&row.path);
                        let hit = ui.interact(
                            mark,
                            ui.scope_id().with(("open", &row.path)),
                            egui::Sense::click(),
                        );
                        hit.widget_info(|| {
                            let verb = if closed { "Open" } else { "Close" };
                            egui::WidgetInfo::labeled(
                                egui::accesskit::Role::Button,
                                true,
                                format!("{verb} {}", row_text(row)),
                            )
                        });
                        let c = mark.center();
                        let points = if closed {
                            vec![
                                c + egui::vec2(-3.0, -4.0),
                                c + egui::vec2(3.0, 0.0),
                                c + egui::vec2(-3.0, 4.0),
                            ]
                        } else {
                            vec![
                                c + egui::vec2(-4.0, -3.0),
                                c + egui::vec2(4.0, -3.0),
                                c + egui::vec2(0.0, 3.0),
                            ]
                        };
                        ui.painter().add(egui::Shape::convex_polygon(
                            points,
                            theme::ink_dim(),
                            egui::Stroke::NONE,
                        ));
                        if hit.clicked() {
                            toggle = Some(row.path.clone());
                        }
                    }
                    let picked = draft.picked.as_deref() == Some(&row.path[..]);
                    let label = ui.add(
                        egui::Button::selectable(picked, RichText::new(row_text(row)).monospace())
                            .truncate(),
                    );
                    if label.clicked() {
                        pick = Some(row.path.clone());
                    }
                },
            );
        }
        ui.add_space((n - last) as f32 * row_h);
    });
    if draft.rows_cut {
        ui.label(
            RichText::new(format!(
                "Only the first {ROWS_MAX} rows are laid out. Close a branch to reach what follows."
            ))
            .color(theme::warn()),
        );
    }
    if let Some(path) = toggle {
        draft.toggle(&path);
    }
    if let Some(path) = pick {
        draft.pick(&path);
    }
}

/// The value picked in the tree, to change.
fn edit_field(ui: &mut Ui, draft: &mut Draft, width: f32) {
    ui.separator();
    let Some(path) = draft.picked.clone() else {
        ui.label(RichText::new("Pick a value in the tree to change it.").color(theme::ink_dim()));
        return;
    };
    let name = if path.is_empty() {
        "Value of the root".to_string()
    } else {
        format!("Value at {}", vs::path_text(&path))
    };
    ui.label(RichText::new(&name).strong());
    let out = ui.add(
        egui::TextEdit::multiline(&mut draft.text)
            .id_salt("value")
            .code_editor()
            .desired_width(width)
            .desired_rows(2),
    );
    out.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::MultilineTextInput, true, &name)
    });
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("kind")
            .selected_text(KINDS[draft.kind])
            .show_ui(ui, |ui| {
                for (i, kind) in KINDS.iter().enumerate() {
                    ui.selectable_value(&mut draft.kind, i, *kind);
                }
            });
        if ui.button("Set value").clicked() {
            draft.set_picked();
        }
        if ui
            .add_enabled(draft.edited, egui::Button::new("Revert edits"))
            .clicked()
        {
            draft.revert();
        }
    });
}

fn line_field(ui: &mut Ui, name: &str, text: &mut String, width: f32) -> bool {
    ui.horizontal(|ui| {
        ui.label(name);
        let out = ui.add(
            egui::TextEdit::singleline(text)
                .id_salt(name)
                .desired_width(width)
                .font(egui::TextStyle::Monospace),
        );
        out.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, name));
        out.changed()
    })
    .inner
}

/// The MAC choice and the button that writes the value. The new value when
/// it is to go into the message.
fn write_back(
    ui: &mut Ui,
    form: &mut Form,
    draft: &mut Draft,
    editable: bool,
    in_editor: bool,
) -> Option<String> {
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Write back").strong());
        for (how, label) in How::ALL {
            ui.radio_value(&mut form.how, how, label);
        }
    });
    ui.label(RichText::new("Validation key").strong());
    line_field(
        ui,
        "Key (hex, machineKey validationKey)",
        &mut form.key,
        320.0,
    );
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("algorithm")
            .selected_text(form.alg.label())
            .show_ui(ui, |ui| {
                for alg in MacAlg::ALL {
                    if ui
                        .selectable_value(&mut form.alg, alg, alg.label())
                        .clicked()
                    {
                        form.alg_picked = true;
                    }
                }
            });
        if line_field(ui, "Generator (hex)", &mut form.generator, 90.0) {
            form.generator_typed = true;
        }
    });
    line_field(
        ui,
        "ViewStateUserKey (if the page sets one)",
        &mut form.user_key,
        200.0,
    );
    let mut write = None;
    ui.horizontal(|ui| {
        let has_mac = draft.reading.state().is_some_and(|s| !s.trailer.is_empty());
        if ui
            .add_enabled(has_mac, egui::Button::new("Check the MAC"))
            .on_disabled_hover_text("The value has no MAC.")
            .clicked()
        {
            draft.note = match (form.mac_key(), draft.reading.state()) {
                (Ok(key), Some(state)) => match state.verify_any(&key) {
                    Some(alg) => {
                        form.alg = alg;
                        format!("The MAC verifies with this key ({}).", alg.label())
                    }
                    None => {
                        "The MAC does not verify with this key, generator and user key.".to_string()
                    }
                },
                (Err(e), _) => e,
                (_, None) => String::new(),
            };
        }
        let label = if editable {
            "Apply to message"
        } else {
            "Build value"
        };
        if ui.button(label).clicked() {
            match draft.build(form) {
                Ok(value) if editable => write = Some(value),
                Ok(value) => {
                    draft.note = if value == draft.value.trim() {
                        "The value is unchanged.".into()
                    } else if in_editor {
                        "The field sits in a compressed or chunked body: copy the new value below."
                            .into()
                    } else {
                        "New value below.".into()
                    };
                    draft.built = Some(value);
                }
                Err(e) => draft.note = e,
            }
        }
    });
    if let Some(built) = &draft.built {
        ui.horizontal(|ui| {
            ui.label(RichText::new("New value").strong());
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(built.clone());
            }
        });
        ui.add(egui::Label::new(RichText::new(built).monospace()).wrap());
    }
    write
}

#[cfg(test)]
#[path = "viewstate_tab_tests.rs"]
mod tests;
