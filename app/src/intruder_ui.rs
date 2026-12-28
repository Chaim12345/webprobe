//! Intruder UI pieces that sit beside `ui::intruder`: the configuration
//! panels of the payload types added for C-03, the Resource pool and
//! Settings docks (C-05/C-06) and the attack results window (C-05..C-07).
//! The logic lives in `intruder` and `intruder_run`; this file only draws.

use crate::dialog::WindowExt as _;
use crate::intruder_counts::{COUNTING, SetCount};
use crate::view_menu::{ViewMenu, exchange};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use webprobe_core::redirect_follow::FollowMode;

use crate::sync::Mutex;

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::intruder::{self, PayloadSource};
use crate::intruder_run::{
    self as run, AttackSettings, ExtractEnd, ExtractItem, ExtractStart, ResultRow, RunState,
};
use crate::theme;

/// (generator / processor calls into the sidecar): its result, and the
/// flag Stop sets so it never starts.
/// What preparing an attack came to.
pub(crate) enum Prepared {
    /// It runs; the sources come back with the payloads extensions made.
    Started(Arc<RunState>, Vec<PayloadSource>),
    /// Nothing is sent yet: it would send this many requests.
    Ask(usize),
}

/// An attack of more than `REQUEST_LIMIT` requests, waiting for a yes.
pub struct LargeAttack {
    request: String,
    total: usize,
    shown: bool,
}

type Preparing = (
    std::sync::mpsc::Receiver<Result<(Prepared, String), String>>,
    Arc<std::sync::atomic::AtomicBool>,
);

/// Intruder state that is not part of the original `App` fields.
pub struct IntruderExtra {
    pub settings: AttackSettings,
    pub run: Option<Arc<RunState>>,
    /// Grep - Match "Add" field.
    pub match_new: String,
    /// Grep - Match "Paste" asked for the clipboard; take the next Paste event.
    pub match_paste_pending: bool,
    /// Grep - Extract item being defined.
    pub extract_form: ExtractForm,
    pub csv_path: String,
    /// An attack whose extension payloads are being made off the UI thread
    /// (generator / processor calls into the sidecar): its result, and the
    /// flag Stop sets so it never starts.
    pub(crate) preparing: Option<Preparing>,
    /// The high-rate attack's window (ledger NX-18, NX-19).
    pub fast: crate::fast_send_ui::FastSendView,
    /// The attack [`large_attack_dialog`] asks about.
    pub large: Option<LargeAttack>,
    /// The Payload processing "Add" row (#891).
    pub rule_draft: RuleDraft,
    /// What the Payloads panel shows, counted once for each change
    /// ([`crate::intruder_counts`]).
    pub(crate) counts: std::cell::RefCell<crate::intruder_counts::CountCache>,
    /// A list file being read for "Load ...".
    pub(crate) loading: Option<crate::intruder_counts::ListLoad>,
}

/// The rule the Payload processing "Add" row is making (#891): its type
/// (an index into [`RULE_KINDS`]) and up to two fields.
#[derive(Default)]
pub struct RuleDraft {
    pub kind: usize,
    pub a: String,
    pub b: String,
    /// Why the last Add was refused (an invalid regex, a bad number).
    pub error: Option<String>,
    /// The rule (set, index) the row is editing; `None` adds a new one.
    pub editing: Option<(usize, usize)>,
}

/// The draft that makes `rule` again (the inverse of [`draft_rule`]): what
/// Edit loads into the row.
pub fn rule_draft_of(rule: &intruder::Processor) -> RuleDraft {
    use intruder::Processor as P;
    let (kind, a, b) = match rule {
        P::AddPrefix(t) => (0, t.clone(), String::new()),
        P::AddSuffix(t) => (1, t.clone(), String::new()),
        P::MatchReplace { regex, replacement } => (2, regex.clone(), replacement.clone()),
        // A rule saved before #1118 (start and end offsets) loads as Burp's
        // offset and length when it can; otherwise as its start only.
        P::Substring { start, end } => match (usize::try_from(*start), usize::try_from(*end)) {
            (Ok(s), Ok(e)) if e >= s => (3, s.to_string(), (e - s).to_string()),
            _ => (3, start.max(&0).to_string(), String::new()),
        },
        P::SubstringLen { offset, length } => (3, offset.to_string(), length.to_string()),
        P::ReverseSubstring { offset, length } => (18, offset.to_string(), length.to_string()),
        P::AddRaw { before: true } => (19, String::new(), String::new()),
        P::AddRaw { before: false } => (20, String::new(), String::new()),
        P::UrlDecode => (21, String::new(), String::new()),
        P::HtmlDecode => (22, String::new(), String::new()),
        P::HexDecode => (23, String::new(), String::new()),
        P::ReplaceBase => (24, String::new(), String::new()),
        P::ReplaceCollaborator {
            regex,
            include_location,
        } => (
            if *include_location { 26 } else { 25 },
            regex.clone(),
            String::new(),
        ),
        P::InvokeExtension { processor } => (27, processor.clone(), String::new()),
        P::Reverse => (4, String::new(), String::new()),
        P::Lowercase => (5, String::new(), String::new()),
        P::Uppercase => (6, String::new(), String::new()),
        P::Base64Encode => (7, String::new(), String::new()),
        P::Base64Decode => (8, String::new(), String::new()),
        P::UrlEncodeAll => (9, String::new(), String::new()),
        P::UrlEncodeKey => (10, String::new(), String::new()),
        P::HtmlEncode => (11, String::new(), String::new()),
        P::UrlEncodeAllUnicode => (32, String::new(), String::new()),
        P::HtmlEncodeAll => (33, String::new(), String::new()),
        P::HtmlEncodeAllNumeric => (34, String::new(), String::new()),
        P::HtmlEncodeAllHex => (35, String::new(), String::new()),
        P::Propername => (36, String::new(), String::new()),
        P::ProperNameKeep => (37, String::new(), String::new()),
        P::Hash(name) => (
            38 + MORE_HASHES.iter().position(|h| h == name).unwrap_or(0),
            String::new(),
            String::new(),
        ),
        P::HexEncode => (12, String::new(), String::new()),
        P::Constructed(platform) => (
            28 + intruder::Platform::ALL
                .iter()
                .position(|p| p == platform)
                .unwrap_or(0),
            String::new(),
            String::new(),
        ),
        P::Md5 => (13, String::new(), String::new()),
        P::Sha1 => (14, String::new(), String::new()),
        P::Sha256 => (15, String::new(), String::new()),
        P::SkipIfMatches { regex } => (16, regex.clone(), String::new()),
        P::MakeUnique { max } => (17, max.to_string(), String::new()),
    };
    RuleDraft {
        kind,
        a,
        b,
        ..RuleDraft::default()
    }
}

/// The rule types of Burp's "Add payload processing rule" dialog that
/// WebProbe runs, in its order.
pub const RULE_KINDS: [&str; 50] = [
    "Add prefix",
    "Add suffix",
    "Match/replace",
    "Substring",
    "Reverse",
    "Modify case: lower",
    "Modify case: upper",
    "Encode: Base64-encode",
    "Decode: Base64-decode",
    "Encode: URL-encode all characters",
    "Encode: URL-encode key characters",
    "Encode: HTML-encode key characters",
    "Encode: ASCII hex",
    "Hash: MD5",
    "Hash: SHA-1",
    "Hash: SHA-256",
    "Skip if matches regex",
    "Make unique",
    "Reverse substring",
    "Add raw payload: before",
    "Add raw payload: after",
    "Decode: URL-decode",
    "Decode: HTML-decode",
    "Decode: ASCII hex",
    "Replace placeholder with base value",
    "Replace placeholder with Collaborator payload",
    "Replace placeholder with Collaborator payload (with server location)",
    "Invoke Burp extension",
    "Encode: Convert to JavaScript constructed string",
    "Encode: Convert to Microsoft SQL Server constructed string",
    "Encode: Convert to Oracle constructed string",
    "Encode: Convert to MySQL constructed string",
    "Encode: URL-encode all characters (Unicode)",
    "Encode: HTML-encode all characters",
    "Encode: HTML-encode all characters (numeric entities)",
    "Encode: HTML-encode all characters (hex entities)",
    "Modify case: Propername",
    "Modify case: ProperName",
    "Hash: MD2",
    "Hash: SHA-224",
    "Hash: SHA-384",
    "Hash: SHA-512",
    "Hash: SHA-512/224",
    "Hash: SHA-512/256",
    "Hash: SHA3-224",
    "Hash: SHA3-256",
    "Hash: SHA3-384",
    "Hash: SHA3-512",
    "Hash: SHAKE128-256",
    "Hash: SHAKE256-512",
];

/// The Hash rules after MD5, SHA-1 and SHA-256, in Burp's list order; their
/// kinds start at 38.
const MORE_HASHES: [&str; 12] = [
    "MD2",
    "SHA-224",
    "SHA-384",
    "SHA-512",
    "SHA-512/224",
    "SHA-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SHAKE128-256",
    "SHAKE256-512",
];

/// The labels of the fields a rule type takes ("" for none).
fn rule_fields(kind: usize) -> (&'static str, &'static str) {
    match kind {
        0 | 1 => ("Text", ""),
        2 => ("Match regex", "Replace with"),
        3 | 18 => ("Offset", "Length"),
        25 | 26 => ("Placeholder regex", ""),
        27 => ("Payload processor", ""),
        16 => ("Regex", ""),
        17 => ("At most (0: no limit)", ""),
        _ => ("", ""),
    }
}

/// The rule the draft describes, or why it cannot be added: an invalid regex
/// is refused here, as Burp's dialog refuses it (#919 c).
pub fn draft_rule(d: &RuleDraft) -> Result<intruder::Processor, String> {
    use intruder::Processor as P;
    let regex = |r: &str| {
        intruder::check_regex(r)
            .map(|_| r.to_string())
            .map_err(|e| format!("Invalid regex: {e}"))
    };
    let number = |t: &str, what: &str| {
        t.trim()
            .parse::<i64>()
            .map_err(|_| format!("{what} must be a whole number"))
    };
    let count = |t: &str, what: &str| {
        t.trim()
            .parse::<usize>()
            .map_err(|_| format!("{what} must be 0 or more"))
    };
    Ok(match d.kind {
        0 => P::AddPrefix(d.a.clone()),
        1 => P::AddSuffix(d.a.clone()),
        2 => P::MatchReplace {
            regex: regex(&d.a)?,
            replacement: d.b.clone(),
        },
        3 => P::SubstringLen {
            offset: count(&d.a, "Offset")?,
            length: count(&d.b, "Length")?,
        },
        18 => P::ReverseSubstring {
            offset: count(&d.a, "Offset")?,
            length: count(&d.b, "Length")?,
        },
        19 => P::AddRaw { before: true },
        20 => P::AddRaw { before: false },
        21 => P::UrlDecode,
        22 => P::HtmlDecode,
        23 => P::HexDecode,
        24 => P::ReplaceBase,
        25 | 26 => P::ReplaceCollaborator {
            regex: regex(&d.a)?,
            include_location: d.kind == 26,
        },
        27 => {
            let processor = d.a.trim();
            if processor.is_empty() {
                return Err("Name the extension's payload processor".into());
            }
            P::InvokeExtension {
                processor: processor.to_string(),
            }
        }
        4 => P::Reverse,
        5 => P::Lowercase,
        6 => P::Uppercase,
        7 => P::Base64Encode,
        8 => P::Base64Decode,
        9 => P::UrlEncodeAll,
        10 => P::UrlEncodeKey,
        11 => P::HtmlEncode,
        32 => P::UrlEncodeAllUnicode,
        33 => P::HtmlEncodeAll,
        34 => P::HtmlEncodeAllNumeric,
        35 => P::HtmlEncodeAllHex,
        36 => P::Propername,
        37 => P::ProperNameKeep,
        k @ 38..50 => P::Hash(MORE_HASHES[k - 38].to_string()),
        12 => P::HexEncode,
        28..=31 => P::Constructed(intruder::Platform::ALL[d.kind - 28]),
        13 => P::Md5,
        14 => P::Sha1,
        15 => P::Sha256,
        16 => P::SkipIfMatches {
            regex: regex(&d.a)?,
        },
        17 => P::MakeUnique {
            max: if d.a.trim().is_empty() {
                0
            } else {
                usize::try_from(number(&d.a, "At most")?)
                    .map_err(|_| "At most must be 0 or more".to_string())?
            },
        },
        _ => return Err("Choose a rule type".into()),
    })
}

/// Payloads tab, "Payload processing" for set `set_n` (#891): the set's
/// ordered rules, each with Enabled, Edit, Up, Down and Remove, and an Add
/// row (Update while a rule is being edited).
pub fn processing_rules_panel(ui: &mut Ui, app: &mut App, set_n: usize) {
    ui.add_space(10.0);
    ui.label(
        RichText::new("Payload processing")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    ui.label(
        RichText::new(
            "You can define rules to perform various processing tasks on each payload before it is used.",
        )
        .size(12.0)
        .color(theme::ink_dim()),
    );
    if app.intr.rules.len() <= set_n {
        app.intr.rules.resize(set_n + 1, Vec::new());
    }
    let rules = &mut app.intr.rules[set_n];
    let d = &mut app.intr.x.rule_draft;
    enum Act {
        Edit(usize),
        Up(usize),
        Down(usize),
        Remove(usize),
    }
    let mut act = None;
    let count = rules.len();
    for (k, rule) in rules.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.checkbox(&mut rule.enabled, "").on_hover_text("Enabled");
            ui.label(RichText::new(rule.rule.label()).size(12.0));
            if ui.small_button("Edit").clicked() {
                act = Some(Act::Edit(k));
            }
            if ui
                .add_enabled(k > 0, egui::Button::new("Up").small())
                .clicked()
            {
                act = Some(Act::Up(k));
            }
            if ui
                .add_enabled(k + 1 < count, egui::Button::new("Down").small())
                .clicked()
            {
                act = Some(Act::Down(k));
            }
            if ui.small_button("Remove").clicked() {
                act = Some(Act::Remove(k));
            }
        });
    }
    // The row being edited follows its rule when the list moves.
    let editing = d.editing.filter(|(s, _)| *s == set_n).map(|(_, k)| k);
    let moved = |from: usize, to: usize| match editing {
        Some(e) if e == from => Some(to),
        Some(e) if e == to => Some(from),
        other => other,
    };
    match act {
        Some(Act::Edit(k)) => {
            *d = rule_draft_of(&rules[k].rule);
            d.editing = Some((set_n, k));
        }
        Some(Act::Up(k)) => {
            rules.swap(k, k - 1);
            d.editing = moved(k, k - 1).map(|e| (set_n, e)).or(d.editing);
        }
        Some(Act::Down(k)) => {
            rules.swap(k, k + 1);
            d.editing = moved(k, k + 1).map(|e| (set_n, e)).or(d.editing);
        }
        Some(Act::Remove(k)) => {
            rules.remove(k);
            if let Some(e) = editing {
                d.editing = match e.cmp(&k) {
                    std::cmp::Ordering::Equal => None,
                    std::cmp::Ordering::Greater => Some((set_n, e - 1)),
                    std::cmp::Ordering::Less => Some((set_n, e)),
                };
            }
        }
        None => {}
    }
    let editing = d
        .editing
        .filter(|(s, k)| *s == set_n && *k < rules.len())
        .map(|(_, k)| k);
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("intr_rule_kind")
            .selected_text(RULE_KINDS[d.kind.min(RULE_KINDS.len() - 1)])
            .show_ui(ui, |ui| {
                for (i, name) in RULE_KINDS.iter().enumerate() {
                    ui.selectable_value(&mut d.kind, i, *name);
                }
            });
        let (fa, fb) = rule_fields(d.kind);
        if !fa.is_empty() {
            ui.add(
                egui::TextEdit::singleline(&mut d.a)
                    .hint_text(fa)
                    .desired_width(140.0),
            );
        }
        if !fb.is_empty() {
            ui.add(
                egui::TextEdit::singleline(&mut d.b)
                    .hint_text(fb)
                    .desired_width(140.0),
            );
        }
        if ui
            .button(if editing.is_some() { "Update" } else { "Add" })
            .clicked()
        {
            match draft_rule(d) {
                // Update keeps the rule's place and its Enabled box.
                Ok(rule) => {
                    match editing {
                        Some(k) => rules[k].rule = rule,
                        None => rules.push(intruder::ProcessingRule::new(rule)),
                    }
                    *d = RuleDraft {
                        kind: d.kind,
                        ..RuleDraft::default()
                    };
                }
                Err(e) => d.error = Some(e),
            }
        }
        if editing.is_some() && ui.button("Cancel").clicked() {
            *d = RuleDraft::default();
        }
    });
    if let Some(e) = &d.error {
        ui.label(RichText::new(e).size(12.0).color(crate::theme::bad()));
    }
}

impl Default for IntruderExtra {
    fn default() -> Self {
        Self {
            settings: AttackSettings::default(),
            run: None,
            match_new: String::new(),
            match_paste_pending: false,
            extract_form: ExtractForm::default(),
            csv_path: std::env::temp_dir()
                .join("intruder-results.csv")
                .to_string_lossy()
                .into_owned(),
            preparing: None,
            fast: crate::fast_send_ui::FastSendView::default(),
            large: None,
            rule_draft: RuleDraft::default(),
            counts: Default::default(),
            loading: None,
        }
    }
}

/// The Save as CSV / XML file chooser's id (a history window adds its salt).
const CSV_EXPORT_ID: &str = "intruder_csv_export";

/// #1253: the state of one attack's results window: open, the selected
/// row, the table (column widths, sort and its cached row order) and the
/// request / response panes. The shown Intruder tab owns one for its
/// attack; each attack in the history owns its own.
pub struct AttackWindow {
    pub open: bool,
    pub row_sel: Option<usize>,
    /// Which of the selected row's exchanges is shown, when it followed
    /// redirections; `None` for the last, which the table is of.
    pub exchange: Option<usize>,
    pub req_pane: crate::msgpane::PaneState,
    pub resp_pane: crate::msgpane::PaneState,
    pub table: crate::table::TableState,
    /// Cached sort: (rows, column, ascending) -> row order.
    order_key: (usize, usize, bool),
    order: Vec<usize>,
    /// When the order was last computed: while an attack adds rows, a sorted
    /// table is re-sorted at most twice a second (new rows go at the end in
    /// between) instead of every frame.
    order_at: Option<std::time::Instant>,
    /// Rows were appended unsorted and still need a sort.
    order_dirty: bool,
    /// The result columns the table state was made for: a new attack of
    /// another shape starts from the default widths and sort.
    shape: Vec<String>,
}

impl Default for AttackWindow {
    fn default() -> Self {
        Self {
            open: false,
            row_sel: None,
            exchange: None,
            req_pane: crate::msgpane::PaneState::default(),
            resp_pane: crate::msgpane::PaneState::default(),
            table: crate::table::TableState::sorted(),
            order_key: (usize::MAX, usize::MAX, false),
            order: Vec::new(),
            order_at: None,
            order_dirty: false,
            shape: Vec::new(),
        }
    }
}

impl AttackWindow {
    /// A closed window for the next attack that keeps this one's column
    /// widths, hidden columns and sort.
    pub fn same_layout(&self) -> Self {
        Self {
            table: self.table.clone(),
            shape: self.shape.clone(),
            ..Self::default()
        }
    }

    /// A new attack's rows: the selection and the cached order go.
    fn reset_rows(&mut self) {
        self.order_key = (usize::MAX, usize::MAX, false);
        self.row_sel = None;
    }
}

/// The fields of Burp's "Define extract grep item" dialog (burp.Zh5c).
#[derive(Clone)]
pub struct ExtractForm {
    pub regex_mode: bool,
    pub start_after: bool,
    pub start_expr: String,
    pub start_offset: usize,
    pub end_delim: bool,
    pub end_expr: String,
    pub end_len: usize,
    pub regex: String,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

impl Default for ExtractForm {
    fn default() -> Self {
        Self {
            regex_mode: false,
            start_after: true,
            start_expr: String::new(),
            start_offset: 0,
            end_delim: true,
            end_expr: String::new(),
            end_len: 10,
            regex: String::new(),
            case_sensitive: false,
            exclude_headers: false,
        }
    }
}

impl ExtractForm {
    fn item(&self) -> ExtractItem {
        ExtractItem {
            start: if self.start_after {
                ExtractStart::After(self.start_expr.clone())
            } else {
                ExtractStart::Offset(self.start_offset)
            },
            end: if self.end_delim {
                ExtractEnd::Delimiter(self.end_expr.clone())
            } else {
                ExtractEnd::Length(self.end_len)
            },
            regex: if self.regex_mode {
                Some(self.regex.clone())
            } else {
                None
            },
            case_sensitive: self.case_sensitive,
            exclude_headers: self.exclude_headers,
        }
    }
}

fn note(ui: &mut Ui, t: &str) {
    ui.label(RichText::new(t).size(12.0).color(theme::ink_dim()));
    ui.add_space(6.0);
}

fn heading(ui: &mut Ui, t: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(t).strong().size(13.0).color(theme::ink()));
    ui.add_space(2.0);
}

fn row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [150.0, 20.0],
            egui::Label::new(RichText::new(label).size(12.5).color(theme::ink())),
        );
        add(ui);
    });
}

/// A list of strings edited as text, one per line. `split('\n')` keeps the
/// trailing empty line, so Enter starts a new item; generation skips blanks.
fn list_editor(ui: &mut Ui, items: &mut Vec<String>, rows: usize) {
    let mut text = items.join("\n");
    let r = egui::Frame::NONE
        .stroke(egui::Stroke::new(1.0_f32, theme::line()))
        .fill(theme::surface())
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut text)
                    .font(egui::TextStyle::Monospace)
                    .desired_rows(rows)
                    .desired_width(ui.available_width() - 8.0)
                    .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2))),
            )
        });
    if r.inner.changed() {
        *items = text.split('\n').map(str::to_string).collect();
    }
}

/// "Base value of payload position" / "Specific string:" radio pair.
fn base_choice(ui: &mut Ui, label: &str, base: &mut Option<String>) {
    row(ui, label, |ui| {
        if ui
            .radio(base.is_none(), "Base value of payload position")
            .clicked()
        {
            *base = None;
        }
    });
    row(ui, "", |ui| {
        if ui.radio(base.is_some(), "Specific string:").clicked() && base.is_none() {
            *base = Some(String::new());
        }
        let mut text = base.clone().unwrap_or_default();
        if ui
            .add_enabled(
                base.is_some(),
                egui::TextEdit::singleline(&mut text).desired_width(150.0),
            )
            .changed()
        {
            *base = Some(text);
        }
    });
}

fn format_choice(ui: &mut Ui, hex: &mut bool) {
    row(ui, "Format of original data:", |ui| {
        ui.radio_value(hex, false, "Literal value");
        ui.radio_value(hex, true, "Encoded as ASCII hex");
    });
}

/// Configuration panels for the payload types added in C-03 (the older types
/// keep their panels in `ui::payload_source_config`). Labels and help text
/// are Burp's (burp.Zrvj, Zrvh, Zrvg, Zrvr, Zrv6, Zrvp, Zrve).
/// "Extension-generated": pick one of the generators the loaded
/// extensions registered (Montoya `registerPayloadGeneratorProvider`).
pub fn extension_source_config(ui: &mut Ui, provider: &mut String, names: &[String]) {
    note(
        ui,
        "This payload type invokes a Burp extension to generate payloads.",
    );
    row(ui, "Selected generator:", |ui| {
        let shown = if provider.is_empty() {
            "Select generator ..."
        } else {
            provider.as_str()
        };
        egui::ComboBox::from_id_salt("intr_ext_gen")
            .selected_text(shown.to_string())
            .width(230.0)
            .show_ui(ui, |ui| {
                for n in names {
                    ui.selectable_value(provider, n.clone(), n);
                }
            });
    });
    if names.is_empty() {
        note(
            ui,
            "No loaded extension has registered a payload generator.",
        );
    }
}

pub fn source_config(ui: &mut Ui, src: &mut PayloadSource) {
    match src {
        PayloadSource::CustomIterator { lists, separators } => {
            note(
                ui,
                "This payload type lets you configure multiple lists of items, and generate payloads using all permutations of items in the lists.",
            );
            lists.resize(8, Vec::new());
            separators.resize(8, String::new());
            let id = ui.scope_id().with("intr_ci_pos");
            let mut pos: usize = ui.data(|d| d.get_temp(id)).unwrap_or(0);
            row(ui, "Position:", |ui| {
                egui::ComboBox::from_id_salt("intr_ci_pos")
                    .selected_text((pos + 1).to_string())
                    .show_ui(ui, |ui| {
                        for k in 0..8 {
                            ui.selectable_value(&mut pos, k, (k + 1).to_string());
                        }
                    });
                if ui
                    .button("Clear all")
                    .on_hover_text("Clear all items and separators from all positions")
                    .clicked()
                {
                    lists.iter_mut().for_each(Vec::clear);
                    separators.iter_mut().for_each(String::clear);
                }
            });
            ui.data_mut(|d| d.insert_temp(id, pos));
            list_editor(ui, &mut lists[pos], 6);
            row(ui, &format!("Separator for position {}:", pos + 1), |ui| {
                ui.add(egui::TextEdit::singleline(&mut separators[pos]).desired_width(120.0));
            });
        }
        PayloadSource::CharacterSubstitution {
            items,
            rules,
            case_sensitive,
        } => {
            note(
                ui,
                "This payload type lets you configure a list of strings and apply various character substitutions to each item.",
            );
            list_editor(ui, items, 5);
            heading(ui, "Character substitutions");
            rules.resize(16, (String::new(), String::new()));
            egui::Grid::new("intr_cs_grid")
                .num_columns(4)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    for (k, (from, to)) in rules.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(from)
                                    .char_limit(1)
                                    .desired_width(18.0),
                            );
                            ui.label(">");
                            ui.add(
                                egui::TextEdit::singleline(to)
                                    .char_limit(1)
                                    .desired_width(18.0),
                            );
                        });
                        if k % 4 == 3 {
                            ui.end_row();
                        }
                    }
                });
            ui.checkbox(case_sensitive, "Case sensitive match");
        }
        PayloadSource::RecursiveGrep {
            initial,
            extract_index,
            stop_on_duplicate,
        } => {
            note(
                ui,
                "This payload type lets you extract each payload from the response to the previous request in the attack. It is useful in some situations where you need to work recursively to extract useful data or deliver an exploit. Extract grep items can be defined in the Settings tab.",
            );
            ui.label(
                RichText::new("Select the \"extract grep\" item from which to derive payloads:")
                    .size(12.5)
                    .color(theme::ink()),
            );
            let mut shown = *extract_index + 1;
            row(ui, "Extract grep item:", |ui| {
                ui.add(egui::DragValue::new(&mut shown).range(1..=64));
            });
            *extract_index = shown - 1;
            row(ui, "Initial payload for first request:", |ui| {
                ui.add(egui::TextEdit::singleline(initial).desired_width(170.0));
            });
            ui.checkbox(stop_on_duplicate, "Stop if duplicate payload found");
        }
        PayloadSource::BitFlipper { base, hex, mask } => {
            note(
                ui,
                "This payload type operates on an input and modifies the value of each bit position in turn. It can sometimes be used to meaningfully modify the decrypted values of CBC-encrypted data, and potentially interfere with application logic.",
            );
            base_choice(ui, "Operate on:", base);
            format_choice(ui, hex);
            ui.label(
                RichText::new("Select bits to flip:")
                    .size(12.5)
                    .color(theme::ink()),
            );
            ui.horizontal_wrapped(|ui| {
                for bit in 0..8u8 {
                    let label = match bit {
                        0 => "1 (LSB)".to_string(),
                        7 => "8 (MSB)".to_string(),
                        b => (b + 1).to_string(),
                    };
                    let mut on = *mask & (1 << bit) != 0;
                    if ui.checkbox(&mut on, label).changed() {
                        *mask ^= 1 << bit;
                    }
                }
            });
        }
        PayloadSource::UsernameGenerator {
            items,
            max_per_item,
        } => {
            note(
                ui,
                "This payload type lets you configure a list of names or email addresses, and derives potential usernames from these using various common schemes. You can enter items as \"firstname lastname\" or \"firstname.lastname@example.org\".",
            );
            list_editor(ui, items, 5);
            row(ui, "Maximum payloads per item:", |ui| {
                ui.add(egui::DragValue::new(max_per_item).range(1..=100_000));
            });
        }
        PayloadSource::EcbBlockShuffler {
            base,
            hex,
            block_size,
            extra,
        } => {
            note(
                ui,
                "This payload type can be used to shuffle blocks of ciphertext in ECB-encrypted data, so as to meaningfully modify the decrypted cleartext and potentially interfere with application logic. You can optionally supply a list of encrypted strings that use the same cipher and key, to provide additional blocks for shuffling into the original data.",
            );
            base_choice(ui, "Encrypted data to shuffle:", base);
            format_choice(ui, hex);
            row(ui, "Block size (usually 8 or 16):", |ui| {
                ui.add(egui::DragValue::new(block_size).range(1..=1024));
            });
            ui.label(
                RichText::new("Additional encrypted strings - optional")
                    .size(12.5)
                    .color(theme::ink()),
            );
            list_editor(ui, extra, 4);
        }
        PayloadSource::IllegalUnicode { .. } => {
            note(
                ui,
                "This payload type can be used to generate illegal Unicode representations of characters. It is sometimes effective in bypassing filters designed to block certain characters. See the full help for details of each option.",
            );
            let encodings = src.illegal_encodings().len();
            let PayloadSource::IllegalUnicode {
                items,
                match_char,
                replace_char,
                max_bytes,
                max_encodings,
                illegal_utf8,
                utf8_permute,
                illegal_hex,
                hex_permute,
                percent_prefix,
                lowercase,
            } = src
            else {
                return;
            };
            heading(ui, "Match / replace in list items");
            list_editor(ui, items, 4);
            row(ui, "Match character:", |ui| {
                ui.add(
                    egui::TextEdit::singleline(match_char)
                        .char_limit(1)
                        .desired_width(24.0),
                );
            });
            row(ui, "Replace with encodings of:", |ui| {
                ui.add(
                    egui::TextEdit::singleline(replace_char)
                        .char_limit(1)
                        .desired_width(24.0),
                );
            });
            row(ui, "Stop at maximum:", |ui| {
                ui.add(egui::DragValue::new(max_encodings).range(1..=1_000_000));
            });
            heading(ui, "Overlong UTF-8 encodings");
            row(ui, "Maximum length:", |ui| {
                egui::ComboBox::from_id_salt("intr_iu_len")
                    .selected_text(format!(
                        "{max_bytes} byte{}",
                        if *max_bytes == 1 { "" } else { "s" }
                    ))
                    .show_ui(ui, |ui| {
                        for n in 1..=6u8 {
                            ui.selectable_value(
                                max_bytes,
                                n,
                                format!("{n} byte{}", if n == 1 { "" } else { "s" }),
                            );
                        }
                    });
            });
            heading(ui, "Illegal UTF-8 continuation bytes");
            ui.checkbox(illegal_utf8, "Do illegal UTF-8");
            ui.add_enabled(
                *illegal_utf8,
                egui::Checkbox::new(
                    utf8_permute,
                    "Maximize permutations in multi-byte encodings",
                ),
            );
            heading(ui, "Illegal hex characters");
            ui.checkbox(illegal_hex, "Do illegal hex");
            ui.add_enabled(
                *illegal_hex,
                egui::Checkbox::new(hex_permute, "Maximize permutations in multi-byte encodings"),
            );
            heading(ui, "Hex formatting");
            ui.checkbox(percent_prefix, "Add % prefix before each byte");
            ui.checkbox(lowercase, "Use lower case alpha characters");
            heading(ui, "Total encodings");
            row(ui, "Estimated encodings:", |ui| {
                ui.label(encodings.to_string());
            });
        }
        PayloadSource::CopyOtherPayload { from_position } => {
            note(
                ui,
                "This payload type copies the value of the current payload at another payload position. It can be used with attack types that have multiple payload sets.",
            );
            row(ui, "Copy from position:", |ui| {
                ui.add(egui::DragValue::new(from_position).range(1..=64));
            });
        }
        _ => {}
    }
}

/// The muted line under a payload configuration panel.
pub fn generated_note(src: &PayloadSource, count: &SetCount) -> String {
    if let Some(e) = &count.error {
        return e.clone();
    }
    match src {
        PayloadSource::RecursiveGrep { .. } => {
            "Payloads are generated from responses while the attack runs".into()
        }
        PayloadSource::CopyOtherPayload { .. } => {
            "One payload, copied from the other position for each request".into()
        }
        PayloadSource::Extension { .. } => {
            "Payloads are generated by the extension when the attack starts".into()
        }
        s if s.uses_position_base() => {
            "Payloads are generated from the base value of each payload position".into()
        }
        PayloadSource::NullPayloads {
            indefinite: true, ..
        } => "Payloads are generated until the attack is stopped".into(),
        _ if count.made == COUNTING => "Reading the file ...".into(),
        _ => {
            let made = webprobe_core::util::plurals(format!(
                "{} payload(s) will be generated",
                count.made
            ));
            if count.capped {
                format!("{made}; this payload type makes no more than that")
            } else {
                made
            }
        }
    }
}

/// The payload sources the attack uses (`intruder::effective_sources`).
pub fn effective_sources(app: &App) -> Vec<PayloadSource> {
    intruder::effective_sources(&app.intr.sets, &app.intr.sources)
}

pub fn is_running(app: &App) -> bool {
    app.intr.x.preparing.is_some() || app.intr.x.run.as_ref().is_some_and(|r| r.is_running())
}

pub fn stop(app: &mut App) {
    if let Some((_, cancel)) = app.intr.x.preparing.take() {
        cancel.store(true, Ordering::SeqCst);
    }
    if let Some(r) = &app.intr.x.run {
        r.stop.store(true, Ordering::SeqCst);
        r.paused.store(false, Ordering::SeqCst);
    }
}

/// The payload sets of an attack, ready to place: the extensions' payloads
/// fetched, the Collaborator's minted and every processing rule applied. The
/// sources come back with the fetched payloads in them. Slow: it can wait for
/// an extension's JVM or the Collaborator.
pub(crate) fn resolved_sets(
    shared: &Arc<crate::net::Shared>,
    request: &str,
    template: &intruder::Template,
    kind: intruder::AttackType,
    mut sources: Vec<PayloadSource>,
    rules: &[Vec<intruder::ProcessingRule>],
    procs: &[String],
) -> Result<(Vec<intruder::SetSpec>, Vec<PayloadSource>), String> {
    webprobe_core::ext_calls::fill_extension_payloads(shared, request, &mut sources)?;
    // The fetched list is what the project saves. expand_runtime below
    // turns Collaborator sets into plain lists; those stay out of the
    // saved source (issue #508).
    let fetched = sources.clone();
    // Collaborator payloads are minted now, from the same pool the
    // scanner draws from; a dry pool fails the attack, it never shrinks it.
    let sources = intruder::expand_runtime(&sources, &|n| {
        shared.wake();
        Ok(shared.oob.take(n, std::time::Duration::from_millis(1500)))
    })?;
    let mut specs = intruder::resolve_specs(template, kind, &sources)?;
    webprobe_core::ext_calls::apply_extension_generators(
        shared, request, template, kind, &sources, &mut specs,
    )?;
    // #891: each set's own processing rules first, then its extension
    // processor (an "Invoke Burp extension" rule placed last); copies
    // after their sources are final.
    // #1118: rules that reach outside the payload ({base}, Collaborator,
    // Invoke Burp extension) get the positions' base values, the
    // Collaborator pool and the extensions here.
    let bases = template.position_values().to_vec();
    let mint = |n: usize| -> Result<Vec<(String, String)>, intruder::RuleError> {
        shared.wake();
        Ok(shared.oob.take(n, std::time::Duration::from_millis(1500)))
    };
    let extension = |name: &str, payloads: &[String], base: &str| {
        webprobe_core::ext_calls::run_payload_processor(shared, name, payloads, base)
            .map_err(|e| intruder::RuleError(e.to_string()))
    };
    let env = intruder::RuleEnv {
        base: "",
        mint: Some(&mint),
        extension: Some(&extension),
    };
    intruder::apply_processing_rules_in(&mut specs, rules, &bases, kind, &env)
        .map_err(|e| e.to_string())?;
    webprobe_core::ext_calls::apply_extension_list_processors(shared, template, &mut specs, procs)?;
    intruder::apply_copy_rules_in(&mut specs, rules, &bases, &env);
    webprobe_core::ext_calls::apply_extension_copy_processors(shared, template, &mut specs, procs)?;
    Ok((specs, fetched))
}

/// Start an attack of `request` (markers in place, Host already updated)
/// against `app.intr_target`. When an extension makes or processes the
/// payloads, that (and the attack's start) runs on a worker thread: the UI
/// never waits on the extension's JVM. `poll_preparing` installs it.
///
/// More than [`intruder::REQUEST_LIMIT`] requests are asked about first
/// ([`large_attack_dialog`]).
pub fn start_attack(app: &mut App, request: &str) -> Result<(), String> {
    match crate::intruder_counts::counts(app).requests.parse() {
        Ok(total) if total > intruder::REQUEST_LIMIT => {
            ask_first(app, request.to_string(), total);
            Ok(())
        }
        _ => begin_attack(app, request, false),
    }
}

fn ask_first(app: &mut App, request: String, total: usize) {
    app.intr.x.large = Some(LargeAttack {
        request,
        total,
        shown: false,
    });
}

/// The question before a very large attack (every frame).
pub fn large_attack_dialog(app: &mut App, ctx: &egui::Context) {
    let id = egui::Id::unique("confirm_large_attack");
    let Some(large) = &mut app.intr.x.large else {
        return;
    };
    if !std::mem::replace(&mut large.shown, true) {
        crate::confirm::open(ctx, id);
    }
    let total = large.total;
    let yes = crate::confirm::show(ctx, id, || {
        crate::confirm::Confirm {
        title: "Start attack".into(),
        question: format!("This attack sends {total} requests. Start it?"),
        detail: "Every result is kept in memory. The capture filter in Settings keeps only the ones you want.".into(),
        action: "Start attack".into(),
    }
    });
    if yes
        && let Some(large) = app.intr.x.large.take()
        && let Err(e) = begin_attack(app, &large.request, true)
    {
        crate::feedback::toast(crate::feedback::Level::Error, e);
    }
}

/// Typed payload lists up to this size are made ready within a frame.
const FRAME_BYTES: usize = 64 * 1024;

/// [`start_attack`], with `asked` once the user said yes to a large attack.
fn begin_attack(app: &mut App, request: &str, asked: bool) -> Result<(), String> {
    let template = intruder::Template::for_attack(request)?;
    let target = run::parse_target(&app.intr.target)
        .ok_or_else(|| "Enter a target such as https://example.com".to_string())?;
    // #1253: the tab's previous attack is kept (Burp keeps every attack):
    // with its window open or still running it moves to the history.
    archive_tab_attack(app);
    app.intr.win.open = true;
    app.intr.attack_no = app.dash.attacks.next_number();
    let (shared, kind, settings, procs, rules) = (
        app.shared.clone(),
        app.intr.attack,
        app.intr.x.settings.clone(),
        app.intr.ext_proc.clone(),
        app.intr.rules.clone(),
    );
    // Extension calls and Collaborator minting can both wait on a slow
    // supplier, and a word list can be large: those attacks are prepared on a worker thread, never the UI.
    let texts = app.intr.sets.clone();
    let sources: Vec<PayloadSource> = app.intr.sources.iter().take(texts.len()).cloned().collect();
    let on_worker = sources.iter().any(|s| {
        matches!(
            s,
            PayloadSource::Extension { .. }
                | PayloadSource::CollaboratorPayloads { .. }
                | PayloadSource::RuntimeFile { .. }
        )
    }) || procs.iter().any(|p| !p.is_empty())
        // #891 review: processing a long list is not done on the UI thread.
        || rules.iter().flatten().any(|r| r.enabled)
        || texts.iter().map(String::len).sum::<usize>() > FRAME_BYTES;
    let request = request.to_string();
    let asked_request = request.clone();
    let prepare = move || -> Result<Prepared, String> {
        let sources = intruder::effective_sources(&texts, &sources);
        let (specs, fetched) =
            resolved_sets(&shared, &request, &template, kind, sources, &rules, &procs)?;
        let bases = template.position_values().to_vec();
        let recursive =
            webprobe_core::ext_calls::recursive_processor(&shared, &template, &specs, &procs)?;
        let recursive = run::with_processing_rules(recursive, &specs, &rules, &bases);
        // Sets that were only counted now (an extension's, processed ones).
        let total = intruder::count_specs(kind, template.positions(), &specs).unwrap_or(0);
        if !asked && total > intruder::REQUEST_LIMIT {
            return Ok(Prepared::Ask(total));
        }
        let state =
            run::start_with_processor(shared, &request, kind, specs, target, settings, recursive)
                .map_err(|e| e.to_string())?;
        Ok(Prepared::Started(state, fetched))
    };
    if !on_worker {
        let prepared = prepare()?;
        finish_preparing(app, prepared, asked_request);
        return Ok(());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled = Arc::clone(&cancel);
    let shared = app.shared.clone();
    webprobe_core::util::spawn_contained("intruder_ui", move || {
        // Stop before the payloads arrive: the attack never starts.
        let result = prepare();
        if cancelled.load(Ordering::SeqCst) {
            if let Ok(Prepared::Started(r, _)) = &result {
                r.stop.store(true, Ordering::SeqCst);
            }
            return;
        }
        let _ = tx.send(result.map(|prepared| (prepared, asked_request)));
        shared.wake();
    });
    app.intr.x.preparing = Some((rx, cancel));
    Ok(())
}

/// Install an attack whose extension payloads were made off the UI thread
/// (every frame; a failure is shown as a toast).
pub fn poll_preparing(app: &mut App) {
    let Some((rx, _)) = &app.intr.x.preparing else {
        return;
    };
    match rx.try_recv() {
        Ok(Ok((prepared, request))) => {
            app.intr.x.preparing = None;
            finish_preparing(app, prepared, request);
        }
        Ok(Err(e)) => {
            app.intr.x.preparing = None;
            crate::feedback::toast(crate::feedback::Level::Error, e);
        }
        Err(std::sync::mpsc::TryRecvError::Empty) => {}
        Err(std::sync::mpsc::TryRecvError::Disconnected) => app.intr.x.preparing = None,
    }
}

fn finish_preparing(app: &mut App, prepared: Prepared, request: String) {
    match prepared {
        Prepared::Started(state, fetched) => {
            intruder::remember_extension_payloads(&mut app.intr.sources, &fetched);
            install_attack(app, state);
        }
        Prepared::Ask(total) => ask_first(app, request, total),
    }
}

fn install_attack(app: &mut App, state: Arc<RunState>) {
    // The column set depends on the attack's sets and grep settings: drop
    // dragged widths, hidden columns and the sort when it changes shape.
    let columns = run::result_columns(state.shape(), &state.settings);
    if app.intr.win.shape != columns {
        app.intr.win.table = crate::table::TableState::sorted();
        app.intr.win.shape = columns;
    }
    app.intr.x.run = Some(state);
    app.intr.win.reset_rows();
}

/// Resource pool dock (burp.Zhwk labels; defaults from the default pool).
pub fn resource_pool_panel(ui: &mut Ui, x: &mut IntruderExtra) {
    egui::ScrollArea::vertical().id_salt("intr_pool").auto_shrink([false, false]).show(ui, |ui| {
        note(ui, "Resource pools control the number of concurrent requests and the delay between requests. This attack uses its own pool.");
        let p = &mut x.settings.pool;
        row(ui, "Maximum concurrent requests:", |ui| {
            ui.add(egui::DragValue::new(&mut p.max_concurrent).range(1..=999));
        });
        ui.checkbox(&mut p.delay_enabled, "Delay between requests:");
        ui.add_enabled_ui(p.delay_enabled, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(20.0);
                ui.add(egui::DragValue::new(&mut p.delay_ms).range(0..=3_600_000));
                ui.label("milliseconds");
            });
            ui.horizontal(|ui| {
                ui.add_space(20.0);
                ui.radio_value(&mut p.random, false, "Fixed");
                ui.radio_value(&mut p.random, true, "With random variations");
            });
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut p.increment_enabled, "Increase delay in increments of");
            ui.add_enabled(p.increment_enabled, egui::DragValue::new(&mut p.increment_ms).range(0..=3_600_000));
            ui.label("milliseconds");
        });
        heading(ui, "Retries");
        note(ui, "Automatic retries are disabled: a missing response may follow a processed request. Legacy retry settings are retained but not applied.");
        let r = &mut x.settings.retry;
        row(ui, "Number of retries on network failure:", |ui| {
            ui.add_enabled(false, egui::DragValue::new(&mut r.retries).range(0..=20));
        });
        row(ui, "Pause before retry (milliseconds):", |ui| {
            ui.add_enabled(false, egui::DragValue::new(&mut r.pause_ms).range(0..=600_000));
        });
        ui.add_space(6.0);
        ui.label(RichText::new("The settings apply to the next attack you start.").size(12.0).color(theme::ink_hint()));
    });
}

/// Settings dock: Grep - Match, Grep - Extract, Grep - Payloads.
pub fn settings_panel(ui: &mut Ui, x: &mut IntruderExtra) -> bool {
    let mut show_results = false;
    egui::ScrollArea::vertical().id_salt("intr_settings").auto_shrink([false, false]).show(ui, |ui| {
        // ---------------- Grep - Match ----------------
        heading(ui, "Grep - Match");
        note(ui, "These settings can be used to flag result items containing specified expressions.");
        let m = &mut x.settings.grep_match;
        ui.checkbox(&mut m.enabled, "Flag responses matching these expressions:");
        let paste_pending = &mut x.match_paste_pending;
        ui.add_enabled_ui(m.enabled, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Paste").clicked() {
                    // egui delivers clipboard text as a Paste event on a later frame.
                    *paste_pending = true;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
                if ui.button("Clear").clicked() {
                    m.items.clear();
                }
                if ui.button("Restore defaults").clicked() {
                    let regex = m.regex;
                    m.items = run::DEFAULT_MATCH_ITEMS.iter().map(|(s, r)| if regex { r } else { s }.to_string()).collect();
                }
            });
            egui::Frame::NONE.stroke(egui::Stroke::new(1.0_f32, theme::line())).fill(theme::surface()).show(ui, |ui| {
                ui.set_width(ui.available_width() - 8.0);
                egui::ScrollArea::vertical().id_salt("intr_match_items").max_height(140.0).show(ui, |ui| {
                    let mut remove = None;
                    for (i, item) in m.items.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button(theme::icon::X).on_hover_text("Remove").clicked() {
                                remove = Some(i);
                            }
                            ui.label(RichText::new(item).monospace().size(12.0));
                        });
                    }
                    if let Some(i) = remove {
                        m.items.remove(i);
                    }
                });
            });
            ui.horizontal(|ui| {
                if ui.button("Add").clicked() && !x.match_new.is_empty() {
                    m.items.push(std::mem::take(&mut x.match_new));
                }
                ui.add(egui::TextEdit::singleline(&mut x.match_new).hint_text("Enter a new item").desired_width(ui.available_width() - 8.0));
            });
            row(ui, "Match type:", |ui| {
                ui.radio_value(&mut m.regex, false, "Simple string");
                ui.radio_value(&mut m.regex, true, "Regex");
            });
            ui.checkbox(&mut m.case_sensitive, "Case sensitive match");
            ui.checkbox(&mut m.exclude_headers, "Exclude HTTP headers");
        });

        // ---------------- Grep - Extract ----------------
        heading(ui, "Grep - Extract");
        note(ui, "These settings can be used to extract useful information from responses into the attack results table.");
        let e = &mut x.settings.grep_extract;
        ui.checkbox(&mut e.enabled, "Extract the following items from responses:");
        ui.add_enabled_ui(e.enabled, |ui| {
            let mut remove = None;
            let mut swap = None;
            for (i, item) in e.items.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).size(12.0).color(theme::ink_dim()));
                    ui.label(RichText::new(item.label()).monospace().size(12.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Remove").clicked() {
                            remove = Some(i);
                        }
                        if i > 0 && ui.small_button("Up").clicked() {
                            swap = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove {
                e.items.remove(i);
            }
            if let Some(i) = swap {
                e.items.swap(i - 1, i);
            }
            egui::Frame::NONE.stroke(egui::Stroke::new(1.0_f32, theme::line())).inner_margin(6.0).show(ui, |ui| {
                let f = &mut x.extract_form;
                ui.label(RichText::new("Define extract grep item").strong().size(12.5));
                ui.horizontal(|ui| {
                    ui.radio_value(&mut f.regex_mode, false, "Define start and end");
                    ui.radio_value(&mut f.regex_mode, true, "Extract from regex group");
                });
                if f.regex_mode {
                    ui.add(egui::TextEdit::singleline(&mut f.regex).hint_text("e.g. name=\"csrf\" value=\"([^\"]+)\"").desired_width(ui.available_width() - 8.0));
                } else {
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut f.start_after, true, "Start after expression:");
                        ui.add_enabled(f.start_after, egui::TextEdit::singleline(&mut f.start_expr).desired_width(150.0));
                    });
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut f.start_after, false, "Start at offset:");
                        ui.add_enabled(!f.start_after, egui::DragValue::new(&mut f.start_offset));
                    });
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut f.end_delim, true, "End at delimiter:");
                        ui.add_enabled(f.end_delim, egui::TextEdit::singleline(&mut f.end_expr).desired_width(150.0));
                    });
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut f.end_delim, false, "End at fixed length:");
                        ui.add_enabled(!f.end_delim, egui::DragValue::new(&mut f.end_len).range(1..=100_000));
                    });
                }
                ui.checkbox(&mut f.case_sensitive, "Case sensitive");
                ui.checkbox(&mut f.exclude_headers, "Exclude HTTP headers");
                if ui.button("Add").clicked() {
                    e.items.push(f.item());
                }
            });
            row(ui, "Maximum capture length:", |ui| {
                ui.add(egui::DragValue::new(&mut e.max_len).range(1..=100_000));
            });
        });

        // ---------------- Payload encoding ----------------
        heading(ui, "Payload encoding");
        note(ui, "This setting can be used to URL-encode selected characters within the final payload, for safe transmission within HTTP requests.");
        let enc = &mut x.settings.encoding;
        ui.checkbox(&mut enc.enabled, "URL-encode these characters:");
        ui.add_enabled_ui(enc.enabled, |ui| {
            ui.add(egui::TextEdit::singleline(&mut enc.chars).desired_width(240.0).font(egui::TextStyle::Monospace));
        });
        ui.checkbox(&mut enc.hex, "Payloads are hex: send the decoded bytes")
            .on_hover_text("A payload such as 00ff41 is sent as the three bytes it names, without URL-encoding. A payload that is not valid hex is sent as text.");
        ui.add_space(10.0);
        // ---------------- Grep - Payloads ----------------
        heading(ui, "Grep - Payloads");
        note(ui, "These settings can be used to flag result items containing reflections of the submitted payload.");
        let g = &mut x.settings.grep_payloads;
        ui.checkbox(&mut g.enabled, "Search responses for payload strings");
        ui.add_enabled_ui(g.enabled, |ui| {
            ui.checkbox(&mut g.case_sensitive, "Case sensitive match");
            ui.checkbox(&mut g.exclude_headers, "Exclude HTTP headers");
            ui.checkbox(&mut g.match_pre_encoded, "Match against pre-URL-encoded payloads");
        });
        ui.add_space(10.0);
        // ---------------- Attack results, Redirections ----------------
        heading(ui, "Attack results");
        note(ui, "This setting sends the request with its own values first, as request 0, to compare the other results with.");
        ui.label("Make unmodified baseline request:");
        for when in run::Baseline::ALL {
            ui.radio_value(&mut x.settings.baseline, when, when.label());
        }
        ui.add_space(10.0);
        heading(ui, "Redirections");
        note(ui, "These settings control how redirections are handled when performing attacks. The results are those of the last response.");
        let r = &mut x.settings.redirects;
        ui.label("Follow redirections:");
        for mode in FollowMode::ALL {
            ui.radio_value(&mut r.follow, mode, mode.label());
        }
        ui.checkbox(&mut r.process_cookies, "Process cookies in redirections");
        ui.add_space(10.0);
        // ---------------- Auto-pause attack (burp.Zru1) ----------------
        heading(ui, "Auto-pause attack");
        note(ui, "Use this setting to automatically pause the attack when a specified expression appears or is missing in a response.");
        let ap = &mut x.settings.auto_pause;
        ui.checkbox(&mut ap.enabled, "Enable auto-pause");
        ui.add_enabled_ui(ap.enabled, |ui| {
            ui.radio_value(
                &mut ap.when_missing,
                false,
                "Pause if an expression in the list appears in a response",
            );
            ui.radio_value(
                &mut ap.when_missing,
                true,
                "Pause if an expression in the list is missing from a response",
            );
            let mut remove = None;
            for (i, item) in ap.items.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    ui.label(RichText::new(item).size(12.5).monospace());
                });
            }
            if let Some(i) = remove {
                ap.items.remove(i);
            }
            let add_id = egui::Id::unique("intruder_auto_pause_add");
            let mut add: String = ui.data_mut(|d| d.get_temp(add_id)).unwrap_or_default();
            ui.horizontal(|ui| {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut add)
                        .desired_width(240.0)
                        .hint_text("Enter a new item"),
                );
                let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Add").clicked() || enter) && !add.trim().is_empty() {
                    ap.items.push(add.trim().to_string());
                    add.clear();
                }
            });
            ui.data_mut(|d| d.insert_temp(add_id, add));
            ui.horizontal(|ui| {
                ui.label("Match type:");
                ui.radio_value(&mut ap.regex, false, "Simple string");
                ui.radio_value(&mut ap.regex, true, "Regex");
            });
            ui.checkbox(&mut ap.case_sensitive, "Case-sensitive match");
        });
        ui.add_space(10.0);
        // ---------------- Capture filter (burp.Zr3g) ----------------
        heading(ui, "Capture filter");
        note(ui, "Use this setting to keep only the results that match in the attack results. Every request is still sent; results that do not match are not stored.");
        let cf = &mut x.settings.capture_filter;
        ui.checkbox(&mut cf.enabled, "Apply capture filter");
        ui.add_enabled_ui(cf.enabled, |ui| {
            ui.horizontal(|ui| {
                ui.label("Capture by status code:");
                ui.checkbox(&mut cf.status_2xx, "2xx");
                ui.checkbox(&mut cf.status_3xx, "3xx");
                ui.checkbox(&mut cf.status_4xx, "4xx");
                ui.checkbox(&mut cf.status_5xx, "5xx");
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Capture by response type:");
                ui.checkbox(&mut cf.mime_html, "HTML");
                ui.checkbox(&mut cf.mime_script, "Script");
                ui.checkbox(&mut cf.mime_xml, "XML");
                ui.checkbox(&mut cf.mime_css, "CSS");
                ui.checkbox(&mut cf.mime_other_text, "Other text");
                ui.checkbox(&mut cf.mime_images, "Images");
                ui.checkbox(&mut cf.mime_flash, "Flash");
                ui.checkbox(&mut cf.mime_other_binary, "Other binary");
            });
            ui.horizontal(|ui| {
                ui.label("Capture by search term:");
                ui.add(
                    egui::TextEdit::singleline(&mut cf.search)
                        .desired_width(240.0)
                        .font(egui::TextStyle::Monospace),
                );
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut cf.regex, "Regex");
                ui.checkbox(&mut cf.case_sensitive, "Case sensitive");
                ui.checkbox(&mut cf.negative, "Negative search");
            });
            if let Err(e) = cf.pattern() {
                ui.label(
                    RichText::new(format!("Invalid regex: {e}"))
                        .size(12.0)
                        .color(crate::theme::bad()),
                )
                .on_hover_text("An invalid term filters nothing; every result is kept.");
            }
            ui.checkbox(&mut cf.discard_without_response, "Discard items without responses");
            ui.horizontal(|ui| {
                if ui.button("Show all").clicked() {
                    *cf = webprobe_core::intruder_run::CaptureFilter {
                        enabled: true,
                        ..Default::default()
                    };
                }
                if ui.button("Hide all").clicked() {
                    for on in [
                        &mut cf.status_2xx,
                        &mut cf.status_3xx,
                        &mut cf.status_4xx,
                        &mut cf.status_5xx,
                        &mut cf.mime_html,
                        &mut cf.mime_script,
                        &mut cf.mime_xml,
                        &mut cf.mime_css,
                        &mut cf.mime_other_text,
                        &mut cf.mime_images,
                        &mut cf.mime_flash,
                        &mut cf.mime_other_binary,
                    ] {
                        *on = false;
                    }
                }
            });
        });
        ui.add_space(10.0);
        if ui.button("Show last attack results").clicked() {
            show_results = true;
        }
    });
    // Clipboard text for Grep - Match "Paste": one item per line.
    // Only after the Paste button asked for the clipboard (not on any Ctrl+V).
    if x.match_paste_pending {
        let pasted: Option<String> = ui.input(|i| {
            i.events.iter().find_map(|e| {
                if let egui::Event::Paste(t) = e {
                    Some(t.clone())
                } else {
                    None
                }
            })
        });
        if let Some(t) = pasted {
            x.match_paste_pending = false;
            x.settings.grep_match.items.extend(
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string),
            );
        }
    }
    show_results
}

/// Column labels must be `&'static str`; each distinct label leaks once.
fn intern(label: &str) -> &'static str {
    static TABLE: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let mut t = TABLE.get_or_init(|| Mutex::new(HashMap::new())).lock();
    if let Some(s) = t.get(label) {
        return s;
    }
    let s: &'static str = Box::leak(label.to_string().into_boxed_str());
    t.insert(label.to_string(), s);
    s
}

/// The request of a result row and where the attack sent it.
fn sent_to((host, port, https): &(String, u16, bool), request: &[u8]) -> crate::sent::Sent {
    crate::sent::Sent {
        request: request.to_vec(),
        host: host.clone(),
        port: *port,
        https: *https,
    }
}

pub(crate) fn send_row_to_repeater(app: &mut App, r: &ResultRow, target: &(String, u16, bool)) {
    let id = app.shared.rep.new_tab_id();
    // The tab keeps the bytes of a binary body, as one from history does.
    crate::util::remember_binary_body(&r.request);
    let request = String::from_utf8_lossy(&r.request).into_owned();
    app.repeater.capture_body(id, &request);
    let mut reps = app.shared.repeaters.lock();
    reps.push(crate::net::RepTab {
        id,
        name: id.to_string(),
        host: target.0.clone(),
        port: target.1,
        https: target.2,
        request,
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: None,
    });
    app.repeater.sel = reps.len() - 1;
    crate::feedback::toast(
        crate::feedback::Level::Success,
        format!("Sent request {} to Repeater tab {id}", r.number),
    );
}

/// #1253: starting a new attack in the shown tab: its previous attack
/// moves to the attack history (the Dashboard lists it) when its window is
/// open or it still runs, the window as it was. A finished attack whose
/// window is closed is replaced, as before.
pub fn archive_tab_attack(app: &mut App) -> bool {
    let Some(run) = app.intr.x.run.clone() else {
        return false;
    };
    if !app.intr.win.open && !run.is_running() {
        return false;
    }
    app.intr.x.run = None;
    let next = app.intr.win.same_layout();
    let win = std::mem::replace(&mut app.intr.win, next);
    let target = app.intr.target.clone();
    app.dash
        .attacks
        .keep(app.intr.attack_no, &target, run, win, false);
    true
}

/// One attack's results window (#1253: any attack, the tab's or one in the
/// history; `id` and `salt` keep the windows apart): progress, pause /
/// resume / stop, Save as CSV, the results table with grep columns, a row
/// menu (Repeater, Comparer, curl) and the request / response of the
/// selected row. Returns true when the window asks to close (its close
/// button or Escape); the caller decides what that does.
pub fn attack_window(
    app: &mut App,
    ctx: &egui::Context,
    id: egui::Id,
    salt: &str,
    title: &str,
    state: &Arc<RunState>,
    w: &mut AttackWindow,
) -> bool {
    let mut open = true;
    let screen = ctx.content_rect();
    let size = egui::vec2(
        980.0f32.min(screen.width() - 40.0),
        760.0f32.min(screen.height() - 100.0),
    );
    // An attack's results stay open beside the work: a floating panel.
    crate::dialog::panel(title)
        .id(id)
        .default_size(size)
        // Open below the menu and tab rows and stay there: egui 0.37 otherwise
        // places the window over the tab bar, where it swallows tab clicks.
        .default_pos(egui::pos2(screen.left() + 16.0, screen.top() + 80.0))
        .max_size(egui::vec2(screen.width() - 20.0, screen.height() - 86.0))
        .constrain_to(egui::Rect::from_min_max(
            egui::pos2(screen.left(), screen.top() + 66.0),
            screen.max,
        ))
        .show_panel(ctx, &mut open, |ui| {
            let running = state.is_running();
            let paused = state.paused.load(Ordering::SeqCst);
            let (done, total) = state.progress();
            ui.horizontal(|ui| {
                let text = state.status_text();
                ui.label(RichText::new(text).size(12.5).color(theme::ink_dim()));
                if running && !state.stop.load(Ordering::SeqCst) {
                    if ui.button(if paused { "Resume" } else { "Pause" }).clicked() {
                        state.paused.store(!paused, Ordering::SeqCst);
                    }
                    if ui.button("Stop").clicked() {
                        state.stop.store(true, Ordering::SeqCst);
                        state.paused.store(false, Ordering::SeqCst);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Save the results table: CSV, or XML with the full messages
                    // (chosen by the file's extension button).
                    for (label, xml) in [("Save as XML", true), ("Save as CSV", false)] {
                        if ui
                            .button(label)
                            .on_hover_text("Write the results table to the file on the left")
                            .clicked()
                            && crate::export_guard::may_write(
                                ui.ctx(),
                                "intruder-results",
                                app.intr.x.csv_path.trim(),
                            )
                        {
                            let mut sorted = state.snapshot_rows();
                            sorted.sort_by_key(|r| r.number);
                            let text = if xml {
                                run::results_xml(&sorted, state.shape(), &state.settings)
                            } else {
                                run::results_csv(&sorted, state.shape(), &state.settings)
                            };
                            let path = app.intr.x.csv_path.trim().to_string();
                            match std::fs::write(&path, text) {
                                Ok(()) => crate::feedback::toast(
                                    crate::feedback::Level::Success,
                                    format!("Saved {} rows to {path}", sorted.len()),
                                ),
                                Err(e) => crate::feedback::toast(
                                    crate::feedback::Level::Error,
                                    format!("Could not save results: {e}"),
                                ),
                            }
                        }
                    }
                    crate::file_chooser::path_field(
                        ui,
                        // Each window's chooser apart from the others'.
                        &[CSV_EXPORT_ID, salt].concat(),
                        &mut app.intr.x.csv_path,
                        "results.csv",
                        250.0,
                        crate::file_chooser::Mode::Save,
                    );
                });
            });
            if let Some(t) = total {
                let frac = if t == 0 { 1.0 } else { done as f32 / t as f32 };
                ui.add(egui::ProgressBar::new(frac).desired_height(6.0));
            }

            let rows: Vec<Arc<ResultRow>> = state.snapshot_rows();
            let labels = run::result_columns(state.shape(), &state.settings);
            let cols: Vec<crate::table::Column> = labels
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let w = match i {
                        0 => 70.0,
                        _ if l.starts_with("Payload") && !l.ends_with("reflected") => 200.0,
                        // Clipped at the default width.
                        _ if l.starts_with("Response ") || l == "Redirects followed" => 135.0,
                        _ => 95.0,
                    };
                    crate::table::Column::new(intern(l), w)
                })
                .collect();
            let mut st = w.table.clone();
            let key = (rows.len(), st.sort_col, st.sort_asc);
            let recent = w
                .order_at
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(500));
            match intruder::order_step(w.order_key, key, recent, w.order_dirty) {
                intruder::OrderStep::Keep => {}
                intruder::OrderStep::Append(range) => {
                    // Sorted view while rows arrive: append now, sort soon.
                    w.order.extend(range);
                    w.order_dirty = true;
                    w.order_key = key;
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(500));
                }
                intruder::OrderStep::Rebuild => {
                    w.order_dirty = false;
                    w.order = if st.sort_col == usize::MAX {
                        let mut o: Vec<usize> = (0..rows.len()).collect();
                        o.sort_by_key(|&i| rows[i].number);
                        o
                    } else {
                        run::sort_order(
                            &rows,
                            state.shape(),
                            &state.settings,
                            st.sort_col,
                            st.sort_asc,
                        )
                    };
                    w.order_at = Some(std::time::Instant::now());
                    w.order_key = key;
                }
            }
            let order = w.order.clone();
            // An index past the rows is one the order has not caught up with.
            crate::table::keyboard_select(ui.ctx(), &order, &mut w.row_sel, &mut st, 12, |&i| {
                rows.get(i).map_or(usize::MAX, |r| r.number)
            });
            // The rest is for the selected row's messages.
            let table_height = (ui.available_height() * 0.42).clamp(120.0, 420.0);
            let sel = w.row_sel;
            let mut pick = None;
            let mut action: Option<(usize, u8)> = None;
            let view = st.view();
            crate::table::table_body(
                ui,
                &format!("intr_results{salt}"),
                &cols,
                &order,
                &mut st,
                19.0,
                table_height,
                &mut |&i, ui| {
                    let Some(r) = rows.get(i) else { return };
                    let rr = egui::Rect::from_min_size(
                        ui.cursor().min,
                        egui::vec2(ui.available_width(), 19.0),
                    );
                    if sel == Some(r.number) {
                        ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                    }
                    let cells: Vec<(usize, String, Option<egui::Color32>)> = r
                        .cells(state.shape(), &state.settings)
                        .into_iter()
                        .enumerate()
                        .map(|(k, v)| (k, v, None))
                        .collect();
                    let resp = ui
                        .horizontal(|ui| crate::table::cells(ui, &cols, &view, 19.0, &cells))
                        .response
                        .interact(egui::Sense::click());
                    if resp.clicked() || resp.secondary_clicked() {
                        pick = Some(r.number);
                    }
                    resp.context_menu(|ui| {
                        for (code, label) in [
                            (0u8, "Send to Repeater"),
                            (1, "Send request to Comparer"),
                            (2, "Send response to Comparer"),
                            (3, "Copy as curl command (bash)"),
                        ] {
                            if ui.button(label).clicked() {
                                action = Some((i, code));
                                ui.close();
                            }
                        }
                        ui.separator();
                        crate::table::copy_menu(ui);
                    });
                },
            );
            w.table = st;
            if pick.is_some() {
                w.row_sel = pick;
                w.exchange = None;
            }
            if let Some((i, code)) = action
                && let Some(r) = rows.get(i).cloned()
            {
                let (host, port, https) = state.target.clone();
                match code {
                    0 => send_row_to_repeater(app, &r, &state.target),
                    1 => {
                        let sent = sent_to(&state.target, &r.request);
                        app.comparer.push_sent(&r.request, sent);
                        crate::feedback::toast(
                            crate::feedback::Level::Success,
                            "Request sent to Comparer",
                        );
                    }
                    2 => {
                        let sent = sent_to(&state.target, &r.request);
                        let response = r.response.as_deref().unwrap_or_default();
                        app.comparer.push_sent(response, sent);
                        crate::feedback::toast(
                            crate::feedback::Level::Success,
                            "Response sent to Comparer",
                        );
                    }
                    _ => ui
                        .ctx()
                        .copy_text(run::curl_command(&r.request, https, &host, port)),
                }
            }
            let chosen = w
                .row_sel
                .and_then(|n| rows.iter().find(|r| r.number == n).cloned());
            // Extension hotkeys of the attack results: on the selected row,
            // while no text field has the keyboard.
            if let Some(r) = &chosen
                && !ui.ctx().egui_wants_keyboard_input()
            {
                let (host, port, https) = state.target.clone();
                let message = webprobe_core::ext_host::MenuMessage {
                    request: r.request.clone(),
                    response: r.response.clone(),
                    service: webprobe_core::ext_host::HttpService::new(&host, port, https),
                    ..Default::default()
                };
                crate::ext_menu::hotkeys(
                    ui,
                    &app.shared,
                    "INTRUDER_ATTACK_RESULTS",
                    None,
                    move || {
                        Some(webprobe_core::ext_host::MenuContext {
                            tool: "Intruder".into(),
                            invocation: "INTRUDER_ATTACK_RESULTS".into(),
                            messages: vec![message.clone()],
                            editor: None,
                            ..Default::default()
                        })
                    },
                );
            }
            let hops = chosen.as_ref().map_or(0, |r| r.redirects.len());
            if hops > 0 {
                exchange_tabs(ui, &mut w.exchange, hops);
            }
            let at = w.exchange.unwrap_or(hops).min(hops);
            let shown = chosen.as_ref().map(|r| r.exchange(at, &state.target));
            let has_response = shown.is_some_and(|(_, _, response)| response.is_some());
            let menu = shown.map(|((host, port, https), request, response)| {
                ViewMenu::new(app, "Intruder", move || {
                    exchange(host, *port, *https, request, response)
                })
            });
            let h =
                (ui.available_height() - 8.0).clamp(160.0, (screen.height() - 420.0).max(160.0));
            egui_extras::StripBuilder::new(ui)
                .size(egui_extras::Size::remainder())
                .size(egui_extras::Size::remainder())
                .horizontal(|mut s2| {
                    s2.cell(|ui| {
                        crate::view_menu::pane(
                            menu.as_ref(),
                            ui,
                            &format!("intr_res_req{salt}"),
                            shown.map(|(_, request, _)| request),
                            &mut w.req_pane,
                            false,
                            h,
                            has_response,
                        )
                    });
                    s2.cell(|ui| {
                        crate::view_menu::pane(
                            menu.as_ref(),
                            ui,
                            &format!("intr_res_resp{salt}"),
                            shown.and_then(|(_, _, response)| response),
                            &mut w.resp_pane,
                            true,
                            h,
                            has_response,
                        )
                    });
                });
            if let Some(menu) = menu {
                menu.finish(app, ui.ctx());
            }
        });
    // Escape closes the window, as it closes the command palette, unless the
    // key belongs to something on top of it (#393): `show_panel` sees to it.
    !open
}

/// The exchanges of a result that followed `hops` redirections, to pick the
/// one the views show: the attack's request, then each it was sent on to.
fn exchange_tabs(ui: &mut Ui, shown: &mut Option<usize>, hops: usize) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Exchange:")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        for n in 0..=hops {
            let label = match n {
                0 => "Attack request".to_string(),
                n => format!("Redirection {n}"),
            };
            if ui
                .selectable_label(shown.unwrap_or(hops) == n, label)
                .clicked()
            {
                *shown = Some(n);
            }
        }
    });
}

/// Whether an Escape press should close a window: not while a text field
/// has the keyboard (Escape belongs to it) or a menu or popup is open (Escape
/// closes that first). Consumes the key when it answers true.
#[cfg(test)]
pub(crate) fn escape_closes_window(ctx: &egui::Context) -> bool {
    crate::dialog::escape_pressed(ctx)
}

/// Intruder > "Save attack config" / "Load attack config" (burp.Zcur): the
/// attack's settings as a file, with or without the payload positions.
///
/// The file holds what the project file holds for Intruder, without the
/// results. "With payload positions" includes the request template (its
/// § markers are the positions) and the target; "Without payload positions"
/// leaves both out, and loading such a file keeps the request and target the
/// tab has.
pub mod attack_config {

    use eframe::egui::{self, RichText};
    use serde::{Deserialize, Serialize};
    use webprobe_core::project::ProjectIntruder;

    use crate::App;
    use crate::dialog::WindowExt as _;
    use crate::feedback::{self, Level};
    use crate::theme;

    /// The file: a version, whether it carries positions, and the settings.
    #[derive(Serialize, Deserialize)]
    pub struct AttackConfigFile {
        pub webprobe_intruder_attack_config: u32,
        pub with_positions: bool,
        pub attack: ProjectIntruder,
    }

    /// The current attack configuration, without results.
    pub fn attack_config(app: &App, with_positions: bool) -> AttackConfigFile {
        AttackConfigFile {
            webprobe_intruder_attack_config: 1,
            with_positions,
            attack: ProjectIntruder {
                attack: crate::intruder_ui::attack_name(app.intr.attack).into(),
                // The target as the tab shows it ("https://host:port").
                host: if with_positions {
                    app.intr.target.clone()
                } else {
                    String::new()
                },
                port: 0,
                https: app.intr.https,
                base_request: if with_positions {
                    app.intr.req.clone()
                } else {
                    String::new()
                },
                payload_sets: app.intr.sets.clone(),
                results: Vec::new(),
                sources: app.intr.sources.clone(),
                settings: Some(app.intr.x.settings.clone()),
                run_settings: None,
                extension_processors: app.intr.ext_proc.clone(),
                processing_rules: app.intr.rules.clone(),
                update_host: Some(app.intr.update_host),
                tab_name: String::new(),
                target: String::new(),
            },
        }
    }

    /// Put a configuration into the Intruder tab. The request and the target
    /// change only when both the file carries positions and the user asked for
    /// them.
    pub fn apply_attack_config(app: &mut App, file: &AttackConfigFile, with_positions: bool) {
        let cfg = &file.attack;
        if let Some(a) = crate::intruder_ui::attack_of(&cfg.attack) {
            app.intr.attack = a;
        }
        if with_positions && file.with_positions {
            app.intr.req = cfg.base_request.clone();
            app.intr.https = cfg.https;
            if !cfg.host.trim().is_empty() {
                app.intr.target = cfg.host.clone();
            }
        }
        app.intr.sets = if cfg.payload_sets.is_empty() {
            vec![String::new()]
        } else {
            cfg.payload_sets.clone()
        };
        app.intr.set_sel = 0;
        app.intr.sources = cfg.sources.clone();
        app.intr.x.settings = cfg.settings.clone().unwrap_or_default();
        app.intr.ext_proc = cfg.extension_processors.clone();
        app.intr.rules = cfg.processing_rules.clone();
        webprobe_core::intruder::fold_extension_processors(
            &mut app.intr.rules,
            &mut app.intr.ext_proc,
        );
        app.intr.update_host = cfg.update_host.unwrap_or(true);
    }

    pub fn save(app: &App, path: &str, with_positions: bool) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(&attack_config(app, with_positions))
            .map_err(std::io::Error::other)?;
        std::fs::write(path, text)
    }

    /// Largest attack config file read (payload lists can be long).
    const MAX_FILE: u64 = 64 << 20;

    pub fn load(app: &mut App, path: &str, with_positions: bool) -> std::io::Result<bool> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() || meta.len() > MAX_FILE {
            return Err(std::io::Error::other(
                "not a regular file, or larger than 64 MiB",
            ));
        }
        let file: AttackConfigFile =
            serde_json::from_str(&std::fs::read_to_string(path)?).map_err(std::io::Error::other)?;
        if file.webprobe_intruder_attack_config != 1 {
            return Err(std::io::Error::other(format!(
                "attack config version {} is not supported",
                file.webprobe_intruder_attack_config
            )));
        }
        apply_attack_config(app, &file, with_positions);
        Ok(with_positions && file.with_positions)
    }

    /// What the window is open for.
    #[derive(Clone, PartialEq)]
    pub struct Dialog {
        pub save: bool,
        pub with_positions: bool,
        pub path: String,
    }

    pub fn dialog_id() -> egui::Id {
        egui::Id::unique("intruder_attack_config_dialog")
    }

    /// Open the window from the Intruder menu.
    pub fn open(ctx: &egui::Context, save: bool, with_positions: bool) {
        let path = ctx
            .data_mut(|d| d.get_temp::<String>(dialog_id().with("path")))
            .unwrap_or_else(|| {
                std::env::temp_dir()
                    .join("intruder-attack.json")
                    .display()
                    .to_string()
            });
        ctx.data_mut(|d| {
            d.insert_temp(
                dialog_id(),
                Some(Dialog {
                    save,
                    with_positions,
                    path,
                }),
            )
        });
    }

    /// The small window behind the two menu entries: a path and one button.
    pub fn window(app: &mut App, ctx: &egui::Context) {
        let Some(mut dialog) = ctx
            .data_mut(|d| d.get_temp::<Option<Dialog>>(dialog_id()))
            .flatten()
        else {
            return;
        };
        let mut open = true;
        let mut done = false;
        let title = if dialog.save {
            "Save attack config"
        } else {
            "Load attack config"
        };
        crate::dialog::window(title)
            .default_pos(theme::window_pos(ctx))
            .resizable(false)
            .show_dialog(ctx, &mut open, |ui| {
                ui.label(
                    RichText::new(if dialog.with_positions {
                        "With payload positions: the request template and target are included."
                    } else {
                        "Without payload positions: payloads and settings only; the request and target stay as they are."
                    })
                    .size(12.5)
                    .color(theme::ink_dim()),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("File");
                    let mode = if dialog.save {
                        crate::file_chooser::Mode::Save
                    } else {
                        crate::file_chooser::Mode::Open
                    };
                    crate::file_chooser::path_field(ui, "intruder_attack_file", &mut dialog.path, "attack file", 390.0, mode);
                });
                ui.add_space(4.0);
                let path = dialog.path.trim().to_string();
                let label = if dialog.save { "Save" } else { "Load" };
                if ui
                    .add_enabled(!path.is_empty(), egui::Button::new(label))
                    .clicked()
                    && (!dialog.save
                        || crate::export_guard::may_write(ui.ctx(), "intruder-config", &path))
                {
                    let result = if dialog.save {
                        save(app, &path, dialog.with_positions)
                            .map(|()| format!("Attack config saved to {path}"))
                    } else {
                        load(app, &path, dialog.with_positions).map(|positions| {
                            if dialog.with_positions && !positions {
                                format!(
                                    "Attack config loaded from {path}; the file holds no payload positions, so the request was kept"
                                )
                            } else {
                                format!("Attack config loaded from {path}")
                            }
                        })
                    };
                    match result {
                        Ok(message) => {
                            feedback::toast(Level::Success, message);
                            done = true;
                        }
                        Err(e) => feedback::toast(
                            Level::Error,
                            format!("Attack config {path}: {e}"),
                        ),
                    }
                }
            });
        let keep = open && !done;
        ctx.data_mut(|d| {
            // The path is remembered for the next time the window opens.
            d.insert_temp(dialog_id().with("path"), dialog.path.clone());
            d.insert_temp(dialog_id(), keep.then_some(dialog));
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use webprobe_core::net;

        fn configured() -> App {
            let mut app = App::new(net::Shared::in_memory());
            app.intr.attack = crate::intruder::AttackType::Pitchfork;
            app.intr.target = "https://a.test:8443".into();
            app.intr.https = true;
            app.intr.req = "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: a.test\r\n\r\n".into();
            app.intr.sets = vec!["x\ny".into(), "1\n2".into()];
            app.intr.update_host = false;
            app
        }

        /// With payload positions the file brings the request, the target and
        /// the payloads back; results are never part of it.
        #[test]
        fn an_attack_config_round_trips_through_a_file() {
            let saved = configured();
            let path = std::env::temp_dir().join(format!(
                "webprobe-attack-config-{}-with.json",
                std::process::id()
            ));
            let path = path.to_str().unwrap();
            save(&saved, path, true).unwrap();
            let text = std::fs::read_to_string(path).unwrap();
            assert!(text.contains("\"with_positions\": true") && text.contains("\"results\": []"));

            let mut app = App::new(net::Shared::in_memory());
            assert!(load(&mut app, path, true).unwrap());
            assert_eq!(app.intr.req, saved.intr.req);
            assert_eq!(app.intr.target, "https://a.test:8443");
            assert_eq!(app.intr.sets, saved.intr.sets);
            assert!(app.intr.attack == crate::intruder::AttackType::Pitchfork);
            assert!(app.intr.https && !app.intr.update_host);
            let _ = std::fs::remove_file(path);
        }

        /// Without payload positions the request and the target stay the tab's
        /// own, on save and on load.
        #[test]
        fn without_positions_the_request_and_target_are_kept() {
            let saved = configured();
            let path = std::env::temp_dir().join(format!(
                "webprobe-attack-config-{}-without.json",
                std::process::id()
            ));
            let path = path.to_str().unwrap();
            save(&saved, path, false).unwrap();
            let text = std::fs::read_to_string(path).unwrap();
            assert!(!text.contains("a.test"), "no request or target in the file");

            let mut app = App::new(net::Shared::in_memory());
            app.intr.req = "GET /mine HTTP/1.1\r\nHost: b.test\r\n\r\n".into();
            app.intr.target = "http://b.test".into();
            // Asked for positions, but the file has none: reported as false.
            assert!(!load(&mut app, path, true).unwrap());
            assert!(app.intr.req.contains("/mine") && app.intr.target == "http://b.test");
            assert_eq!(app.intr.sets, saved.intr.sets);

            // A file with positions loaded "without": the request stays too.
            save(&saved, path, true).unwrap();
            assert!(!load(&mut app, path, false).unwrap());
            assert!(app.intr.req.contains("/mine"));

            std::fs::write(path, "{\"webprobe_intruder_attack_config\":2}").unwrap();
            assert!(load(&mut app, path, true).is_err(), "not this format");
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A stored history row back as a live entry (derived columns filled in).
pub(crate) fn attack_name(a: crate::intruder::AttackType) -> &'static str {
    match a {
        crate::intruder::AttackType::Sniper => "sniper",
        crate::intruder::AttackType::BatteringRam => "battering_ram",
        crate::intruder::AttackType::Pitchfork => "pitchfork",
        crate::intruder::AttackType::ClusterBomb => "cluster_bomb",
    }
}

pub(crate) fn attack_of(name: &str) -> Option<crate::intruder::AttackType> {
    match name {
        "sniper" => Some(crate::intruder::AttackType::Sniper),
        "battering_ram" => Some(crate::intruder::AttackType::BatteringRam),
        "pitchfork" => Some(crate::intruder::AttackType::Pitchfork),
        "cluster_bomb" => Some(crate::intruder::AttackType::ClusterBomb),
        _ => None,
    }
}

#[cfg(test)]
mod processing_rule_tests {
    use super::*;

    /// #891, #919 c: the Add row refuses an invalid regex and a bad number,
    /// as Burp's rule dialog does, and makes the rule otherwise.
    #[test]
    fn the_add_row_refuses_invalid_input() {
        let draft = |kind: usize, a: &str, b: &str| RuleDraft {
            kind,
            a: a.into(),
            b: b.into(),
            ..RuleDraft::default()
        };
        assert!(
            draft_rule(&draft(2, "(", "x"))
                .unwrap_err()
                .starts_with("Invalid regex")
        );
        assert!(draft_rule(&draft(16, "[", "")).is_err());
        assert!(draft_rule(&draft(3, "one", "2")).is_err());
        assert!(
            draft_rule(&draft(3, "1", "-1")).is_err(),
            "a length is not negative"
        );
        assert_eq!(
            draft_rule(&draft(3, "1", "2")).unwrap(),
            intruder::Processor::SubstringLen {
                offset: 1,
                length: 2
            }
        );
        assert_eq!(
            draft_rule(&draft(17, "", "")).unwrap(),
            intruder::Processor::MakeUnique { max: 0 }
        );
        assert_eq!(
            draft_rule(&draft(0, "PRE-", "")).unwrap(),
            intruder::Processor::AddPrefix("PRE-".into())
        );
        // Every listed type makes a rule from sensible input.
        for (kind, name) in RULE_KINDS.iter().enumerate() {
            let (a, b) = match kind {
                3 | 18 => ("0", "1"),
                17 => ("2", ""),
                25 | 26 => ("\\{collab\\}", ""),
                _ => ("x", "y"),
            };
            assert!(draft_rule(&draft(kind, a, b)).is_ok(), "{name}");
        }
    }

    /// #891 review: Edit loads a rule into the row, and Update makes the
    /// same rule again, for every type.
    #[test]
    fn edit_loads_every_rule_type_back_into_the_row() {
        for (kind, name) in RULE_KINDS.iter().enumerate() {
            let (a, b) = match kind {
                3 | 18 => ("2", "3"),
                17 => ("5", ""),
                25 | 26 => ("x+", ""),
                _ => ("a+", "z"),
            };
            let rule = draft_rule(&RuleDraft {
                kind,
                a: a.into(),
                b: b.into(),
                ..RuleDraft::default()
            })
            .unwrap();
            let back = rule_draft_of(&rule);
            assert_eq!(back.kind, kind, "{name}");
            assert_eq!(draft_rule(&back).unwrap(), rule, "{name}");
        }
    }
}
