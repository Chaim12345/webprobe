//! Tool-owned desktop state. Extracted from `App` without changing defaults.
use crate::sent::Sent;
use crate::{analysis, compare, decoder_ops, net, seq_bits, sync::Mutex, table};
use eframe::egui;
use std::sync::Arc;
use webprobe_core::project::ProjectSent;
use webprobe_core::steps::Step;

pub struct ComparerState {
    /// Comparer items (shown in both tables), selections, comparison window.
    pub items: Vec<String>,
    /// The bytes of an item whose text is lossy (a binary body, a binary
    /// file), by position in `items`; kept in step by the methods below.
    /// Not saved with the project.
    pub raws: Vec<Option<Vec<u8>>>,
    /// The request each item is, or answers, when a tool sent it here; by
    /// position like `raws`.
    sent: Vec<Option<Sent>>,
    /// The list shows the items that have this text.
    pub filter: String,
    /// Which items have it: for the filter and the items it names.
    matching: crate::row_cache::RowCache<(String, usize, usize), Vec<usize>>,
    /// "Masked": the question, and the run.
    pub masked: crate::masked_compare::Masked,
    /// What the window shows is a masked comparison.
    of_masked: bool,
    /// Show the comparison as one text, or by what the messages say.
    pub inline: bool,
    pub by_meaning: bool,
    pub semantic: Option<Semantic>,
    pub sel1: Option<usize>,
    pub sel2: Option<usize>,
    pub table1: table::TableState,
    pub table2: table::TableState,
    pub paste_pending: bool,
    pub load_path: String,
    pub window: Option<(usize, usize, bool)>,
    /// The token-level comparison shown in the compare window, and the file
    /// its Export button writes.
    pub result: Option<crate::compare_view::Made>,
    /// Its two sides as the window draws them.
    pub drawn: crate::compare_view::Drawn,
    /// Comparer result window: Hex view, Sync views, shared scroll offset.
    pub hex: bool,
    pub sync: bool,
    pub scroll: egui::Vec2,
    /// Burp's previous/next arrows: the difference each pane is on, and a
    /// scroll offset to apply on the next frame after a move.
    pub diff_cursor: [Option<usize>; 3],
    pub diff_pending: [Option<f32>; 3],
    pub export_path: String,
    /// Which Compare button opened the window (Words, Bytes, Characters).
    pub unit_label: &'static str,
    /// The comparison being made of the items as they are now.
    comparing: crate::background_job::Job<Compared>,
    /// `window` came with a project and its comparison is still to be made.
    reopen: bool,
}

/// What differs in what two messages say, or why that is not known.
pub type Semantic = Result<Vec<webprobe_core::semantic_diff::Difference>, &'static str>;

struct Compared {
    semantic: Semantic,
    items: (usize, usize),
    label: &'static str,
    result: compare::Comparison,
    /// The window of an opened project: it keeps its saved view.
    reopened: bool,
}

/// What the Compare button `label` compares by.
pub fn compare_unit(label: &str) -> compare::Unit {
    match label {
        "Bytes" => compare::Unit::Bytes,
        "Characters" => compare::Unit::Chars,
        _ => compare::Unit::Words,
    }
}

impl ComparerState {
    /// Compare items `a` and `b` on a worker, by the bytes they stand for: a
    /// binary body's text is lossy. [`Self::take_compared`] opens the window.
    pub fn compare(&mut self, window: &egui::Context, a: usize, b: usize, label: &'static str) {
        self.start(window, (a, b), label, false);
    }

    /// An opened project had the comparison of `a` and `b` on the screen. It
    /// is open again from now on, for a save too, and compared when the
    /// Comparer is first drawn: opening a project does not wait for it.
    pub fn reopen(&mut self, a: usize, b: usize, bytes: bool) {
        self.window = Some((a, b, bytes));
        self.result = None;
        self.diff_cursor = [None; 3];
        self.of_masked = false;
        self.reopen = true;
    }

    /// Make the comparison [`Self::reopen`] left to be made (every frame).
    pub fn compare_reopened(&mut self, window: &egui::Context) {
        if std::mem::take(&mut self.reopen)
            && let Some((a, b, _)) = self.window
        {
            self.start(window, (a, b), self.unit_label, true);
        }
    }

    fn start(
        &mut self,
        window: &egui::Context,
        (a, b): (usize, usize),
        label: &'static str,
        reopened: bool,
    ) {
        let (left, right) = (self.bytes_of(a), self.bytes_of(b));
        self.comparing.start(window, "comparer", move || Compared {
            items: (a, b),
            label,
            result: compare::compare(&left, &right, compare_unit(label)),
            semantic: webprobe_core::semantic_diff::differences(&left, &right),
            reopened,
        });
    }

    pub fn is_comparing(&self) -> bool {
        self.comparing.is_running()
    }

    /// Show the comparison that was made (every frame).
    pub fn take_compared(&mut self) {
        let Some(made) = self.comparing.take() else {
            return;
        };
        self.result = Some(made.result.into());
        self.semantic = Some(made.semantic);
        self.of_masked = false;
        if !made.reopened {
            self.unit_label = made.label;
            self.show_result(made.items, made.label == "Bytes");
        }
    }

    /// Show what sending the requests of two items several times came to.
    pub fn show_masked(&mut self, answers: crate::masked_compare::Answers) {
        let (left, right) = &answers.first;
        self.semantic = Some(webprobe_core::semantic_diff::differences(left, right));
        self.result = Some(answers.result.into());
        self.of_masked = true;
        self.unit_label = "Words";
        self.show_result(answers.items, false);
    }

    /// Whether the window has a masked comparison: of answers that are not
    /// among the items, so a project does not open it again.
    pub fn is_masked(&self) -> bool {
        self.of_masked
    }

    fn show_result(&mut self, items: (usize, usize), bytes: bool) {
        self.diff_cursor = [None; 3];
        self.window = Some((items.0, items.1, bytes));
        // "Sync views in new Comparer results windows".
        self.sync = crate::ui_prefs::with(|p| p.tools.comparer_sync_views);
        self.hex = bytes;
        self.scroll = egui::Vec2::ZERO;
    }

    /// Add an item from bytes (a response, a file): shown as text, compared
    /// and measured as the bytes.
    pub fn push_bytes(&mut self, raw: &[u8]) {
        let at = self.items.len();
        self.push_unselected(raw);
        self.select_added(at, 1);
    }

    /// [`Self::push_bytes`] for a message a tool has: `sent` is the request it
    /// is, or answers.
    pub fn push_sent(&mut self, raw: &[u8], sent: Sent) {
        let at = self.items.len();
        self.push_bytes(raw);
        self.sent.resize(at, None);
        self.sent.push(Some(sent));
    }

    /// The request item `i` is, or answers, when that is known.
    pub fn sent_of(&self, i: usize) -> Option<&Sent> {
        self.sent.get(i)?.as_ref()
    }

    /// The items that have the filter's text, by position. Of a very long one
    /// the first megabyte is looked at.
    pub fn matching(&mut self) -> std::sync::Arc<Vec<usize>> {
        const MOST: usize = 1 << 20;
        let filter = self.filter.trim().to_string();
        let length = self.items.iter().map(String::len).sum();
        let (items, key) = (&self.items, (filter.clone(), self.items.len(), length));
        self.matching.rows_for(key, || {
            let has = |text: &String| {
                let mut end = text.len().min(MOST);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                webprobe_core::util::find_ci(&text[..end], &filter).is_some()
            };
            let each = items.iter().enumerate();
            each.filter(|(_, text)| has(text)).map(|(i, _)| i).collect()
        })
    }

    /// Add two items sent together (a request and its response, two
    /// responses): Burp selects the first in list 1 and the second in list 2,
    /// so they are ready to compare.
    pub fn push_pair(&mut self, first: &[u8], second: &[u8]) {
        let at = self.items.len();
        self.push_unselected(first);
        self.push_unselected(second);
        self.select_added(at, 2);
    }

    /// [`Self::push_pair`], with the request each of them is, or answers.
    pub fn push_sent_pair(&mut self, first: (&[u8], Sent), second: (&[u8], Sent)) {
        let at = self.items.len();
        self.push_pair(first.0, second.0);
        self.sent.resize(at, None);
        self.sent.extend([Some(first.1), Some(second.1)]);
    }

    fn push_unselected(&mut self, raw: &[u8]) {
        self.raws.resize(self.items.len(), None);
        let text = String::from_utf8_lossy(raw).into_owned();
        self.raws
            .push((text.as_bytes() != raw).then(|| raw.to_vec()));
        self.items.push(text);
    }

    /// Burp's selection when items arrive (Comparer panel, build 51467): one
    /// new item is selected in the first list when nothing is selected there,
    /// otherwise in the second; several at once put the first in list 1 and
    /// the next in list 2.
    fn select_added(&mut self, first: usize, count: usize) {
        match count {
            0 => {}
            1 if self.sel1.is_none() => self.sel1 = Some(first),
            1 => self.sel2 = Some(first),
            _ => {
                self.sel1 = Some(first);
                self.sel2 = Some(first + 1);
            }
        }
    }

    /// The bytes item `i` stands for.
    pub fn bytes_of(&self, i: usize) -> Vec<u8> {
        match self.raws.get(i) {
            Some(Some(raw)) => raw.clone(),
            _ => self
                .items
                .get(i)
                .map(|t| t.as_bytes().to_vec())
                .unwrap_or_default(),
        }
    }

    /// The length of item `i` in bytes.
    pub fn len_of(&self, i: usize) -> usize {
        match self.raws.get(i) {
            Some(Some(raw)) => raw.len(),
            _ => self.items.get(i).map_or(0, String::len),
        }
    }

    pub fn remove(&mut self, i: usize) {
        self.comparing = Default::default();
        self.masked.close();
        if i < self.items.len() {
            self.items.remove(i);
            if i < self.raws.len() {
                self.raws.remove(i);
            }
            if i < self.sent.len() {
                self.sent.remove(i);
            }
        }
    }

    pub fn clear(&mut self) {
        self.comparing = Default::default();
        self.masked.close();
        self.items.clear();
        self.raws.clear();
        self.sent.clear();
    }

    /// Replace the items with text ones.
    pub fn set_items(&mut self, items: Vec<String>) {
        self.comparing = Default::default();
        self.masked.close();
        self.items = items;
        self.raws.clear();
        self.sent.clear();
    }

    /// The bytes of the lossy items, base64, as a project file keeps them;
    /// empty when every item is plain text.
    pub fn saved_raws(&self) -> Vec<Option<String>> {
        if self.raws.iter().all(Option::is_none) {
            return Vec::new();
        }
        (0..self.items.len())
            .map(|i| {
                self.raws
                    .get(i)
                    .and_then(Option::as_ref)
                    .map(|raw| crate::util::b64_encode(raw))
            })
            .collect()
    }

    /// The requests of the items, as a project file keeps them; empty when no
    /// item has one.
    pub fn saved_sent(&self) -> Vec<Option<ProjectSent>> {
        if self.sent.iter().all(Option::is_none) {
            return Vec::new();
        }
        (0..self.items.len())
            .map(|i| self.sent_of(i).map(Sent::saved))
            .collect()
    }

    /// The requests of a loaded project's items, once those are in.
    pub fn restore_sent(&mut self, saved: &[Option<ProjectSent>]) {
        let saved = saved.iter().take(self.items.len());
        self.sent = saved
            .map(|sent| sent.as_ref().and_then(Sent::restored))
            .collect();
    }

    /// Replace the items with a loaded project's: text, and the bytes of the
    /// lossy ones. Bytes that are not valid base64, or whose text is not the
    /// item's, are dropped, so the item stays the text it shows.
    pub fn set_items_with_raws(&mut self, items: Vec<String>, saved: &[Option<String>]) {
        self.comparing = Default::default();
        self.raws = items
            .iter()
            .enumerate()
            .map(|(i, text)| {
                let raw = crate::util::b64_decode(saved.get(i)?.as_deref()?).ok()?;
                (String::from_utf8_lossy(&raw) == text.as_str()).then_some(raw)
            })
            .collect();
        self.masked.close();
        self.sent.clear();
        self.items = items;
    }
}

impl Default for ComparerState {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            raws: Vec::new(),
            sent: Vec::new(),
            filter: String::new(),
            matching: Default::default(),
            masked: Default::default(),
            of_masked: false,
            inline: false,
            by_meaning: false,
            semantic: None,
            sel1: None,
            sel2: None,
            table1: table::TableState::sorted(),
            table2: table::TableState::sorted(),
            paste_pending: false,
            load_path: String::new(),
            window: None,
            result: None,
            hex: false,
            sync: false,
            scroll: egui::Vec2::ZERO,
            diff_cursor: [None; 3],
            diff_pending: [None; 3],
            export_path: std::env::temp_dir()
                .join("comparer.html")
                .display()
                .to_string(),
            unit_label: "Words",
            comparing: Default::default(),
            reopen: false,
            drawn: Default::default(),
        }
    }
}

/// One stage of the Decoder below its input.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct DecoderStage {
    /// Bytes, so a lone non-UTF-8 byte passes through exactly (#958).
    pub bytes: Vec<u8>,
    /// Shown as hex.
    pub hex: bool,
    /// What made it. None for a stage of an older project.
    pub step: Option<Step>,
    /// The bytes of the stage above that it was applied to. None for all.
    pub part: Option<(usize, usize)>,
}

/// The Hex view's text of a Decoder stage while it is edited.
#[derive(Clone, Default)]
pub struct HexEdit {
    pub text: String,
    /// The bytes the text was made of or last gave. When the stage has others,
    /// they came from elsewhere, and the text is an old one (#2156).
    pub of: Vec<u8>,
}

#[derive(Default)]
pub struct DecoderState {
    /// Decoder: the input pane shows hex.
    pub hex: bool,
    /// The stages after the input.
    pub chain: Vec<DecoderStage>,
    /// The operation whose arguments are being filled in, and the stage it
    /// will read.
    pub form: Option<(usize, Step)>,
    /// What is typed in "Find an operation".
    pub find: String,
    /// The rest of a recipe that waits for the arguments in `form`.
    pub pending: Vec<webprobe_core::saved_items::RecipeStep>,
    /// The saved recipes (#2095).
    pub saved: crate::saved_items_ui::SavedItems,
    /// The key store, for an operation whose key is given by its name. The
    /// page sets it; None (a test) has no stored key.
    pub keys: Option<webprobe_core::jwt_keys::JwtKeyStore>,
    pub input: Vec<u8>,
    /// The input the stages were made from. When `input` is another one, a tool
    /// sent it here.
    pub made_from: Vec<u8>,
    /// The stage with selected text, and its bytes: what an operation is
    /// applied to.
    pub selected: Option<(usize, (usize, usize))>,
    pub results: Vec<(String, String)>,
    /// Latest Decoder output (P-07).
    pub output: Vec<u8>,
    /// #958: a stage's Hex view text while it is being edited (by stage
    /// index); its bytes follow once the text is whole hex pairs.
    pub hex_edit: std::collections::HashMap<usize, HexEdit>,
    /// The last transform that failed. Kept off the stage stack so a bad
    /// decode does not become the next pane.
    pub error: String,
    pub sel_decode: Option<decoder_ops::Op>,
    pub sel_encode: Option<decoder_ops::Op>,
    pub sel_hash: Option<decoder_ops::Op>,
}

pub struct SequencerState {
    /// Sequencer (Burp layout): sub-tab, requests sent here, token location
    /// (0 cookie, 1 form field, 2 custom regex), live capture state.
    pub sub: usize,
    pub requests: Vec<net::HistEntry>,
    pub req_sel: Option<usize>,
    pub table: table::TableState,
    pub loc: usize,
    pub field: String,
    /// The token locations the selected response has.
    pub names: crate::sequencer_ui::Names,
    pub custom: crate::extract_form::ExtractForm,
    /// The form behind "Configure" is open.
    pub custom_open: bool,
    pub preview: crate::sequencer_ui::Preview,
    pub load_path: String,
    pub live_buf: Option<Arc<Mutex<Vec<Vec<u8>>>>>,
    pub live_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Pause switch of the running live capture (Burp's Pause / Resume):
    /// the capture thread waits on it between requests.
    pub live_pause: Option<crate::sequencer_ui::PauseGate>,
    /// Live-capture counters (requests made, transport errors) shared
    /// with the capture thread; the Live capture view reads them each
    /// frame while a capture runs (#577).
    pub live_counts: Option<
        Arc<(
            std::sync::atomic::AtomicUsize,
            std::sync::atomic::AtomicUsize,
        )>,
    >,
    /// Outcome the capture thread leaves when it exits (auto-stop reason
    /// or final token count); drained into `status` by the view (#577).
    pub live_outcome: Option<Arc<Mutex<Option<String>>>>,
    pub mode: usize,
    pub ignore_abnormal: bool,
    /// Live capture: stop after this many tokens; re-analyse as they arrive.
    pub capture_limit: usize,
    pub auto_analyze: bool,
    pub selector: String,
    pub manual: String,
    pub samples: Vec<Vec<u8>>,
    /// Tokens left out of `samples` for their length.
    pub ignored: usize,
    /// `samples` came from a live capture, not from Manual load.
    pub samples_live: bool,
    /// The captured tokens, while `samples` holds those of Manual load.
    pub captured: Vec<Vec<u8>>,
    pub stats: Option<analysis::TokenStats>,
    pub report: Option<analysis::SequencerReport>,
    /// The analysis of `samples` (or why it was refused) and the file its
    /// export buttons write to.
    pub bits: Option<Result<seq_bits::Report, seq_bits::Refusal>>,
    /// The analysis that runs now, beside the view.
    pub analysis: crate::sequencer_run::AnalysisRun,
    /// Burp's token handling and analysis options.
    pub settings: seq_bits::Settings,
    pub export_path: String,
    pub status: String,
}
impl Default for SequencerState {
    fn default() -> Self {
        Self {
            sub: 0,
            requests: Vec::new(),
            req_sel: None,
            table: table::TableState::sorted(),
            loc: 0,
            field: String::new(),
            names: Default::default(),
            custom: crate::extract_form::ExtractForm::of_regex(""),
            custom_open: false,
            preview: Default::default(),
            load_path: String::new(),
            live_buf: None,
            live_stop: None,
            live_pause: None,
            live_counts: None,
            live_outcome: None,
            mode: 0,
            ignore_abnormal: true,
            capture_limit: 20_000,
            auto_analyze: true,
            // No cookie is assumed (#1203): the choices come from the
            // selected request's response, as in Burp.
            selector: String::new(),
            manual: String::new(),
            samples: Vec::new(),
            ignored: 0,
            samples_live: false,
            captured: Vec::new(),
            stats: None,
            report: None,
            bits: None,
            analysis: Default::default(),
            settings: seq_bits::Settings::default(),
            export_path: std::env::temp_dir()
                .join("sequencer-analysis.csv")
                .display()
                .to_string(),
            status: String::new(),
        }
    }
}

/// #972: Burp's "Configure target details": the fields as typed, for one
/// tab. The target is only ever set from here (or the project), never from
/// the request text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetDraft {
    pub tab: u64,
    pub host: String,
    pub port: String,
    pub https: bool,
    pub sni_on: bool,
    pub sni: String,
    /// Opened by Send on a tab with no target: OK sends.
    pub send_after: bool,
}

/// A target the dialog accepted: host, port, HTTPS and the SNI override.
pub type Target = (String, u16, bool, Option<String>);

impl TargetDraft {
    /// The dialog for `tab`: its target, or (none yet) host and port
    /// prefilled from the request's Host header.
    pub fn for_tab(
        tab: &webprobe_core::net::RepTab,
        sni: Option<&String>,
        send_after: bool,
    ) -> Self {
        let (host, port) = if tab.host.trim().is_empty() {
            let parts = crate::util::parse_http(tab.request.as_bytes());
            let header = crate::util::get_header(&parts.headers, "Host").unwrap_or_default();
            let default = if tab.https { 443 } else { 80 };
            if header.trim().is_empty() {
                (String::new(), default)
            } else {
                webprobe_core::net::split_h_p(header.trim(), default)
            }
        } else {
            (tab.host.clone(), tab.port)
        };
        TargetDraft {
            tab: tab.id,
            host,
            port: port.to_string(),
            https: tab.https,
            sni_on: sni.is_some(),
            sni: sni.cloned().unwrap_or_default(),
            send_after,
        }
    }

    /// The target these fields give, or what is wrong with them.
    pub fn target(&self) -> Result<Target, &'static str> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Enter the host");
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or("Enter a port from 1 to 65535")?;
        let sni = if self.sni_on {
            let name = self.sni.trim();
            if !webprobe_core::net::sni_name_ok(name) && name != webprobe_core::net::NO_SERVER_NAME
            {
                return Err("The SNI name may hold only letters, digits, '.', '-' and '_'");
            }
            Some(name.to_string())
        } else {
            None
        };
        Ok((host.to_string(), port, self.https, sni))
    }
}

/// How Repeater's request and response stand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Arrangement {
    #[default]
    Columns,
    Rows,
    OneAtATime,
}

impl Arrangement {
    pub(crate) const ALL: [Self; 3] = [Self::Columns, Self::Rows, Self::OneAtATime];

    /// Its name in a project file.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Columns => "columns",
            Self::Rows => "rows",
            Self::OneAtATime => "one_at_a_time",
        }
    }

    pub(crate) fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }
}

/// One of Repeater's messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Pane {
    #[default]
    Request,
    Response,
}

/// Repeater UI only. The separate repeater_ops::State also owns Intercept and
/// WebSocket behavior and is deliberately not folded into this view state.
pub struct RepeaterState {
    /// The request's share of both panes.
    pub split: f32,
    pub(crate) arrangement: Arrangement,
    /// The pane that shows while one shows at a time.
    pub(crate) front: Pane,
    pub req_pane: crate::msgpane::PaneState,
    pub resp_pane: crate::msgpane::PaneState,
    /// #972: "Configure target details" while open: the draft, for which
    /// tab, and whether OK sends (it was opened by Send on a tab with no
    /// target).
    pub target_dialog: Option<TargetDraft>,
    /// #972: each tab's "Override SNI" server name, by tab id.
    pub sni: std::collections::HashMap<u64, String>,
    pub update_cl: bool,
    pub sel: usize,
    /// Legacy response/request view choices. Kept even though current panes
    /// store their own views, so this structural change removes no state.
    pub view: usize,
    pub req_view: usize,
    /// AR-09: the bytes of each tab's binary request body, by tab id. The
    /// editor holds text, and two different bodies can read the same there
    /// (`ff` and `fe` are both U+FFFD), so the text alone cannot say which
    /// bytes a tab holds.
    pub bodies: std::collections::HashMap<u64, Vec<u8>>,
    /// Repeater tab groups (R-12): membership and colours, the create/edit
    /// dialog and the group send in flight (was `App::rep_grp`; F-15 #1309).
    pub groups: crate::repeater_groups::RepGroupState,
}

/// Where the body of request text starts.
fn body_at(request: &str) -> Option<usize> {
    request.find("\r\n\r\n").map(|i| i + 4)
}

impl RepeaterState {
    /// This tab's own bytes for `request`, when its body text is still
    /// their lossy view.
    fn own_body(&self, tab: u64, request: &str) -> Option<(usize, &[u8])> {
        let start = body_at(request)?;
        let body = self.bodies.get(&tab)?;
        (String::from_utf8_lossy(body) == request[start..]).then_some((start, body.as_slice()))
    }

    /// Take the bytes now remembered for `request` as this tab's: after the
    /// tab was made, or its editor changed the message (a hex edit can
    /// change a byte without changing the text). For a body the user edited
    /// nothing is remembered: the edit is applied to the tab's bytes.
    pub fn capture_body(&mut self, tab: u64, request: &str) {
        let body = crate::util::binary_body_of(request.as_bytes())
            .or_else(|| self.edited_body(tab, request));
        match body {
            Some(body) => self.bodies.insert(tab, body),
            None => self.bodies.remove(&tab),
        };
    }

    /// This tab's bytes with the change that makes them read as the body of
    /// `request`, remembered for the tools that have only the text. None when
    /// no byte needs it, or the text may be another message's.
    fn edited_body(&self, tab: u64, request: &str) -> Option<Vec<u8>> {
        let (head, text) = request.split_at(body_at(request)?);
        let body = webprobe_core::text_edit::apply_around(self.bodies.get(&tab)?, text)?;
        std::str::from_utf8(&body).is_err().then(|| {
            crate::util::remember_edited_body(&[head.as_bytes(), &body].concat());
            body
        })
    }

    /// Before a tab's request is shown or sent: make its own bytes the ones
    /// remembered for that text, whatever another tab with the same text
    /// did since. A tab seen for the first time takes what is remembered.
    pub fn sync_body(&mut self, tab: u64, request: &str) {
        match self.own_body(tab, request) {
            Some((start, body)) => {
                if crate::util::binary_body_of(request.as_bytes()).as_deref() != Some(body) {
                    let raw = [&request.as_bytes()[..start], body].concat();
                    crate::util::remember_binary_body(&raw);
                }
            }
            None => self.capture_body(tab, request),
        }
    }

    /// The bytes to send or save for a tab's request text.
    pub fn wire(&self, tab: u64, request: &str) -> Vec<u8> {
        match self.own_body(tab, request) {
            Some((start, body)) => [&request.as_bytes()[..start], body].concat(),
            None => crate::util::restore_binary_body(request.as_bytes()),
        }
    }

    /// After the head of a tab's request was rewritten (line endings
    /// normalized) and `request` is the new text: the body stays this
    /// tab's. A tab whose body was only ever text keeps that text as its
    /// bytes, so it does not take over the bytes another tab remembered
    /// for the same lossy text.
    pub fn keep_body_after_head_change(&mut self, tab: u64, request: &str) {
        if self.own_body(tab, request).is_none() {
            // Only text with U+FFFD in it can be mistaken for a binary body.
            match body_at(request) {
                Some(start) if request[start..].contains('\u{fffd}') => {
                    self.bodies
                        .insert(tab, request.as_bytes()[start..].to_vec());
                }
                _ => {
                    self.bodies.remove(&tab);
                }
            }
        }
        if self.bodies.contains_key(&tab) {
            self.sync_body(tab, request);
        }
    }

    /// The bytes a group send puts on the wire for a tab: as [`Self::wire`],
    /// with the head's line endings normalized first when `normalize` is
    /// on. The body is this tab's own bytes, or its text.
    pub fn wire_for_group(&self, tab: u64, request: &str, normalize: bool) -> Vec<u8> {
        if !normalize {
            return self.wire(tab, request);
        }
        let fixed = crate::repeater_ops::normalize_http1_line_endings(request);
        if fixed == request {
            return self.wire(tab, request);
        }
        match self.own_body(tab, &fixed) {
            Some((start, body)) => [&fixed.as_bytes()[..start], body].concat(),
            None => fixed.into_bytes(),
        }
    }

    /// The binary body to store with a saved tab, if it has one.
    pub fn body_of(&self, tab: u64, request: &str) -> Option<Vec<u8>> {
        match self.own_body(tab, request) {
            Some((_, body)) => Some(body.to_vec()),
            None => crate::util::binary_body_of(request.as_bytes()),
        }
    }
}

impl Default for RepeaterState {
    fn default() -> Self {
        Self {
            split: 0.5,
            arrangement: Default::default(),
            front: Default::default(),
            req_pane: crate::msgpane::PaneState {
                view: 1,
                ..Default::default()
            },
            resp_pane: crate::msgpane::PaneState::default(),
            target_dialog: None,
            sni: Default::default(),
            update_cl: true,
            sel: 0,
            view: 0,
            req_view: 1,
            bodies: Default::default(),
            groups: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RepeaterState;
    #[test]
    fn repeater_defaults_preserve_the_original_app_constructor() {
        let state = RepeaterState::default();
        assert_eq!(state.split, 0.5);
        assert_eq!(state.req_pane.view, 1);
        assert_eq!(state.resp_pane.view, 0);
        assert!(state.target_dialog.is_none());
        assert!(state.update_cl);
        assert_eq!(state.sel, 0);
        assert_eq!(state.view, 0);
        assert_eq!(state.req_view, 1);
    }
}

#[cfg(test)]
mod repeater_body_tests {
    use super::RepeaterState;
    use crate::util;

    /// AR-09 (#240): two tabs whose requests are the same text (same head,
    /// bodies that read as the same lossy character) each send and save
    /// their own bytes, in whichever order they are shown, edited or sent.
    #[test]
    fn tabs_with_the_same_request_text_keep_their_own_body_bytes() {
        let head = "POST /ar09-same-head HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\n";
        let raw = |b: u8| [head.as_bytes(), &[b]].concat();
        let text = format!("{head}\u{fffd}");
        let mut st = RepeaterState::default();
        // Tab 1 is made from a capture ending ff, tab 2 from one ending fe.
        util::remember_binary_body(&raw(0xff));
        st.capture_body(1, &text);
        util::remember_binary_body(&raw(0xfe));
        st.capture_body(2, &text);
        assert_eq!(st.wire(1, &text), raw(0xff));
        assert_eq!(st.wire(2, &text), raw(0xfe));
        assert_eq!(st.body_of(1, &text), Some(vec![0xff]));

        // Showing or sending tab 1 makes the Hex tab and the send worker
        // (which only have the text) see tab 1's byte; then tab 2's.
        st.sync_body(1, &text);
        assert_eq!(util::restore_binary_body(text.as_bytes()), raw(0xff));
        st.sync_body(2, &text);
        assert_eq!(util::restore_binary_body(text.as_bytes()), raw(0xfe));

        // A hex edit in tab 1 that leaves the text as it was.
        st.sync_body(1, &text);
        let mut edited = text.clone();
        assert!(crate::msgpane::set_hex_byte(&mut edited, head.len(), "fd"));
        assert_eq!(edited, text);
        st.capture_body(1, &edited);
        assert_eq!(st.wire(1, &text), raw(0xfd));
        assert_eq!(st.wire(2, &text), raw(0xfe), "tab 2 is untouched");

        // A body typed over as text is sent as typed and holds no bytes.
        let typed = format!("{head}a");
        st.sync_body(1, &typed);
        assert_eq!(st.wire(1, &typed), typed.as_bytes());
        assert_eq!(st.body_of(1, &typed), None);
        // A tab first seen takes what is remembered for its text: the
        // newest, which is tab 1's hex edit.
        st.sync_body(3, &text);
        assert_eq!(st.wire(3, &text), raw(0xfd));
    }

    /// The file name in an upload is typed over, one key at a time: the file
    /// is sent and saved as it was, also by a tool that has only the text.
    #[test]
    fn typing_in_a_body_keeps_the_binary_data_beside_it() {
        let head = "POST /typed-upload HTTP/1.1\r\nHost: h\r\n\r\n";
        let raw = |name: &str| {
            let part = format!("{head}--b\r\nfilename=\"{name}\"\r\n\r\n");
            [part.as_bytes(), b"\x89PNG\xff\xd8\r\n--b--"].concat()
        };
        let text = |name: &str| String::from_utf8_lossy(&raw(name)).into_owned();
        let mut st = RepeaterState::default();
        util::remember_binary_body(&raw("a.png"));
        st.capture_body(1, &text("a.png"));
        for name in ["a.pn", "a.p", "a.ph", "a.php"] {
            st.capture_body(1, &text(name));
            st.sync_body(1, &text(name));
        }
        assert_eq!(st.wire(1, &text("a.php")), raw("a.php"));
        assert_eq!(
            st.body_of(1, &text("a.php")).unwrap(),
            raw("a.php")[head.len()..]
        );
        assert_eq!(
            util::restore_binary_body(text("a.php").as_bytes()),
            raw("a.php")
        );
        // The steps on the way are not kept, what was captured is.
        assert_eq!(util::binary_body_of(text("a.ph").as_bytes()), None);
        assert_eq!(
            util::restore_binary_body(text("a.png").as_bytes()),
            raw("a.png")
        );
        // Another message in the same tab does not take these bytes.
        let other = format!("{head}\u{fffd} of its own \u{fffd}");
        st.capture_body(1, &other);
        assert_eq!(st.wire(1, &other), other.as_bytes());
    }

    /// "Normalize HTTP/1 line endings" rewrites only the head: a tab keeps
    /// its own body, and a body that was only ever text does not take the
    /// bytes another tab remembered for the same lossy text.
    #[test]
    fn a_head_change_keeps_each_tabs_own_body() {
        let mut st = RepeaterState::default();
        let crlf = "POST /norm-own HTTP/1.1\r\nHost: a\r\n\r\n\u{fffd}";
        let lf = "POST /norm-own HTTP/1.1\nHost: a\n\n\u{fffd}";
        let raw = |b: u8| [&crlf.as_bytes()[..crlf.len() - 3], &[b][..]].concat();
        // Tab 1 holds the byte ff under the CRLF head.
        crate::util::remember_binary_body(&raw(0xff));
        st.capture_body(1, crlf);
        // Tab 2 has the same text with an LF head: its body is the typed
        // character, three bytes of UTF-8.
        st.sync_body(2, lf);
        assert_eq!(st.wire_for_group(2, lf, true), crlf.as_bytes());
        assert_eq!(st.wire_for_group(2, lf, false), lf.as_bytes());
        let fixed = crate::repeater_ops::normalize_http1_line_endings(lf);
        assert_eq!(fixed, crlf);
        st.keep_body_after_head_change(2, &fixed);
        assert_eq!(st.wire(2, &fixed), crlf.as_bytes(), "tab 2 sends its text");
        assert_eq!(
            crate::util::restore_binary_body(fixed.as_bytes()),
            crlf.as_bytes(),
            "the send worker, which has only the text, sees tab 2's body"
        );
        // Tab 1 still holds its byte, also for a group send.
        assert_eq!(st.wire(1, crlf), raw(0xff));
        assert_eq!(st.wire_for_group(1, crlf, true), raw(0xff));
        st.keep_body_after_head_change(1, crlf);
        assert_eq!(crate::util::restore_binary_body(crlf.as_bytes()), raw(0xff));
    }
}

#[cfg(test)]
mod comparer_selection_tests {
    use super::ComparerState;

    /// #2094: the list is filtered by the text of the items, and an item keeps
    /// the request it came with while others go.
    #[test]
    fn items_are_filtered_and_keep_their_requests() {
        let sent = |path: &str| crate::sent::Sent {
            request: format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes(),
            host: "a.test".into(),
            port: 443,
            https: true,
            tab: None,
        };
        let mut c = ComparerState::default();
        c.items.push("pasted text".into());
        c.push_sent(b"First answer", sent("/1"));
        c.push_sent_pair((b"second", sent("/2")), (b"third ANSWER", sent("/3")));
        assert_eq!(*c.matching(), [0, 1, 2, 3]);
        c.filter = " answer ".into();
        assert_eq!(*c.matching(), [1, 3]);
        assert_eq!(c.sent_of(0), None);
        assert_eq!(c.sent_of(3), Some(&sent("/3")));
        c.remove(1);
        assert_eq!(*c.matching(), [2], "the items are others now");
        assert_eq!(c.sent_of(1), Some(&sent("/2")));
        c.push_bytes(b"loaded");
        assert_eq!(c.sent_of(3), None);
        c.set_items(vec!["new".into()]);
        assert_eq!(c.sent_of(0), None);
    }

    /// The requests of the items are in the project, also after one of the
    /// items went.
    #[test]
    fn the_requests_of_the_items_come_back_with_the_project() {
        let sent = |path: &str| crate::sent::Sent {
            request: [b"POST ", path.as_bytes(), b" HTTP/1.1\r\n\r\n\xff\x00"].concat(),
            host: "a.test".into(),
            port: 8443,
            https: true,
            tab: None,
        };
        let open = |app: &mut crate::App| {
            let data = crate::project_io::project_snapshot(app);
            let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
            // What was in the Comparer before goes with its requests.
            other.comparer.push_sent(b"old", sent("/old"));
            crate::project_io::apply_project(&mut other, &data, true);
            other
        };
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.comparer.push_bytes(b"pasted");
        assert!(app.comparer.saved_sent().is_empty(), "nothing to save");
        assert_eq!(open(&mut app).comparer.sent_of(0), None);

        app.comparer.push_sent(b"gone", sent("/0"));
        app.comparer
            .push_sent_pair((b"one", sent("/1")), (b"two", sent("/2")));
        app.comparer.push_bytes(b"loaded");
        app.comparer.remove(1);
        let mut other = open(&mut app);
        assert_eq!(other.comparer.items, ["pasted", "one", "two", "loaded"]);
        let come_back = |c: &ComparerState| -> Vec<Option<crate::sent::Sent>> {
            (0..4).map(|i| c.sent_of(i).cloned()).collect()
        };
        let expected = vec![None, Some(sent("/1")), Some(sent("/2")), None];
        assert_eq!(come_back(&other.comparer), expected);
        // And once more, from the opened project.
        assert_eq!(come_back(&open(&mut other).comparer), expected);

        // Of a damaged file: more requests than items, one unreadable.
        let mut saved = other.comparer.saved_sent();
        saved[1].as_mut().unwrap().request = "not base64!".into();
        other.comparer.set_items(vec!["a".into(), "b".into()]);
        other.comparer.restore_sent(&saved);
        assert_eq!(other.comparer.sent_of(1), None);
        assert_eq!(other.comparer.saved_sent(), [], "none is left");
    }

    /// #1875: a comparison is made on a worker, and one of items that were
    /// taken away meanwhile is given up.
    #[test]
    fn a_comparison_opens_its_window_when_it_is_made() {
        let ctx = eframe::egui::Context::default();
        let mut c = ComparerState::default();
        c.push_pair(b"one two", b"one three");
        c.compare(&ctx, 0, 1, "Bytes");
        assert!(c.is_comparing());
        crate::background_job::tests::wait_for(|| {
            c.take_compared();
            c.window
        });
        assert_eq!(c.window, Some((0, 1, true)));
        assert!(c.hex && !c.is_comparing());
        assert!(c.result.as_ref().is_some_and(|r| r.differences > 0));

        c.window = None;
        c.compare(&ctx, 0, 1, "Words");
        c.remove(0);
        assert!(!c.is_comparing());
        c.take_compared();
        assert_eq!(c.window, None);
    }

    /// Burp: the first item goes to list 1, the next to list 2; a pair sent
    /// together is selected as list 1 / list 2 even when list 1 already had
    /// a selection.
    #[test]
    fn added_items_are_selected_as_burp_does() {
        let mut c = ComparerState::default();
        c.push_bytes(b"one");
        assert_eq!((c.sel1, c.sel2), (Some(0), None));
        c.push_bytes(b"two");
        assert_eq!((c.sel1, c.sel2), (Some(0), Some(1)));
        c.push_bytes(b"three");
        assert_eq!((c.sel1, c.sel2), (Some(0), Some(2)));
        c.push_pair(b"req", b"resp");
        assert_eq!((c.sel1, c.sel2), (Some(3), Some(4)));
        assert_eq!(c.items.len(), 5);
    }
}
