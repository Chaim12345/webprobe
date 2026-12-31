// Burp's HTTP message pane and Inspector, as drawn by build 52685 in the
// Proxy history, Logger and Repeater (live reference window, 2026-11-16):
//
//   Request                                      [layout buttons]
//   Pretty   Raw   Hex   (Render on responses)        [\n] [menu]
//   1 GET / HTTP/1.1                       <- httpFirstLine
//   2 Host: example.com                    <- headerName / headerValue
//   ...
//   (?) (gear) (<) (>) [Search..................] 0 highlights
//
// Colours come from ui.editor.message.* in burp/theme/LightTheme.json and
// DarkTheme.json via theme::editor_colours(). Search matches are painted with
// editor.message.highlight.search and counted in the "N highlights" label.

use eframe::egui::{self, Color32, FontId, RichText, TextFormat, Ui, text::LayoutJob};

use crate::theme::{self, c};
use crate::util;

/// Most bytes of one message the panes and the Inspector look at. Selecting a
/// huge stored entry must not copy, hash, pretty-print or parse the whole
/// body: the view works on this prefix and says so. The stored capture is
/// never changed.
pub const PREVIEW_MAX_BYTES: usize = 1 << 20;

/// The part of `bytes` that is previewed: the prefix up to
/// [`PREVIEW_MAX_BYTES`] and whether bytes were left out. Slicing does not
/// read or copy the rest.
pub fn preview_of(bytes: &[u8]) -> (&[u8], bool) {
    if bytes.len() > PREVIEW_MAX_BYTES {
        (&bytes[..PREVIEW_MAX_BYTES], true)
    } else {
        (bytes, false)
    }
}

#[derive(Clone, Debug)]
pub struct PaneState {
    /// 0 Pretty, 1 Raw, 2 Hex, 3 Render (responses only).
    pub view: usize,
    pub search: String,
    pub wrap: bool,
    /// Show non-printable characters (Burp's "\n" toggle).
    pub show_np: bool,
    /// Current search match (the < > buttons step through the highlights).
    pub cur: usize,
    /// Scroll the current match into view on the next frame.
    pub jump: bool,
    /// Search options (gear): case sensitive, and the text is an expression.
    pub case_sensitive: bool,
    pub regex: bool,
    /// The search text [`PaneState::look`] was last asked for, and how it is
    /// read: every line that is drawn asks.
    pub(crate) last_look: std::cell::RefCell<(String, Look)>,
    /// Last text selection in an editable pane, as char indices.
    pub sel: Option<(usize, usize)>,
    /// #1398: highlight ranges to paint, as byte ranges into the message
    /// the pane shows (a manual issue's evidence highlights). The caller
    /// sets them for each message; painted only where the shown lines are
    /// the message's own bytes.
    pub marks: Vec<(usize, usize)>,
    /// "URL-encode as you type" (E-06): typed key characters are encoded.
    pub live_url_encode: bool,
    /// Pasted line breaks follow the HTTP message's CRLF (UAT-06); off for
    /// non-HTTP payloads such as WebSocket messages.
    pub crlf_paste: bool,
    /// The text of an editable pane had the keyboard focus on the last
    /// frame (extension hotkeys of the message editor fire only then).
    pub focused: bool,
    /// What a read-only pane derived from the message it shows (lines, row
    /// positions, search matches): built when the message, view, width or
    /// search changes and dropped with the selection (#1693).
    pub(crate) cache: Option<ViewCache>,
    /// The "JSON Web Token" view, offered when the message holds a token.
    pub(crate) jwt: crate::jwt_tab::Pane,
    /// The "ViewState" view, offered when the message holds ASP.NET state.
    pub(crate) viewstate: crate::viewstate_tab::Pane,
    /// The "GraphQL" tab of an editable pane (NX-17).
    pub(crate) gql: Option<Box<crate::gql_tab::Slot>>,
    /// The identity of the bytes the next `message_pane` call shows, when
    /// the caller has one that needs no reading (`Body::stored_identity`:
    /// equal identity, equal bytes). Set before each call; the call takes
    /// it. Without it the pane fingerprints the bytes on every frame.
    pub stable: Option<(usize, usize)>,
    /// Where the page the next `message_pane` call shows came from, for the
    /// Render tab ([`Self::for_page`]). The call takes it.
    pub(crate) page_from: Option<crate::render_tab::Source>,
    /// The Render tab shows a page's text, not its picture.
    pub(crate) render_as_text: bool,
    /// The extension editors that handle the message, shown beside the view
    /// tabs, and the one just clicked. The caller sets and takes them.
    pub(crate) editors: std::sync::Arc<[crate::ext_follow::Editor]>,
    pub(crate) editor_picked: Option<crate::ext_follow::Editor>,
    /// What the last frame of a pane cost (#1693, #1876).
    pub(crate) work: FrameWork,
    /// What an editable pane worked out for the text it holds.
    pub(crate) edit: EditCache,
    /// The bytes the text of an editable pane stands for, when the caller has
    /// them (#2047): the views show and change these, and a pane without them
    /// looks the body up by its text ([`hex_bytes`]).
    pub(crate) raw: Option<Vec<u8>>,
    /// The "Reflections" button (#2101), in a pane whose caller offers it
    /// before each call.
    pub(crate) reflections: crate::reflections_ui::Slot,
    /// The "Compare" button (#2093), offered in the same way.
    pub(crate) diff: crate::response_diff::Slot<webprobe_core::body::Body>,
}

/// What an editable pane keeps until its text, the search or the colours
/// change (#1876): a frame that changes nothing only reads the text to see
/// that.
#[derive(Clone, Debug, Default)]
pub(crate) struct EditCache {
    /// The hash of the text the tabs, `lines` and `highlights` are of.
    text: Option<u64>,
    lines: usize,
    /// The search matches: how many, and of which search.
    highlights: Option<(String, Look, usize)>,
    /// The coloured text, ready to be laid out.
    laid: Option<(EditKey, LayoutJob)>,
}

/// What the coloured text of an editable pane depends on.
#[derive(Clone, Debug, PartialEq)]
struct EditKey {
    text: u64,
    search: String,
    look: Look,
    size: f32,
    colours: theme::EditorColours,
    palette: theme::Palette,
    /// `ui_prefs::editor_generation`.
    generation: u64,
}

impl PaneState {
    /// How its search text is read.
    fn look(&self) -> Look {
        let mut kept = self.last_look.borrow_mut();
        if (kept.0 != self.search)
            || (kept.1.case_sensitive, kept.1.regex) != (self.case_sensitive, self.regex)
        {
            let look = Look::new(&self.search, self.case_sensitive, self.regex);
            *kept = (self.search.clone(), look);
        }
        kept.1.clone()
    }
}

impl Default for PaneState {
    fn default() -> Self {
        // A new editor starts as the user set it up (Settings > Appearance).
        let e = crate::ui_prefs::with(|p| p.editor.clone());
        Self {
            view: e.default_view.index(),
            search: String::new(),
            wrap: e.wrap,
            show_np: e.show_non_printing,
            cur: 0,
            jump: false,
            case_sensitive: e.case_sensitive_search,
            regex: e.regex_search,
            last_look: Default::default(),
            sel: None,
            marks: Vec::new(),
            live_url_encode: false,
            crlf_paste: true,
            focused: false,
            cache: None,
            jwt: Default::default(),
            viewstate: Default::default(),
            gql: None,
            stable: None,
            page_from: None,
            render_as_text: false,
            editors: Default::default(),
            editor_picked: None,
            work: FrameWork::default(),
            edit: EditCache::default(),
            raw: None,
            reflections: Default::default(),
            diff: Default::default(),
        }
    }
}

impl PaneState {
    /// Say where the response shown next came from. It is only worked out
    /// when the Render tab, which needs it, is the one on screen.
    pub(crate) fn for_page(&mut self, from: impl FnOnce() -> Option<crate::render_tab::Source>) {
        self.page_from = if self.view == 3 { from() } else { None };
    }

    /// Put a drawn page in the Render tab, for the message it shows.
    #[cfg(test)]
    pub(crate) fn set_page_drawn(&mut self, ctx: &egui::Context) {
        let cache = self.cache.as_mut().expect("a message is shown");
        cache.page.set_drawn(ctx);
    }

    #[cfg(test)]
    pub(crate) fn page_is_drawn(&self) -> bool {
        self.cache.as_ref().is_some_and(|c| c.page.is_drawn())
    }
}

/// A pane's view tabs, with the JWT one when the message holds a token and
/// the ViewState one when it holds ASP.NET state (`extra`, in that order).
/// `view` falls back to `fallback` when the tab it names is not offered.
fn view_tabs(ui: &mut Ui, base: &[&str], extra: [bool; 2], view: &mut usize, fallback: usize) {
    const EXTRA: [(usize, &str); 2] = [
        (crate::jwt_tab::VIEW, crate::jwt_tab::LABEL),
        (crate::viewstate_tab::VIEW, crate::viewstate_tab::LABEL),
    ];
    let offered: Vec<(usize, &str)> = EXTRA
        .into_iter()
        .zip(extra)
        .filter_map(|(tab, on)| on.then_some(tab))
        .collect();
    let mut labels = base.to_vec();
    labels.extend(offered.iter().map(|tab| tab.1));
    let on_extra = offered.iter().position(|tab| tab.0 == *view);
    if on_extra.is_none() && *view >= base.len() {
        *view = fallback;
    }
    let current = on_extra.map_or(*view, |i| base.len() + i);
    if let Some(v) = underline_tabs(ui, &labels, current, 13.0) {
        *view = match offered.get(v.wrapping_sub(base.len())) {
            Some(tab) if v >= base.len() => tab.0,
            _ => v,
        };
    }
}

/// Byte offset of a char index (clamped to the end).
fn byte_at(text: &str, chars: usize) -> usize {
    text.char_indices()
        .nth(chars)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

fn set_cursor(ctx: &egui::Context, edit_id: egui::Id, at: usize) {
    let mut state = egui::TextEdit::load_state(ctx, edit_id).unwrap_or_default();
    state
        .cursor
        .set_char_range(Some(egui::text::CCursorRange::one(
            egui::text::CCursor::new(at),
        )));
    state.store(ctx, edit_id);
}

/// Burp's "convert selection" editor hotkeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transform {
    UrlDecode,
    UrlEncodeKey,
    HtmlDecode,
    HtmlEncodeKey,
    Base64Decode,
    Base64Encode,
}

/// What an editor hotkey asks of the message editor that has the focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditorCommand {
    Convert(Transform),
    DeleteLine,
    /// Copy the selection (or the whole message) in its Pretty form.
    CopyPrettified,
    /// Hand the selection to the assistant ("Explain selected text").
    Explain,
    /// Put the keyboard in the pane's search box.
    Search,
    SearchPrevious,
    SearchNext,
}

impl EditorCommand {
    fn is_search(self) -> bool {
        matches!(self, Self::Search | Self::SearchPrevious | Self::SearchNext)
    }
}

/// The command a hotkey asked for this frame. Hotkeys are handled before
/// the tabs are drawn; the focused editor takes it when it is drawn.
static PENDING_COMMAND: std::sync::Mutex<Option<EditorCommand>> = std::sync::Mutex::new(None);

/// Ask the focused editor to run `command` (`None` drops a request no
/// editor took).
pub fn request_command(command: Option<EditorCommand>) {
    *PENDING_COMMAND
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = command;
}

/// The pending command, if it is one `wanted` accepts.
fn take_command(wanted: impl Fn(EditorCommand) -> bool) -> Option<EditorCommand> {
    let mut pending = PENDING_COMMAND
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match *pending {
        Some(c) if wanted(c) => pending.take(),
        _ => None,
    }
}

/// Text an editor handed over for "Explain selected text"; the app picks it
/// up on the next frame (the editor has no access to the assistant).
static EXPLAIN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn take_explain() -> Option<String> {
    EXPLAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// What "Copy prettified" puts on the clipboard: the selection
/// pretty-printed when there is one, else the whole message as the Pretty
/// tab shows it.
pub fn prettified(text: &str, sel: Option<(usize, usize)>) -> String {
    match sel.filter(|(a, b)| a < b) {
        Some((a, b)) => pretty_body(&text[byte_at(text, a)..byte_at(text, b)]),
        None => message_lines(text.as_bytes(), true)
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Remove the line holding character `at` (with its line break); the
/// character offset where that line began, for the cursor.
pub fn delete_line(text: &mut String, at: usize) -> usize {
    let at = byte_at(text, at);
    let from = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let to = text[at..].find('\n').map_or(text.len(), |i| at + i + 1);
    text.replace_range(from..to, "");
    text[..from].chars().count()
}

/// `selected` converted; None when it cannot be (Base64 that is not valid,
/// or that decodes to bytes a text editor cannot hold).
pub fn transform_text(t: Transform, selected: &str) -> Option<String> {
    Some(match t {
        Transform::UrlDecode => util::url_decode(selected),
        Transform::UrlEncodeKey => {
            crate::reqfmt::encode_typed(selected).unwrap_or_else(|| selected.to_string())
        }
        Transform::HtmlDecode => util::html_decode(selected),
        Transform::HtmlEncodeKey => {
            let mut out = String::with_capacity(selected.len() + 8);
            for ch in selected.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    '\'' => out.push_str("&#x27;"),
                    ch => out.push(ch),
                }
            }
            out
        }
        Transform::Base64Decode => {
            String::from_utf8(util::b64_decode(selected.trim()).ok()?).ok()?
        }
        Transform::Base64Encode => util::b64_encode(selected.as_bytes()),
    })
}

/// Replace characters `a..b` of `text` with their conversion; the new
/// selection (character offsets), or None when nothing was converted.
pub fn transform_selection(
    text: &mut String,
    (a, b): (usize, usize),
    t: Transform,
) -> Option<(usize, usize)> {
    if a >= b {
        return None;
    }
    let byte_at = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    let (from, to) = (byte_at(a), byte_at(b));
    let new = transform_text(t, &text[from..to])?;
    let end = a + new.chars().count();
    text.replace_range(from..to, &new);
    Some((a, end))
}

/// UAT-06: take this frame's paste events away from egui's TextEdit and
/// insert them at the cursor ourselves, replacing the selection, with the
/// buffer's line-break convention (egui-winit hands pastes over with CRLF
/// already folded to LF). Returns true when the text changed.
fn take_paste(ui: &mut Ui, edit_id: egui::Id, text: &mut String, crlf: bool) -> bool {
    let pastes: Vec<String> = ui.input_mut(|i| {
        let mut got = Vec::new();
        i.events.retain(|e| match e {
            egui::Event::Paste(t) => {
                got.push(t.clone());
                false
            }
            _ => true,
        });
        got
    });
    if pastes.iter().all(|p| p.is_empty()) {
        return false;
    }
    let len = text.chars().count();
    let state = egui::TextEdit::load_state(ui.ctx(), edit_id).unwrap_or_default();
    let (a, b) = state
        .cursor
        .char_range()
        .map(|r| {
            let [a, b] = r.sorted_cursors();
            (a.index.0.min(len), b.index.0.min(len))
        })
        .unwrap_or((len, len));
    let mut ins = String::new();
    for p in &pastes {
        if crlf {
            ins.push_str(&crate::reqfmt::paste_line_breaks(text, p));
        } else {
            ins.push_str(p);
        }
    }
    let (ba, bb) = (byte_at(text, a), byte_at(text, b));
    text.replace_range(ba..bb, &ins);
    set_cursor(ui.ctx(), edit_id, a + ins.chars().count());
    true
}

/// Burp's tab strip: plain labels, the selected one underlined in orange[1].
pub fn underline_tabs(ui: &mut Ui, labels: &[&str], current: usize, size: f32) -> Option<usize> {
    // #517: the strip is the UnderlineTabs widget; this keeps the callers'
    // "Some(index) on any tab click" contract.
    let mut sel = current;
    let resp = ui.add(crate::widgets::UnderlineTabs::new(labels, &mut sel).size(size));
    resp.clicked().then_some(sel)
}

pub use crate::syntax::LineKind;

/// Pretty view body, laid out for what it looks like (see `crate::pretty`);
/// anything else as it is.
pub fn pretty_body(body: &str) -> String {
    crate::pretty::body(None, body).unwrap_or_else(|| body.to_string())
}

/// [`pretty_body`] of a message whose `head` can name the body's type.
fn pretty_typed(head: &str, body: &str) -> String {
    let media = crate::pretty::content_type(head);
    crate::pretty::body(media, body).unwrap_or_else(|| body.to_string())
}

/// A fingerprint of a message's full content. Hashing is linear and cheap
/// next to pretty-printing; sampling parts of the body would show stale
/// lines for two same-length responses that differ in the middle.
pub(crate) fn fingerprint(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// What the "\n" toggle shows at the end of every line.
const NP_SUFFIX: &str = "\\r\\n";

/// Most characters of an unwrapped line laid out as one galley. A longer
/// line (a megabyte of JSON on one line) is laid out in pieces of this
/// size, and only the pieces in view are laid out at all.
const PIECE_CHARS: usize = 512;

/// A line up to this long is searched whole when it is painted; a longer
/// one is searched around the piece in view only.
const WHOLE_LINE_SEARCH: usize = 4096;

/// Which message a pane's caches belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MsgKey {
    /// The address and length of bytes that never change while the process
    /// runs (`Body::stored_identity`): known without reading them.
    Stable(usize, usize),
    /// The fingerprint and length of the bytes shown.
    Content(u64, usize),
}

/// The work one frame of a read-only pane did (#1693), in message bytes
/// and layout jobs. The first five grow with the message and are spent
/// only when the message, the view, the width or the search changes; the
/// jobs are built for the rows in view on every frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FrameWork {
    /// Bytes fingerprinted to tell whether the message changed.
    pub hashed: usize,
    /// Message bytes turned into lines or rendered text.
    pub built: usize,
    /// Line bytes measured to place the rows.
    pub measured: usize,
    /// Bytes scanned for search matches or highlight ranges.
    pub searched: usize,
    /// Line bytes read for their colours.
    pub coloured: usize,
    /// Layout jobs built.
    pub jobs: usize,
    /// Text bytes in those jobs.
    pub job_bytes: usize,
}

impl FrameWork {
    /// The bytes walked this frame that grow with the size of the message.
    #[cfg(test)]
    pub(crate) fn per_message(&self) -> usize {
        self.hashed + self.built + self.measured + self.searched + self.coloured
    }
}

type Lines = crate::pane_job::Lines<LineKind>;
type LineRanges = std::sync::Arc<Vec<Vec<(usize, usize)>>>;
/// #1398 highlight ranges and where they fall in the lines (`None`: nowhere).
type MarksCache = (Vec<(usize, usize)>, Option<LineRanges>);

/// What decides where the rows of the text views fall.
#[derive(Clone, Copy, Debug, PartialEq)]
struct RowParams {
    /// The width lines wrap at; `None` when they do not wrap.
    wrap_w: Option<f32>,
    show_np: bool,
    /// The width of one monospace cell as egui lays it out.
    advance: f32,
    /// Laid-out width over nominal glyph width (pixel snapping).
    scale: f32,
}

/// Where each line of a text view is drawn. A line is one or more
/// segments: its rows when lines wrap, else its pieces side by side on one
/// row. Rows all have one height, so the rows in view follow from the
/// scroll offset without laying anything out.
#[derive(Debug)]
struct RowIndex {
    params: RowParams,
    /// First segment of each line, and the segment count at the end.
    line_seg: Vec<u32>,
    /// Byte offset of each segment in its shown line.
    seg_byte: Vec<u32>,
    /// Left edge of each segment; empty when lines wrap (always 0).
    seg_x: Vec<f32>,
    /// Width of the widest row.
    width: f32,
}

impl RowIndex {
    fn rows(&self) -> usize {
        if self.params.wrap_w.is_some() {
            self.seg_byte.len()
        } else {
            self.line_seg.len().saturating_sub(1)
        }
    }

    fn segs(&self, line: usize) -> std::ops::Range<usize> {
        self.line_seg[line] as usize..self.line_seg[line + 1] as usize
    }

    /// The line segment `seg` belongs to.
    fn line_of_seg(&self, seg: usize) -> usize {
        self.line_seg
            .partition_point(|s| *s as usize <= seg)
            .saturating_sub(1)
            .min(self.line_seg.len().saturating_sub(2))
    }

    /// The segment of `line` that holds byte `at` of the shown line.
    fn seg_at(&self, line: usize, at: usize) -> usize {
        let segs = self.segs(line);
        let inside = self.seg_byte[segs.clone()].partition_point(|b| *b as usize <= at);
        segs.start + inside.saturating_sub(1)
    }

    /// The byte range of segment `seg` in its shown line of `shown_len` bytes.
    fn seg_bytes(&self, line: usize, seg: usize, shown_len: usize) -> (usize, usize) {
        let end = if seg + 1 < self.line_seg[line + 1] as usize {
            self.seg_byte[seg + 1] as usize
        } else {
            shown_len
        };
        (self.seg_byte[seg] as usize, end)
    }
}

/// Place every line: O(text), done once per message, view and width.
/// `mono` is the cell width when every printable ASCII character has it
/// (such a line needs no per-character walk); `width_of` gives the width of
/// any other character.
fn build_rows(
    lines: &[(LineKind, String)],
    params: RowParams,
    mono: Option<f32>,
    width_of: &mut dyn FnMut(char) -> f32,
) -> RowIndex {
    let suffix = if params.show_np { NP_SUFFIX } else { "" };
    let mut ix = RowIndex {
        params,
        line_seg: Vec::with_capacity(lines.len() + 1),
        seg_byte: Vec::with_capacity(lines.len()),
        seg_x: Vec::new(),
        width: 0.0,
    };
    for (_, line) in lines {
        ix.line_seg.push(ix.seg_byte.len() as u32);
        ix.seg_byte.push(0);
        if params.wrap_w.is_none() {
            ix.seg_x.push(0.0);
        }
        let shown_len = line.len() + suffix.len();
        if let Some(cell) = mono
            && line.bytes().all(|b| (0x20..0x7f).contains(&b))
        {
            match params.wrap_w {
                Some(max) => {
                    let per = ((max / cell).floor() as usize).max(1);
                    let mut at = per;
                    while at < shown_len {
                        ix.seg_byte.push(at as u32);
                        at += per;
                    }
                    ix.width = ix.width.max(shown_len.min(per) as f32 * cell);
                }
                None => {
                    let mut at = PIECE_CHARS;
                    while at < shown_len {
                        ix.seg_byte.push(at as u32);
                        ix.seg_x.push(at as f32 * cell);
                        at += PIECE_CHARS;
                    }
                    ix.width = ix.width.max(shown_len as f32 * cell);
                }
            }
            continue;
        }
        // x: width of the row so far; n: characters in the segment so far.
        let (mut x, mut n, mut total) = (0.0f32, 0usize, 0.0f32);
        let chars = line
            .char_indices()
            .chain(suffix.char_indices().map(|(i, c)| (line.len() + i, c)));
        for (i, ch) in chars {
            let w = width_of(ch);
            match params.wrap_w {
                Some(max) if n > 0 && x + w > max => {
                    ix.width = ix.width.max(x);
                    ix.seg_byte.push(i as u32);
                    x = 0.0;
                    n = 0;
                }
                None if n >= PIECE_CHARS => {
                    ix.seg_byte.push(i as u32);
                    ix.seg_x.push(total);
                    n = 0;
                }
                _ => {}
            }
            x += w;
            n += 1;
            total += w;
        }
        ix.width = ix
            .width
            .max(if params.wrap_w.is_some() { x } else { total });
    }
    ix.line_seg.push(ix.seg_byte.len() as u32);
    ix
}

/// The search matches of a text view: how many fall before each line.
#[derive(Debug)]
struct HitIndex {
    search: String,
    look: Look,
    show_np: bool,
    /// Matches before each line, and the total at the end.
    before: Vec<u32>,
}

impl HitIndex {
    fn total(&self) -> usize {
        self.before.last().copied().unwrap_or(0) as usize
    }

    /// The line holding match number `cur`.
    fn line_of(&self, cur: usize) -> Option<usize> {
        (cur < self.total()).then(|| {
            self.before
                .partition_point(|n| *n as usize <= cur)
                .saturating_sub(1)
        })
    }
}

/// The width and colour a Render galley was laid out for.
type RenderParams = (f32, Color32, f32);

/// Everything a read-only pane derives from the message it shows (#1693).
/// It belongs to one message: selecting another message, or none, drops
/// all of it. Its size is bounded by the preview ([`PREVIEW_MAX_BYTES`]):
/// the lines, a few integers per line and row, and one Render galley.
#[derive(Clone)]
pub(crate) struct ViewCache {
    /// `ui_prefs::editor_generation` when it was made.
    generation: u64,
    /// Header lines the Pretty view left out.
    hidden: usize,
    key: MsgKey,
    /// The lines of the Pretty (true) or Raw view.
    lines: Option<(bool, Lines)>,
    rows: Option<std::sync::Arc<RowIndex>>,
    hits: Option<std::sync::Arc<HitIndex>>,
    /// #1398 highlight ranges and where they fall in the lines.
    marks: Option<MarksCache>,
    /// (search, case sensitive, matches) of the Hex view.
    hex_hits: Option<(String, Look, usize)>,
    /// The Render view's text, its matches and its galley.
    render: Option<std::sync::Arc<str>>,
    render_hits: Option<(String, Look, usize)>,
    render_galley: Option<(RenderParams, std::sync::Arc<egui::Galley>)>,
    /// The Render view's picture; `Some(None)` when it does not decode.
    render_image: Option<Option<egui::TextureHandle>>,
    /// Where the body starts and the image it is, if any, for the Render
    /// view: looked at once per message.
    body: Option<(usize, Option<&'static str>)>,
    /// The Render view's drawing of a page (#1707).
    page: crate::render_tab::Slot,
    /// The message's JSON Web Tokens, looked for once.
    jwt: Option<std::sync::Arc<Vec<webprobe_core::jwt_editor::Found>>>,
    /// The message's ASP.NET state fields, looked for once.
    viewstate: Option<std::sync::Arc<webprobe_core::viewstate::Found>>,
    /// The selection in the Pretty (true) or Raw view: where the drag
    /// started and where it is now. It belongs to this message, so it goes
    /// with the cache.
    sel: Option<(bool, TextPos, TextPos)>,
    /// The text view's response on this frame (the right-click menu hangs
    /// on it).
    text_response: Option<egui::Response>,
    /// The request's GraphQL, once looked for (`Some(None)`: there is none).
    graphql: Option<Option<std::sync::Arc<crate::gql_tab::View>>>,
    /// The format of the body, read before a header is hidden.
    kind: crate::body_kind::BodyKind,
    /// What to colour in `lines`.
    tokens: Option<std::sync::Arc<crate::syntax::Tokens>>,
}

/// A place in a read-only text view: a line and a byte offset into it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TextPos {
    line: usize,
    byte: usize,
}

/// The selection as (start, end), start first; `None` when it is empty.
fn ordered(sel: Option<(bool, TextPos, TextPos)>, pretty: bool) -> Option<(TextPos, TextPos)> {
    let (p, a, b) = sel?;
    (p == pretty && a != b).then(|| (a.min(b), a.max(b)))
}

/// The text between `from` and `to`. Lines are joined as the message joins
/// them: CRLF in the Raw view of a message that uses it, else LF.
fn selected_text(lines: &[(LineKind, String)], from: TextPos, to: TextPos, crlf: bool) -> String {
    let brk = if crlf { "\r\n" } else { "\n" };
    let mut out = String::new();
    let last = to.line.min(lines.len().saturating_sub(1));
    for (line, (_, text)) in lines.iter().enumerate().take(last + 1).skip(from.line) {
        let a = if line == from.line {
            floor_char(text, from.byte)
        } else {
            0
        };
        let b = if line == to.line {
            floor_char(text, to.byte)
        } else {
            text.len()
        };
        if a < b {
            out.push_str(&text[a..b]);
        }
        if line != to.line {
            out.push_str(brk);
        }
    }
    out
}

/// `at` moved back to a character boundary of `text` (and into it).
fn floor_char(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The word around byte `at` of `text`: letters, digits and `_`, or else
/// the one character there.
fn word_at(text: &str, at: usize) -> (usize, usize) {
    let at = floor_char(text, at);
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let Some(here) = text[at..]
        .chars()
        .next()
        .or_else(|| text[..at].chars().next_back())
    else {
        return (0, 0);
    };
    if !is_word(here) {
        let end = (at + here.len_utf8()).min(text.len());
        return (floor_char(text, at.min(end)), end);
    }
    let start = text[..at]
        .char_indices()
        .rev()
        .take_while(|(_, c)| is_word(*c))
        .last()
        .map_or(at, |(i, _)| i);
    let end = at
        + text[at..]
            .char_indices()
            .find(|(_, c)| !is_word(*c))
            .map_or(text.len() - at, |(i, _)| i);
    (start, end)
}

impl ViewCache {
    /// The selected text of the Pretty or Raw view, if any is selected.
    /// Built when asked (a copy, a menu), not per frame.
    fn selection_text(&self, crlf: bool) -> Option<String> {
        let (pretty, lines) = self.lines.as_ref()?;
        let (from, to) = ordered(self.sel, *pretty)?;
        Some(selected_text(lines, from, to, crlf && !*pretty))
    }
}

impl std::fmt::Debug for ViewCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewCache")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl ViewCache {
    fn new(key: MsgKey) -> Self {
        Self {
            generation: crate::ui_prefs::editor_generation(),
            hidden: 0,
            sel: None,
            text_response: None,
            key,
            lines: None,
            rows: None,
            hits: None,
            marks: None,
            hex_hits: None,
            render: None,
            render_hits: None,
            render_galley: None,
            render_image: None,
            body: None,
            page: Default::default(),
            jwt: None,
            viewstate: None,
            graphql: None,
            kind: crate::body_kind::BodyKind::Text,
            tokens: None,
        }
    }

    /// The body of `bytes`, this cache's message, and its image format.
    fn body<'a>(&mut self, bytes: &'a [u8]) -> (&'a [u8], Option<&'static str>) {
        let (at, kind) = *self.body.get_or_insert_with(|| {
            let body = body_of(bytes);
            (bytes.len() - body.len(), image_kind(body))
        });
        (&bytes[at.min(bytes.len())..], kind)
    }

    /// The tokens of the message, found when it is first shown.
    fn jwt_tokens(
        &mut self,
        bytes: &[u8],
        clipped: bool,
        work: &mut FrameWork,
    ) -> std::sync::Arc<Vec<webprobe_core::jwt_editor::Found>> {
        self.jwt
            .get_or_insert_with(|| {
                work.built += bytes.len();
                std::sync::Arc::new(crate::jwt_tab::tokens(bytes, clipped))
            })
            .clone()
    }
    /// The ASP.NET state fields of the message, found when it is first shown.
    fn viewstate_fields(
        &mut self,
        bytes: &[u8],
        clipped: bool,
        work: &mut FrameWork,
    ) -> std::sync::Arc<webprobe_core::viewstate::Found> {
        self.viewstate
            .get_or_insert_with(|| {
                work.built += bytes.len();
                std::sync::Arc::new(crate::viewstate_tab::fields(bytes, clipped))
            })
            .clone()
    }
    /// The request's GraphQL view, made once per message.
    fn graphql(&mut self, bytes: &[u8]) -> Option<std::sync::Arc<crate::gql_tab::View>> {
        self.graphql
            .get_or_insert_with(|| {
                crate::gql_tab::View::of(bytes, pretty_body).map(std::sync::Arc::new)
            })
            .clone()
    }

    /// Bytes of line text held (tests).
    #[cfg(test)]
    fn line_bytes(&self) -> usize {
        self.lines
            .iter()
            .flat_map(|(_, lines)| lines.iter())
            .map(|(_, l)| l.len())
            .sum()
    }

    /// `message_lines`, built once per message and view.
    fn lines(&mut self, bytes: &[u8], pretty: bool, work: &mut FrameWork) -> Lines {
        if let Some((p, lines)) = &self.lines
            && *p == pretty
        {
            return lines.clone();
        }
        work.built += bytes.len();
        let lines;
        (lines, self.kind, self.hidden) = view_lines(bytes, pretty);
        let lines = std::sync::Arc::new(lines);
        self.lines = Some((pretty, lines.clone()));
        // These describe the lines that were just replaced.
        self.rows = None;
        self.hits = None;
        self.marks = None;
        self.tokens = None;
        lines
    }

    /// The colours of `lines`, worked out once.
    fn tokens(
        &mut self,
        lines: &Lines,
        work: &mut FrameWork,
    ) -> std::sync::Arc<crate::syntax::Tokens> {
        self.tokens
            .get_or_insert_with(|| {
                work.coloured += lines.iter().map(|(_, l)| l.len()).sum::<usize>();
                let lines = lines.iter().map(|(kind, l)| (*kind, l.as_str()));
                std::sync::Arc::new(crate::syntax::Tokens::of(self.kind, lines))
            })
            .clone()
    }

    /// Where the rows fall, built once per `params`.
    fn rows(
        &mut self,
        lines: &Lines,
        params: RowParams,
        ctx: &egui::Context,
        font: &FontId,
        work: &mut FrameWork,
    ) -> std::sync::Arc<RowIndex> {
        if let Some(rows) = &self.rows
            && rows.params == params
        {
            return rows.clone();
        }
        work.measured += lines.iter().map(|(_, l)| l.len()).sum::<usize>();
        let ix = ctx.fonts_mut(|f| {
            // A character outside printable ASCII is measured as egui lays
            // it out on its own (a tab, a fallback font, a missing glyph's
            // box): once per distinct character.
            let measure = |f: &mut egui::epaint::FontsView<'_>, c: char| {
                const RUN: usize = 8;
                let run: String = std::iter::repeat_n(c, RUN).collect();
                f.layout_no_wrap(run, font.clone(), Color32::PLACEHOLDER)
                    .size()
                    .x
                    / RUN as f32
            };
            let mut ascii = [0.0f32; 128];
            for (c, w) in ascii.iter_mut().enumerate() {
                let ch = c as u8 as char;
                *w = if (0x20..0x7f).contains(&c) {
                    f.glyph_width(font, ch) * params.scale
                } else {
                    measure(f, ch)
                };
            }
            let uniform = ascii[0x20..0x7f]
                .iter()
                .all(|w| (*w - params.advance).abs() < 0.01);
            let mut other = std::collections::HashMap::<char, f32>::new();
            let mut width_of = |c: char| {
                if c.is_ascii() {
                    ascii[c as usize]
                } else {
                    *other.entry(c).or_insert_with(|| measure(f, c))
                }
            };
            build_rows(
                lines,
                params,
                uniform.then_some(params.advance),
                &mut width_of,
            )
        });
        let ix = std::sync::Arc::new(ix);
        self.rows = Some(ix.clone());
        ix
    }

    /// The matches per line, counted once per search.
    fn hits(
        &mut self,
        lines: &Lines,
        search: &str,
        look: &Look,
        show_np: bool,
        work: &mut FrameWork,
    ) -> Option<std::sync::Arc<HitIndex>> {
        if search.is_empty() {
            self.hits = None;
            return None;
        }
        if let Some(h) = &self.hits
            && h.search == search
            && h.look == *look
            && h.show_np == show_np
        {
            return Some(h.clone());
        }
        let mut before = Vec::with_capacity(lines.len() + 1);
        let mut n = 0u32;
        for (_, line) in lines.iter() {
            before.push(n);
            work.searched += line.len();
            n += match_ranges_cs(&shown_line(line, show_np), search, look).len() as u32;
        }
        before.push(n);
        let h = std::sync::Arc::new(HitIndex {
            search: search.to_string(),
            look: look.clone(),
            show_np,
            before,
        });
        self.hits = Some(h.clone());
        Some(h)
    }

    /// `mark_line_ranges`, worked out once per set of ranges.
    fn marks(
        &mut self,
        bytes: &[u8],
        lines: &Lines,
        marks: &[(usize, usize)],
        work: &mut FrameWork,
    ) -> Option<LineRanges> {
        if let Some((m, ranges)) = &self.marks
            && m.as_slice() == marks
        {
            return ranges.clone();
        }
        work.searched += bytes.len();
        let ranges = mark_line_ranges(bytes, lines, marks).map(std::sync::Arc::new);
        self.marks = Some((marks.to_vec(), ranges.clone()));
        ranges
    }

    /// The matches in the hex dump, counted once per search.
    fn hex_hits(
        &mut self,
        bytes: &[u8],
        digits: usize,
        search: &str,
        look: &Look,
        work: &mut FrameWork,
    ) -> usize {
        if search.is_empty() {
            self.hex_hits = None;
            return 0;
        }
        if let Some((s, cs, n)) = &self.hex_hits
            && s == search
            && *cs == *look
        {
            return *n;
        }
        work.searched += bytes.len();
        let n = bytes
            .chunks(16)
            .enumerate()
            .map(|(i, chunk)| match_ranges_cs(&hex_row(i * 16, chunk, digits), search, look).len())
            .sum();
        self.hex_hits = Some((search.to_string(), look.clone(), n));
        n
    }

    /// The Render view's text (html2text), built once per message.
    fn render(&mut self, bytes: &[u8], work: &mut FrameWork) -> std::sync::Arc<str> {
        if let Some(text) = &self.render {
            return text.clone();
        }
        work.built += bytes.len();
        let text = display_text(bytes);
        let body = text.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
        let shown: std::sync::Arc<str> = render_text(body).into();
        self.render = Some(shown.clone());
        shown
    }

    /// The matches in the Render view's text, counted once per search.
    fn render_hits(
        &mut self,
        shown: &str,
        search: &str,
        look: &Look,
        work: &mut FrameWork,
    ) -> usize {
        if search.is_empty() {
            self.render_hits = None;
            return 0;
        }
        if let Some((s, cs, n)) = &self.render_hits
            && s == search
            && *cs == *look
        {
            return *n;
        }
        work.searched += shown.len();
        let n = match_ranges_cs(shown, search, look).len();
        self.render_hits = Some((search.to_string(), look.clone(), n));
        n
    }
}

/// The pane's cache for `bytes`, taken out of the state: the one it holds
/// when it is for this message, else a new, empty one (the old one is
/// dropped here). The caller puts it back when the frame is drawn.
fn take_cache(st: &mut PaneState, bytes: &[u8]) -> ViewCache {
    let scroll = crate::ui_prefs::with(|p| p.editor.scroll_to_match);
    take_cache_with(st, bytes, scroll)
}

/// [`take_cache`]; with `scroll_to_match` a message the pane was not showing
/// brings its first search match into view.
fn take_cache_with(st: &mut PaneState, bytes: &[u8], scroll_to_match: bool) -> ViewCache {
    let key = match st.stable.take() {
        Some((at, len)) => MsgKey::Stable(at, len),
        None => {
            st.work.hashed += bytes.len();
            MsgKey::Content(fingerprint(bytes), bytes.len())
        }
    };
    let generation = crate::ui_prefs::editor_generation();
    match st.cache.take() {
        Some(cache) if cache.key == key && cache.generation == generation => cache,
        _ => {
            if scroll_to_match && !st.search.is_empty() {
                st.cur = 0;
                st.jump = true;
            }
            ViewCache::new(key)
        }
    }
}

/// Drop the header lines named in `names` (any case); how many were dropped.
/// The first line and the body stay.
fn hide_headers(lines: &mut Vec<(LineKind, String)>, names: &[String]) -> usize {
    if names.is_empty() {
        return 0;
    }
    let before = lines.len();
    lines.retain(|(kind, line)| {
        *kind != LineKind::Header
            || line.split_once(':').is_none_or(|(name, _)| {
                !names
                    .iter()
                    .any(|n| n.trim().eq_ignore_ascii_case(name.trim()))
            })
    });
    before - lines.len()
}

/// Whether the message starting with `first_line` is syntax coloured.
fn highlighted(first_line: &str) -> bool {
    crate::ui_prefs::with(|p| {
        if first_line.starts_with("HTTP/") {
            p.editor.highlight_responses
        } else {
            p.editor.highlight_requests
        }
    })
}

/// `message_lines`, cached in the pane state until the message or view changes.
#[cfg(test)]
fn cached_lines(st: &mut PaneState, bytes: &[u8], pretty: bool) -> Lines {
    let mut cache = take_cache(st, bytes);
    let lines = cache.lines(bytes, pretty, &mut st.work);
    st.cache = Some(cache);
    lines
}

/// A line as the text views show it: with the "\n" toggle's suffix.
fn shown_line(line: &str, show_np: bool) -> std::borrow::Cow<'_, str> {
    if show_np {
        std::borrow::Cow::Owned(format!("{line}{NP_SUFFIX}"))
    } else {
        std::borrow::Cow::Borrowed(line)
    }
}

/// Bytes `a..b` of `line` followed by `suffix`, without building the whole.
fn shown_slice<'a>(line: &'a str, suffix: &str, a: usize, b: usize) -> std::borrow::Cow<'a, str> {
    let n = line.len();
    if b <= n {
        return std::borrow::Cow::Borrowed(&line[a..b]);
    }
    let mut s = String::with_capacity(b - a);
    if a < n {
        s.push_str(&line[a..]);
    }
    s.push_str(&suffix[a.saturating_sub(n)..b - n]);
    std::borrow::Cow::Owned(s)
}

/// The parts of `ranges` inside `a..b`, as offsets from `a`.
fn clip_ranges(ranges: &[(usize, usize)], a: usize, b: usize) -> Vec<(usize, usize)> {
    ranges
        .iter()
        .filter_map(|&(s, e)| {
            let (s, e) = (s.max(a), e.min(b));
            (s < e).then(|| (s - a, e - a))
        })
        .collect()
}

/// The search matches inside bytes `a..b` of a long shown line, as offsets
/// from `a`. Only the segment and a search-length margin around it are
/// read, so a megabyte line costs what is in view. (A search text that
/// overlaps itself, "aa" in "aaaa", can pair up differently here than in
/// the count, which reads the line from its start.)
fn window_hits(
    line: &str,
    suffix: &str,
    (a, b): (usize, usize),
    search: &str,
    look: &Look,
) -> Vec<(usize, usize)> {
    // How much an expression matches is not known: enough for most.
    let pad = if look.regex {
        1024
    } else {
        search.len().saturating_sub(1)
    };
    let shown_len = line.len() + suffix.len();
    let mut from = a.saturating_sub(pad);
    while from < line.len() && !line.is_char_boundary(from) {
        from -= 1;
    }
    let mut to = (b + pad).min(shown_len);
    while to < line.len() && !line.is_char_boundary(to) {
        to += 1;
    }
    let window = shown_slice(line, suffix, from, to);
    let found: Vec<(usize, usize)> = match_ranges_cs(&window, search, look)
        .into_iter()
        .map(|(s, e)| (s + from, e + from))
        .collect();
    clip_ranges(&found, a, b)
}

/// One row of the hex dump, as `util::hex_view` writes it (without the
/// line break): offset, sixteen bytes, their ASCII.
fn hex_row(offset: usize, chunk: &[u8], digits: usize) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(digits + 70);
    let _ = write!(s, "{offset:0digits$x}  ");
    for b in chunk {
        let _ = write!(s, "{b:02x} ");
    }
    for _ in chunk.len()..16 {
        s.push_str("   ");
    }
    s.push_str(" |");
    for b in chunk {
        s.push(if b.is_ascii_graphic() || *b == b' ' {
            *b as char
        } else {
            '.'
        });
    }
    s.push('|');
    s
}

/// `bytes` as text in the character set Settings names.
pub(crate) fn display_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    crate::ui_prefs::with(|p| {
        webprobe_core::charset::display_text(bytes, p.editor.display_charset())
    })
}

/// Lines of a message for the text views, each tagged with its syntax role.
pub fn message_lines(bytes: &[u8], pretty: bool) -> Vec<(LineKind, String)> {
    // In the chosen character set, by default the message's own: a Shift_JIS
    // or windows-1251 page reads as text, not as replacement characters.
    let text = display_text(bytes);
    let (head, body, has_body) = if let Some(i) = text.find("\r\n\r\n") {
        (&text[..i], &text[i + 4..], true)
    } else if let Some(i) = text.find("\n\n") {
        (&text[..i], &text[i + 2..], true)
    } else {
        (&text[..], "", false)
    };
    // An empty head before the blank line is how a caller shows a body
    // alone: there is no first line to show, nor a blank one under it.
    let body_alone = has_body && head.is_empty();
    let mut out = Vec::new();
    for (i, l) in head.split('\n').enumerate().filter(|_| !body_alone) {
        let l = l.trim_end_matches('\r').to_string();
        out.push((
            if i == 0 {
                LineKind::First
            } else {
                LineKind::Header
            },
            l,
        ));
    }
    if has_body {
        if !body_alone {
            out.push((LineKind::Body, String::new()));
        }
        let b = if pretty {
            grpc_pretty(head, bytes).unwrap_or_else(|| pretty_typed(head, body))
        } else {
            body.to_string()
        };
        for l in b.split('\n') {
            out.push((LineKind::Body, l.trim_end_matches('\r').to_string()));
        }
    }
    out
}

/// [`message_lines`] as a view shows them, with the format of the body and how
/// many headers Settings hides in Pretty.
fn view_lines(
    bytes: &[u8],
    pretty: bool,
) -> (Vec<(LineKind, String)>, crate::body_kind::BodyKind, usize) {
    let mut lines = message_lines(bytes, pretty);
    let kind = crate::syntax::message_kind(lines.iter().map(|(kind, l)| (*kind, l.as_str())));
    let mut hidden = 0;
    if pretty {
        let response = lines.first().is_some_and(|(_, l)| l.starts_with("HTTP/"));
        hidden =
            crate::ui_prefs::with(|p| hide_headers(&mut lines, p.editor.hidden_headers(response)));
    }
    (lines, kind, hidden)
}

/// F-27 slice 1 (#1318): the Pretty view of a gRPC message is its decoded
/// messages, read from the raw body bytes (protobuf is binary, so the text
/// form has already lost bytes). `None` for anything that is not gRPC.
fn grpc_pretty(head: &str, bytes: &[u8]) -> Option<String> {
    let header = |name: &str| {
        head.split('\n').skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    };
    if !webprobe_core::grpc::is_grpc(&header("content-type")?) {
        return None;
    }
    let start = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| bytes.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))?;
    let whole = util::restore_binary_body(bytes);
    let raw = whole.get(start..)?;
    // A response with trailers (grpc-status) arrives chunked (slice 1b).
    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    if chunked {
        let mut d = webprobe_core::streaming::Dechunker::default();
        let _ = d.feed(raw, |b| body.extend_from_slice(b));
        trailers = d.trailers().to_vec();
    } else {
        body.extend_from_slice(raw);
    }
    let mut text = webprobe_core::grpc::render_body(&body, header("grpc-encoding").as_deref());
    for (k, v) in trailers {
        text.push_str(&format!("# trailer {k}: {v}\n"));
    }
    Some(text.trim_end_matches('\n').to_string())
}

/// How the search text of a pane is read.
#[derive(Clone, Debug, Default)]
pub struct Look {
    case_sensitive: bool,
    /// The text is a regular expression.
    regex: bool,
    /// It, compiled; None when it is not a valid one.
    expression: Option<std::sync::Arc<regex::Regex>>,
}

/// Of the same text, which is compared beside it.
impl PartialEq for Look {
    fn eq(&self, other: &Self) -> bool {
        (self.case_sensitive, self.regex) == (other.case_sensitive, other.regex)
    }
}

impl Look {
    fn new(text: &str, case_sensitive: bool, regex: bool) -> Self {
        let mut builder = regex::RegexBuilder::new(text);
        builder.case_insensitive(!case_sensitive);
        Look {
            case_sensitive,
            regex,
            expression: regex
                .then(|| builder.build().ok().map(std::sync::Arc::new))
                .flatten(),
        }
    }
}

/// The places in `hay` that `needle` matches, read as `look` says.
pub fn match_ranges_cs(hay: &str, needle: &str, look: &Look) -> Vec<(usize, usize)> {
    if needle.is_empty() {
        return Vec::new();
    }
    if look.regex {
        // What has no length cannot be shown.
        let found = look.expression.iter().flat_map(|e| e.find_iter(hay));
        return (found.filter(|m| !m.is_empty()))
            .map(|m| (m.start(), m.end()))
            .collect();
    }
    let (h, n) = if look.case_sensitive {
        (hay.to_string(), needle.to_string())
    } else {
        (hay.to_ascii_lowercase(), needle.to_ascii_lowercase())
    };
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = h[from..].find(&n) {
        let s = from + i;
        out.push((s, s + n.len()));
        from = s + n.len().max(1);
        if from >= h.len() {
            break;
        }
    }
    out
}

/// #1398: where byte ranges of a message fall in the lines a pane shows,
/// as ranges into each line. Each line is found at its place in the
/// message (lines are separated by CRLF or LF); when a line is not the
/// message's own bytes there (a Pretty rewrite, a charset conversion) the
/// answer is None and nothing is painted, so a highlight can never land in
/// the wrong place. Ranges are cut to whole characters.
pub(crate) fn mark_line_ranges(
    bytes: &[u8],
    lines: &[(LineKind, String)],
    marks: &[(usize, usize)],
) -> Option<Vec<Vec<(usize, usize)>>> {
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(lines.len());
    for (_, line) in lines {
        if !bytes.get(cursor..)?.starts_with(line.as_bytes()) {
            return None;
        }
        let (start, end) = (cursor, cursor + line.len());
        let mut here = Vec::new();
        for &(a, b) in marks {
            let (s, e) = (a.max(start), b.min(end));
            if s < e {
                let (mut s, mut e) = (s - start, e - start);
                while s < line.len() && !line.is_char_boundary(s) {
                    s += 1;
                }
                while e > s && !line.is_char_boundary(e) {
                    e -= 1;
                }
                if s < e {
                    here.push((s, e));
                }
            }
        }
        out.push(here);
        cursor = end;
        let rest = &bytes[cursor..];
        if rest.starts_with(b"\r\n") {
            cursor += 2;
        } else if rest.starts_with(b"\n") {
            cursor += 1;
        }
    }
    Some(out)
}

/// A marked part of a line: its bytes, the colour behind it and that of its
/// text, where they are not the line's own. A later one goes over an earlier.
type Mark = ((usize, usize), Option<Color32>, Option<Color32>);

/// The background of a highlighted part of a message (#1398): the payload
/// position colour the Intruder editor uses.
fn mark_bg() -> Color32 {
    if theme::is_light() {
        c(0xFFD9C7)
    } else {
        c(0x6B3A22)
    }
}

/// The colours of a line without its tokens, as (start, end, colour).
fn line_spans(kind: LineKind, line: &str) -> Vec<(usize, usize, Color32)> {
    let ec = theme::editor_colours();
    let end = line.len();
    match kind {
        LineKind::First => vec![(0, end, ec.first_line)],
        LineKind::Header => match line.find(':') {
            Some(i) => vec![(0, i, ec.header_name), (i, end, ec.header_value)],
            None => vec![(0, end, ec.header_value)],
        },
        LineKind::Body => vec![(0, end, ec.text)],
    }
}

/// A line of an editor in the colours of `spans`, with search hits and
/// highlight ranges (byte ranges into `line`, #1398) painted under the text;
/// a search hit wins where both fall.
fn line_job(
    line: &str,
    font: &FontId,
    spans: &[(usize, usize, Color32)],
    search: &str,
    look: &Look,
    marks: &[(usize, usize)],
) -> LayoutJob {
    let hits = match_ranges_cs(line, search, look);
    let marks: Vec<Mark> = marks.iter().map(|m| (*m, Some(mark_bg()), None)).collect();
    let mut job = spans_job(line, font, spans, &hits, &marks);
    if line.is_empty() {
        let text = theme::editor_colours().text;
        job.append(" ", 0.0, TextFormat::simple(font.clone(), text));
    }
    job
}

/// The width of one monospace cell as egui lays text out, and that width
/// over the nominal glyph width (the two differ by pixel snapping). A tiny
/// galley egui caches: no work that grows with the message.
fn mono_metrics(ui: &Ui, font: &FontId) -> (f32, f32) {
    const CELLS: usize = 64;
    let measured = ui
        .painter()
        .layout_no_wrap("m".repeat(CELLS), font.clone(), Color32::PLACEHOLDER)
        .size()
        .x
        / CELLS as f32;
    let nominal = ui.ctx().fonts_mut(|f| f.glyph_width(font, 'm'));
    let scale = if nominal > 0.0 && measured > 0.0 {
        measured / nominal
    } else {
        1.0
    };
    (if measured > 0.0 { measured } else { 8.0 }, scale)
}

/// The height of one row of the text and hex views.
fn row_height(ui: &Ui, font: &FontId) -> f32 {
    // Whole points, so the rows are evenly spaced. The font's own height
    // already holds the leading between them.
    ui.ctx().fonts_mut(|f| f.row_height(font)).round().max(15.0)
}

/// The rows `first..last` of `total` rows of height `row_h` under `top`
/// that the clip rectangle shows.
fn rows_in_view(ui: &Ui, top: f32, row_h: f32, total: usize) -> (usize, usize) {
    let clip = ui.clip_rect();
    let first = ((clip.top() - top) / row_h).floor().max(0.0) as usize;
    let last = ((clip.bottom() - top) / row_h).ceil().max(0.0) as usize;
    (first.min(total), last.min(total))
}

/// Seconds the pointer rests on encoded text before it is shown decoded.
const HOVER_REST: f32 = 0.4;

/// Show what the encoded text at byte `at` of `line` says, if it is encoded.
fn decoded_tooltip(ui: &Ui, view: &egui::Response, line: &str, at: usize) {
    let Some((how, text)) = crate::hover_decode::decoded_at(line, at) else {
        return;
    };
    let anchor = egui::PopupAnchor::Pointer;
    let _window = theme::as_window();
    egui::Tooltip::always_open(ui.ctx().clone(), view.layer_id, view.id, anchor).show(|ui| {
        ui.label(RichText::new(how).size(11.5).color(theme::ink_faint()));
        ui.label(RichText::new(text).monospace());
    });
}

/// The Pretty and Raw views (#1693): the lines, the rows they fall on and
/// the search matches are cached per message; a frame lays out and paints
/// the rows in view and nothing else. Returns the number of highlights.
fn text_view(
    ui: &mut Ui,
    st: &mut PaneState,
    cache: &mut ViewCache,
    bytes: &[u8],
    pretty: bool,
    font: &FontId,
) -> usize {
    ui.spacing_mut().item_spacing.y = 0.0;
    let lines = cache.lines(bytes, pretty, &mut st.work);
    let ec = theme::editor_colours();
    if pretty && cache.hidden > 0 {
        ui.label(
            RichText::new(webprobe_core::util::plurals(format!(
                "{} header(s) hidden (Settings > User interface > Message editor)",
                cache.hidden
            )))
            .size(11.5)
            .color(theme::ink_faint()),
        );
    }
    let colour = lines.first().is_none_or(|(_, l)| highlighted(l));
    let tokens = colour.then(|| cache.tokens(&lines, &mut st.work));
    let gutter = crate::widgets::gutter_width(lines.len());
    let text_w = (ui.available_width() - gutter - 8.0).max(80.0);
    let row_h = row_height(ui, font);
    let (advance, scale) = mono_metrics(ui, font);
    let params = RowParams {
        wrap_w: st.wrap.then_some(text_w),
        show_np: st.show_np,
        advance,
        scale,
    };
    let rows = cache.rows(&lines, params, ui.ctx(), font, &mut st.work);
    let hits = cache.hits(&lines, &st.search, &st.look(), st.show_np, &mut st.work);
    // #1398: the message's highlight ranges, per line; none when the shown
    // lines are not its own bytes.
    let line_marks = if st.marks.is_empty() || st.show_np {
        None
    } else {
        cache.marks(bytes, &lines, &st.marks, &mut st.work)
    };
    // #2101: found for these lines; the view and what Settings makes of it
    // name them, the caller's key names the message.
    let view = format!("{pretty}|{}", cache.generation);
    let reflected = st.reflections.found(ui.ctx(), &view, Some(&lines));
    let reflected = reflected.filter(|_| !st.show_np);
    let compared = st.diff.found(ui.ctx(), &view, &lines, move |other| {
        view_lines(preview_of(other).0, pretty).0
    });
    let compared = compared.filter(|_| !st.show_np);
    let suffix = if st.show_np { NP_SUFFIX } else { "" };
    let total_rows = rows.rows();
    // At least as tall as the pane, so a drag or a right-click below a
    // short message still lands on the view.
    // (The room left in view, from the clip rectangle: inside a scroll
    // area the available height is unbounded.)
    let pane_room = (ui.clip_rect().bottom() - ui.cursor().top()).clamp(0.0, 4000.0);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(
            gutter + 6.0 + rows.width.max(text_w),
            (total_rows as f32 * row_h).max(pane_room),
        ),
        egui::Sense::click_and_drag(),
    );
    let text_left = rect.left() + gutter + 6.0;
    // The place in the text under a point of the view.
    let place = |at: egui::Pos2| -> TextPos {
        if total_rows == 0 {
            return TextPos::default();
        }
        let row = (((at.y - rect.top()) / row_h).floor().max(0.0) as usize).min(total_rows - 1);
        let x = at.x - text_left;
        let (line, seg) = if st.wrap {
            (rows.line_of_seg(row), row)
        } else {
            let all = rows.segs(row);
            let inside = rows.seg_x[all.clone()].partition_point(|sx| *sx <= x);
            (row, all.start + inside.saturating_sub(1))
        };
        let text = &lines[line].1;
        let (a, b) = rows.seg_bytes(line, seg, text.len() + suffix.len());
        let (a, b) = (a.min(text.len()), b.min(text.len()));
        let seg_x = rows.seg_x.get(seg).copied().unwrap_or(0.0);
        let piece = &text[floor_char(text, a)..floor_char(text, b)];
        let galley =
            ui.painter()
                .layout_no_wrap(piece.to_owned(), font.clone(), Color32::PLACEHOLDER);
        let chars: usize = galley
            .cursor_from_pos(egui::vec2(x - seg_x, 0.0))
            .index
            .into();
        TextPos {
            line,
            byte: floor_char(text, a) + byte_at(piece, chars),
        }
    };
    let pointer = response.interact_pointer_pos();
    // The press, not the start of the drag: a drag starts a few points
    // later, and the selection starts where the button went down.
    let pressed = response.is_pointer_button_down_on() && ui.input(|i| i.pointer.primary_pressed());
    let primary = egui::PointerButton::Primary;
    if pressed {
        response.request_focus();
    }
    if response.triple_clicked() {
        if let Some(at) = pointer.map(place) {
            let end = lines[at.line].1.len();
            cache.sel = Some((
                pretty,
                TextPos {
                    line: at.line,
                    byte: 0,
                },
                TextPos {
                    line: at.line,
                    byte: end,
                },
            ));
        }
    } else if response.double_clicked() {
        if let Some(at) = pointer.map(place) {
            let (a, b) = word_at(&lines[at.line].1, at.byte);
            cache.sel = Some((
                pretty,
                TextPos {
                    line: at.line,
                    byte: a,
                },
                TextPos {
                    line: at.line,
                    byte: b,
                },
            ));
        }
    } else if pressed {
        if let Some(at) = pointer.map(place) {
            let anchor = match cache.sel {
                // Shift extends from where the selection started.
                Some((p, anchor, _)) if p == pretty && ui.input(|i| i.modifiers.shift) => anchor,
                _ => at,
            };
            cache.sel = Some((pretty, anchor, at));
        }
    } else if response.dragged_by(primary)
        && let Some(at) = pointer
    {
        let anchor = match cache.sel {
            Some((p, anchor, _)) if p == pretty => anchor,
            _ => place(at),
        };
        cache.sel = Some((pretty, anchor, place(at)));
        // Dragging past an edge scrolls the text along.
        if !ui.clip_rect().contains(at) {
            ui.scroll_to_rect(
                egui::Rect::from_center_size(at, egui::vec2(2.0, row_h)),
                None,
            );
        }
    }
    if response.has_focus() {
        let (all, copy) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::A),
                i.events.iter().any(|e| matches!(e, egui::Event::Copy)),
            )
        });
        if all && let Some(last) = lines.len().checked_sub(1) {
            cache.sel = Some((
                pretty,
                TextPos::default(),
                TextPos {
                    line: last,
                    byte: lines[last].1.len(),
                },
            ));
        }
        if copy && let Some(text) = cache.selection_text(bytes.windows(2).any(|w| w == b"\r\n")) {
            ui.ctx().copy_text(text);
        }
    }
    let selection = ordered(cache.sel, pretty);
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
        let in_text =
            |at: &egui::Pos2| at.x >= text_left && at.y < rect.top() + total_rows as f32 * row_h;
        let hover = response.hover_pos().filter(in_text);
        let idle = !st.show_np && !ui.input(|i| i.pointer.any_down());
        let decode = crate::ui_prefs::with(|p| p.editor.decode_on_hover);
        if let Some(at) = hover.filter(|_| idle)
            && (decode || reflected.is_some() || compared.is_some())
        {
            let rested = ui.input(|i| i.pointer.time_since_last_movement());
            if rested < HOVER_REST {
                let left = std::time::Duration::from_secs_f32(HOVER_REST - rested);
                ui.ctx().request_repaint_after(left);
            } else {
                let at = place(at);
                let on_mark = reflected.as_ref().is_some_and(|found| {
                    crate::reflections_ui::tooltip(ui, &response, found, at.line, at.byte)
                });
                let on_mark = on_mark
                    || (compared.is_some() && st.diff.tooltip(ui, &response, at.line, at.byte));
                if decode && !on_mark {
                    decoded_tooltip(ui, &response, &lines[at.line].1, at.byte);
                }
            }
        }
    }
    cache.text_response = Some(response);
    let highlights = hits.as_ref().map_or(0, |h| h.total());
    let cur_line = hits.as_ref().and_then(|h| h.line_of(st.cur));

    // The < > buttons: bring the current match into view. Its place in the
    // line is looked up on this frame only.
    if st.jump
        && let (Some(h), Some(line)) = (&hits, cur_line)
    {
        let shown = shown_line(&lines[line].1, st.show_np);
        st.work.searched += shown.len();
        let nth = st.cur - h.before[line] as usize;
        if let Some(&(at, end)) = match_ranges_cs(&shown, &st.search, &st.look()).get(nth) {
            let seg = rows.seg_at(line, at);
            let row = if st.wrap { seg } else { line };
            let seg_from = rows.seg_byte[seg] as usize;
            let x = rows.seg_x.get(seg).copied().unwrap_or(0.0)
                + shown[seg_from..at].chars().count() as f32 * advance;
            let target = egui::Rect::from_min_size(
                egui::pos2(text_left + x, rect.top() + row as f32 * row_h),
                egui::vec2(shown[at..end].chars().count() as f32 * advance, row_h),
            );
            ui.scroll_to_rect(target, Some(egui::Align::Center));
        }
        st.jump = false;
    }

    let clip = ui.clip_rect();
    let (first, last) = rows_in_view(ui, rect.top(), row_h, total_rows);
    let painter = ui.painter().clone();
    let num_font = FontId::monospace(theme::mono_size() - 1.0);
    let num_drop = crate::widgets::baseline_drop(ui, font, &num_font);
    let mut line = if st.wrap {
        rows.line_of_seg(first)
    } else {
        first
    };
    // The matches of the line being painted, when it is searched whole.
    let mut whole: Option<(usize, Vec<(usize, usize)>)> = None;
    for row in first..last {
        let top = rect.top() + row as f32 * row_h;
        let segs = if st.wrap {
            while rows.line_seg[line + 1] as usize <= row {
                line += 1;
            }
            row..row + 1
        } else {
            line = row;
            let all = rows.segs(line);
            if all.len() > 1 {
                // A long line: only the pieces the clip rectangle shows.
                let xs = &rows.seg_x[all.clone()];
                let lo = xs
                    .partition_point(|x| *x <= clip.left() - text_left)
                    .saturating_sub(1);
                let hi = xs
                    .partition_point(|x| *x < clip.right() - text_left)
                    .max(lo + 1);
                all.start + lo..all.start + hi
            } else {
                all
            }
        };
        let (kind, text) = &lines[line];
        let shown_len = text.len() + suffix.len();
        if !st.wrap || row == rows.line_seg[line] as usize {
            // One number per line, on the row where the line starts.
            let num =
                painter.layout_no_wrap((line + 1).to_string(), num_font.clone(), ec.line_numbers);
            painter.galley(
                egui::pos2(rect.left() + gutter - num.size().x - 4.0, top + num_drop),
                num,
                ec.line_numbers,
            );
        }
        if cur_line == Some(line) {
            // Burp marks the current match's line.
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(rect.left(), top), egui::vec2(3.0, row_h)),
                0.0,
                theme::accent(),
            );
        }
        // Colour spans of the whole shown line, as (start, end, colour).
        let spans: [(usize, usize, Color32); 2] = match kind {
            _ if !colour => [(0, shown_len, ec.text), (0, 0, ec.text)],
            LineKind::First => [(0, shown_len, ec.first_line), (0, 0, ec.text)],
            LineKind::Header => {
                // A header name is short: look for its colon near the start.
                match text.as_bytes().iter().take(8192).position(|b| *b == b':') {
                    Some(i) => [(0, i, ec.header_name), (i, shown_len, ec.header_value)],
                    None => [(0, shown_len, ec.header_value), (0, 0, ec.text)],
                }
            }
            LineKind::Body => [(0, shown_len, ec.text), (0, 0, ec.text)],
        };
        for seg in segs {
            let (a, b) = rows.seg_bytes(line, seg, shown_len);
            if a >= b {
                continue;
            }
            let seg_text = shown_slice(text, suffix, a, b);
            let seg_hits = if st.search.is_empty() {
                Vec::new()
            } else if shown_len <= WHOLE_LINE_SEARCH {
                if whole.as_ref().is_none_or(|(l, _)| *l != line) {
                    let shown = shown_line(text, st.show_np);
                    whole = Some((line, match_ranges_cs(&shown, &st.search, &st.look())));
                }
                whole
                    .as_ref()
                    .map(|(_, found)| clip_ranges(found, a, b))
                    .unwrap_or_default()
            } else {
                window_hits(text, suffix, (a, b), &st.search, &st.look())
            };
            let mut seg_marks: Vec<Mark> = Vec::new();
            let mut mark = |s: usize, e: usize, back, ink| {
                let (s, e) = (s.max(a), e.min(b));
                if s < e {
                    seg_marks.push(((s - a, e - a), back, ink));
                }
            };
            for (s, e, (back, ink)) in compared.iter().flat_map(|found| found.marks(line)) {
                mark(s, e, back, Some(ink));
            }
            for &(s, e, _) in reflected.iter().flat_map(|found| found.marks(line)) {
                mark(s, e, Some(mark_bg()), None);
            }
            for &(s, e) in (line_marks.iter()).flat_map(|m| m.get(line).into_iter().flatten()) {
                mark(s, e, Some(mark_bg()), None);
            }
            let seg_spans: Vec<(usize, usize, Color32)> = match &tokens {
                Some(tokens) if *kind != LineKind::Header => {
                    tokens.spans(line, (a, b), &ec, spans[0].2)
                }
                _ => spans
                    .iter()
                    .filter_map(|&(s, e, colour)| {
                        let (s, e) = (s.max(a), e.min(b));
                        (s < e).then(|| (s - a, e - a, colour))
                    })
                    .collect(),
            };
            let job = spans_job(&seg_text, font, &seg_spans, &seg_hits, &seg_marks);
            st.work.jobs += 1;
            st.work.job_bytes += seg_text.len();
            let x = rows.seg_x.get(seg).copied().unwrap_or(0.0);
            let galley = painter.layout_job(job);
            // The selected part of this piece, behind its text.
            if let Some((from, to)) = selection
                && from.line <= line
                && line <= to.line
            {
                let s = if line == from.line { from.byte } else { 0 };
                // A selection that runs on past the line covers its break.
                let (e, past) = if line == to.line {
                    (to.byte, false)
                } else {
                    (shown_len, true)
                };
                let (s, e) = (s.max(a), e.min(b));
                if s < e || (past && e == b && s <= e) {
                    let x_of = |byte: usize| {
                        let chars = seg_text[..floor_char(&seg_text, byte - a)].chars().count();
                        galley
                            .pos_from_cursor(egui::text::CCursor::new(chars))
                            .min
                            .x
                    };
                    let (x0, mut x1) = (x_of(s), x_of(e.max(s)));
                    if past && e == b {
                        x1 += advance * 0.6;
                    }
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(text_left + x + x0, top),
                            egui::pos2(text_left + x + x1, top + row_h),
                        ),
                        0.0,
                        ui.visuals().selection.bg_fill,
                    );
                }
            }
            painter.galley(egui::pos2(text_left + x, top), galley, ec.text);
        }
    }
    // Beside the lines only (#1704): the pane's own rectangle also holds
    // the "Preview only" notice above them, and the line ran through it.
    ui.painter().vline(
        rect.left() + gutter + 1.0,
        rect.y_range(),
        egui::Stroke::new(1.0, ec.gutter_border),
    );
    highlights
}

/// The Hex view (#1693): one selectable label per row in view. The dump
/// used to be written, searched and laid out whole on every frame (and
/// stopped at 64 KiB); now a frame formats the rows it shows, and the
/// matches are counted once per search. Returns the number of highlights.
fn hex_view(
    ui: &mut Ui,
    st: &mut PaneState,
    cache: &mut ViewCache,
    bytes: &[u8],
    font: &FontId,
) -> usize {
    ui.spacing_mut().item_spacing.y = 0.0;
    let ec = theme::editor_colours();
    // The offset column as `util::hex_view` writes it, wider for a dump
    // whose offsets need more than four digits.
    let digits = if bytes.len() > 0x1_0000 { 6 } else { 4 };
    let total_rows = bytes.len().div_ceil(16);
    let row_h = row_height(ui, font);
    let (advance, _) = mono_metrics(ui, font);
    // offset, two spaces, 16 x "xx ", " |", 16 characters, "|".
    let width = (digits + 2 + 48 + 2 + 16 + 1) as f32 * advance;
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(width, total_rows as f32 * row_h),
        egui::Sense::hover(),
    );
    let (first, last) = rows_in_view(ui, rect.top(), row_h, total_rows);
    for row in first..last {
        let from = row * 16;
        let text = hex_row(from, &bytes[from..(from + 16).min(bytes.len())], digits);
        let found = match_ranges_cs(&text, &st.search, &st.look());
        let job = spans_job(&text, font, &[(0, text.len(), ec.text)], &found, &[]);
        st.work.jobs += 1;
        st.work.job_bytes += text.len();
        let row_rect = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.top() + row as f32 * row_h),
            egui::vec2(width, row_h),
        );
        // A hex dump never wraps: a wrapped row drops its ASCII column
        // onto a line of its own. The id follows the row, so a selection
        // stays on its bytes while the view scrolls.
        let mut row_ui = ui.new_child(
            egui::UiBuilder::new()
                .id_salt(("hex-row", row))
                .max_rect(row_rect)
                .layout(egui::Layout::left_to_right(egui::Align::Min)),
        );
        row_ui.add(egui::Label::new(job).wrap_mode(egui::TextWrapMode::Extend));
    }
    cache.hex_hits(bytes, digits, &st.search, &st.look(), &mut st.work)
}

/// A layout job for `text`: `spans` give the text colour as (start, end,
/// colour); `hits` (search matches) and `marks` (#1398 highlights) are
/// painted under it, a hit winning where both fall. All are byte ranges
/// into `text`.
fn spans_job(
    text: &str,
    font: &FontId,
    mut spans: &[(usize, usize, Color32)],
    hits: &[(usize, usize)],
    marks: &[Mark],
) -> LayoutJob {
    let ec = theme::editor_colours();
    let mut cuts: Vec<usize> = vec![0, text.len()];
    for (s, e, _) in spans {
        cuts.push((*s).min(text.len()));
        cuts.push((*e).min(text.len()));
    }
    for (s, e) in hits.iter().chain(marks.iter().map(|(range, ..)| range)) {
        cuts.push((*s).min(text.len()));
        cuts.push((*e).min(text.len()));
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut job = LayoutJob::default();
    for w in cuts.windows(2) {
        let (a, b) = (w[0], w[1]);
        if a >= b || !text.is_char_boundary(a) || !text.is_char_boundary(b) {
            continue;
        }
        while spans.first().is_some_and(|(_, e, _)| *e <= a) {
            spans = &spans[1..];
        }
        let colour = spans
            .first()
            .filter(|(s, _, _)| *s <= a)
            .map_or(ec.text, |x| x.2);
        let hit = hits.iter().any(|(s, e)| a >= *s && a < *e);
        let mut fmt = TextFormat::simple(font.clone(), colour);
        for (_, back, ink) in marks.iter().filter(|((s, e), ..)| a >= *s && a < *e) {
            fmt.background = back.unwrap_or(fmt.background);
            fmt.color = ink.unwrap_or(if back.is_some() { colour } else { fmt.color });
        }
        if hit {
            fmt.background = ec.search_highlight;
            if theme::is_light() {
                fmt.color = Color32::BLACK;
            }
        }
        job.append(&text[a..b], 0.0, fmt);
    }
    job
}

/// A line holding Intruder payload markers: the markers and the text between
/// each pair are painted with Burp's payload-position highlight.
fn marker_line_job(line: &str, font: &FontId, mut spans: &[(usize, usize, Color32)]) -> LayoutJob {
    let hl = mark_bg();
    let mut job = LayoutJob::default();
    let mut inside = false;
    let mut at = 0;
    while at < line.len() {
        while spans.first().is_some_and(|(_, e, _)| *e <= at) {
            spans = &spans[1..];
        }
        let colour = spans.first().map_or(theme::ink(), |s| s.2);
        let marker = line[at..].starts_with('\u{00A7}');
        let end = if marker {
            at + '\u{00A7}'.len_utf8()
        } else {
            let piece = match spans.first() {
                Some((_, e, _)) if !inside => (*e).min(line.len()),
                _ => line.len(),
            };
            line[at..piece].find('\u{00A7}').map_or(piece, |i| at + i)
        };
        let colour = match (marker, inside) {
            (true, _) => c(theme::ORANGE_1),
            (false, true) => theme::ink(),
            (false, false) => colour,
        };
        let mut f = TextFormat::simple(font.clone(), colour);
        if marker || inside {
            f.background = hl;
        }
        job.append(&line[at..end], 0.0, f);
        inside ^= marker;
        at = end;
    }
    job
}

/// Render tab: the visible text of an HTML response (html2text crate).
/// The body of a raw HTTP message.
pub fn body_of(message: &[u8]) -> &[u8] {
    let head = crate::util::parse_http(message).head_len.min(message.len());
    &message[head..]
}

/// The image format of a body, by its leading bytes ("PNG", "JPEG", "GIF").
pub fn image_kind(body: &[u8]) -> Option<&'static str> {
    if body.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        Some("PNG")
    } else if body.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("JPEG")
    } else if body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a") {
        Some("GIF")
    } else {
        None
    }
}

/// Largest picture the Render tab decodes, per side.
pub const IMAGE_MAX_SIDE: u32 = 8192;

/// Width, height and RGBA pixels of an image body; `None` when it is not a
/// decodable PNG, JPEG or GIF or is unreasonably large.
pub fn decode_image(body: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let img = image::load_from_memory(body).ok()?;
    if img.width() == 0
        || img.height() == 0
        || img.width() > IMAGE_MAX_SIDE
        || img.height() > IMAGE_MAX_SIDE
    {
        return None;
    }
    let rgba = img.to_rgba8();
    Some((
        rgba.width() as usize,
        rgba.height() as usize,
        rgba.into_raw(),
    ))
}

pub fn render_text(body: &str) -> String {
    html2text::from_read(body.as_bytes(), 100)
        .unwrap_or_else(|e| format!("This page cannot be shown as text: {e}"))
}

/// One message pane. `height` is the full height including title and search row.
pub fn message_pane(
    ui: &mut Ui,
    id: &str,
    title: &str,
    bytes: Option<&[u8]>,
    st: &mut PaneState,
    response: bool,
    height: f32,
) {
    message_pane_ex(ui, id, title, bytes, st, response, height, None);
}

/// `message_pane` with a right-click menu on the message (Burp's message
/// editor menu, burp.Zgmp). The Pretty and Raw views keep a selection
/// (drag, double-click, Shift+click, Ctrl+A), copy it with Ctrl+C, and
/// their menu starts with Copy, Copy all and Select all; the caller's
/// items follow and get the selected text.
#[expect(
    clippy::too_many_arguments,
    reason = "message_pane's arguments plus the menu, as editable_pane_ex"
)]
pub fn message_pane_ex(
    ui: &mut Ui,
    id: &str,
    title: &str,
    bytes: Option<&[u8]>,
    st: &mut PaneState,
    response: bool,
    height: f32,
    mut menu: Option<PaneMenu>,
) {
    let width = ui.available_width();
    st.work = FrameWork::default();
    let page_from = st.page_from.take();
    let reflections = st.reflections.take_offer() && bytes.is_some();
    let diff = st.diff.take_offer() && bytes.is_some();
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            ui.set_min_size(egui::vec2(width, height));
            ui.set_max_width(width);
            ui.horizontal(|ui| {
                ui.set_height(26.0);
                ui.add_space(14.0);
                ui.label(RichText::new(title).strong().size(14.0).color(theme::ink()));
            });
            // The caches of this message (another message's are dropped
            // here), before the tabs: two of them depend on what it holds.
            let held = bytes.map(|full| {
                let (shown, clipped) = preview_of(full);
                let mut cache = take_cache(st, shown);
                let tokens = cache.jwt_tokens(shown, clipped, &mut st.work);
                let fields = cache.viewstate_fields(shown, clipped, &mut st.work);
                // NX-17: a request that carries GraphQL gets a tab of its own.
                let gql = if response {
                    None
                } else {
                    cache.graphql(shown)
                };
                let extra = [st.jwt.show(tokens), st.viewstate.show(fields)];
                (cache, extra, gql)
            });
            let gql = held.as_ref().and_then(|(_, _, gql)| gql.clone());
            let extra_tabs = held.as_ref().map_or([false; 2], |(_, extra, _)| *extra);
            let labels: &[&str] = if response {
                &["Pretty", "Raw", "Hex", "Render"]
            } else if gql.is_some() {
                &["Pretty", "Raw", "Hex", "GraphQL"]
            } else {
                &["Pretty", "Raw", "Hex"]
            };
            let tabs_rect = ui
                .horizontal(|ui| {
                    view_tabs(ui, labels, extra_tabs, &mut st.view, 0);
                    st.editor_picked = crate::ext_follow::buttons(ui, &st.editors);
                    // The toggles only where they fit: in a narrow pane they used
                    // to sit on top of the last view tab.
                    let room = ui.available_width();
                    if room < 96.0 {
                        return;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        ui.toggle_value(&mut st.show_np, RichText::new("\\n").size(12.0))
                            .on_hover_text("Show non-printable characters");
                        ui.toggle_value(&mut st.wrap, RichText::new("wrap").size(11.0))
                            .on_hover_text("Wrap lines");
                        let one = crate::pane_job::BUTTON_ROOM;
                        let mut room = room - 96.0;
                        if reflections && room >= one {
                            st.reflections.button(ui);
                            room -= one;
                        }
                        if diff && room >= one {
                            st.diff.button(ui);
                        }
                    });
                })
                .response
                .rect;
            ui.painter().hline(
                tabs_rect.x_range(),
                tabs_rect.bottom() + 1.0,
                egui::Stroke::new(1.0, theme::line()),
            );
            ui.add_space(3.0);

            let search_h = 30.0;
            // A horizontal scroll bar is drawn below the scrolled area: keep
            // room for it, so it does not push the search row out of the pane.
            let body_bottom = ui.cursor().top() + (ui.available_height() - search_h).max(40.0);
            let body_h = (ui.available_height() - search_h - ui.spacing().scroll.allocated_width())
                .max(40.0);
            let font = FontId::monospace(theme::mono_size());
            let mut highlights = 0usize;
            let (Some(full_bytes), Some((mut cache, _, _))) = (bytes, held) else {
                // Nothing selected: nothing of the last message is kept.
                st.cache = None;
                st.stable = None;
                ui.allocate_ui(egui::vec2(width, body_h), |ui| {
                    ui.set_min_height(body_h);
                });
                search_row(ui, id, st, 0);
                return;
            };
            let total_len = full_bytes.len();
            let (bytes, clipped) = preview_of(full_bytes);
            if reflections && st.view >= 2 {
                // No lines to mark: the button still counts.
                st.reflections
                    .found(ui.ctx(), "none", None::<&Lines>);
            }
            let body = body_rect(ui, body_h);
            let scroll = egui::ScrollArea::both()
            .id_salt(id)
            .max_height(body_h)
            .min_scrolled_height(body_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let _theme = (st.view <= 2).then(|| theme::as_editor(ui, body));
                // The page's note comes first: a picture is drawn from
                // the whole response, not from the preview.
                let render = st.view == 3 && response;
                let picture = render && cache.body(bytes).1.is_some();
                let page_note = if render && !picture {
                    let note = crate::render_tab::show(
                        ui,
                        id,
                        full_bytes,
                        page_from,
                        &mut st.render_as_text,
                        &mut cache.page,
                    );
                    if note.is_none() {
                        return;
                    }
                    note
                } else {
                    None
                };
                if clipped {
                    ui.label(
                        RichText::new(format!(
                            "Preview only: the first {} of {} are shown. The stored capture is complete; Save item exports all of it.",
                            crate::feedback::byte_size(bytes.len()),
                            crate::feedback::byte_size(total_len)
                        ))
                        .size(12.0)
                        .color(c(theme::ORANGE_1)),
                    );
                }
                match st.view {
                // A body alone is dumped without the blank line that
                // stands for its head.
                2 => {
                    let shown = bytes.strip_prefix(b"\r\n\r\n").unwrap_or(bytes);
                    highlights = hex_view(ui, st, &mut cache, shown, &font);
                }
                3 if !response => {
                    if let Some(gql) = &gql {
                        gql.show_read_only(ui, id);
                    }
                }
                3 if clipped && picture => {
                    ui.label(
                        RichText::new("Render is not available for a truncated preview; use Raw or Hex.")
                            .size(12.5)
                            .color(theme::ink_dim()),
                    );
                }
                3 if picture => {
                    // Burp's Render tab shows an image response as the picture.
                    let (body, kind) = cache.body(bytes);
                    let kind = kind.unwrap_or("image");
                    // Decode once per message: the texture is kept with the
                    // pane's caches and freed with them (it used to stay in
                    // egui's memory, found by a checksum of the body taken
                    // on every frame).
                    let texture = match &cache.render_image {
                        Some(t) => t.clone(),
                        None => {
                            st.work.built += body.len();
                            let t = decode_image(body).map(|(w, h, rgba)| {
                                ui.ctx().load_texture(
                                    "render-image",
                                    egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba),
                                    egui::TextureOptions::LINEAR,
                                )
                            });
                            cache.render_image = Some(t.clone());
                            t
                        }
                    };
                    match texture {
                        Some(tex) => {
                            let [w, h] = tex.resolution();
                            ui.label(
                                RichText::new(format!(
                                    "{kind} image, {w} x {h} pixels, {} bytes",
                                    body.len()
                                ))
                                .size(12.5)
                                .color(theme::ink_dim()),
                            );
                            // Natural size, shrunk to the pane when larger.
                            let scale = (ui.available_width() / w as f32).min(1.0);
                            ui.add(egui::Image::new((
                                tex.id(),
                                egui::vec2(w as f32 * scale, h as f32 * scale),
                            )));
                        }
                        None => {
                            ui.label(
                                RichText::new(format!(
                                    "{kind} image, {} bytes: it could not be decoded",
                                    body.len()
                                ))
                                .size(12.5)
                                .color(theme::ink_dim()),
                            );
                        }
                    }
                }
                3 => {
                    // #1707: say what this is, and why it is not the
                    // picture this tab is for.
                    ui.label(
                        RichText::new(page_note.unwrap_or_default())
                            .size(11.5)
                            .color(theme::ink_faint()),
                    );
                    let shown = cache.render(bytes, &mut st.work);
                    highlights = cache.render_hits(
                        &shown,
                        &st.search,
                        &st.look(),
                        &mut st.work,
                    );
                    // The galley is kept for this width and colour: the
                    // label (selectable, as before) is not laid out, or
                    // its text hashed, again on every frame.
                    let colour = theme::ink_dim();
                    let params: RenderParams =
                        (ui.available_width(), colour, ui.ctx().pixels_per_point());
                    let galley = match &cache.render_galley {
                        Some((p, galley)) if *p == params => galley.clone(),
                        _ => {
                            st.work.jobs += 1;
                            st.work.job_bytes += shown.len();
                            let galley = egui::WidgetText::from(
                                RichText::new(&*shown).size(13.0).color(colour),
                            )
                            .into_galley(
                                ui,
                                Some(egui::TextWrapMode::Wrap),
                                params.0,
                                egui::TextStyle::Body,
                            );
                            cache.render_galley = Some((params, galley.clone()));
                            galley
                        }
                    };
                    ui.add(egui::Label::new(galley));
                }
                crate::jwt_tab::VIEW => st.jwt.read_only(ui, id),
                crate::viewstate_tab::VIEW => st.viewstate.read_only(ui, id),
                v => highlights = text_view(ui, st, &mut cache, bytes, v == 0, &font),
                }
            });
            // The right-click menu: Copy and Select all in the text views,
            // then the caller's items (which get the selected text).
            let crlf = bytes.windows(2).any(|w| w == b"\r\n");
            match (st.view < 2).then(|| cache.text_response.take()).flatten() {
                Some(text) => {
                    let mut select_all = false;
                    text.context_menu(|ui| {
                        let selected = cache.selection_text(crlf);
                        if ui
                            .add_enabled(selected.is_some(), egui::Button::new("Copy"))
                            .clicked()
                        {
                            ui.ctx().copy_text(selected.clone().unwrap_or_default());
                            ui.close();
                        }
                        if ui.button("Copy all").clicked() {
                            let all = bytes.strip_prefix(b"\r\n\r\n").unwrap_or(bytes);
                            ui.ctx()
                                .copy_text(String::from_utf8_lossy(all).into_owned());
                            ui.close();
                        }
                        if ui.button("Select all").clicked() {
                            select_all = true;
                            ui.close();
                        }
                        if let Some(menu) = menu.as_mut() {
                            ui.separator();
                            menu(ui, selected);
                        }
                    });
                    if select_all
                        && let Some((pretty, lines)) = &cache.lines
                        && let Some(last) = lines.len().checked_sub(1)
                    {
                        cache.sel = Some((
                            *pretty,
                            TextPos::default(),
                            TextPos {
                                line: last,
                                byte: lines[last].1.len(),
                            },
                        ));
                    }
                }
                None => {
                    // Not over the JWT or ViewState view: it would take
                    // their clicks.
                    if st.view != crate::jwt_tab::VIEW
                        && st.view != crate::viewstate_tab::VIEW
                        && let Some(menu) = menu.as_mut()
                    {
                        ui.interact(
                            scroll.inner_rect,
                            ui.scope_id().with((id, "message-menu")),
                            egui::Sense::click(),
                        )
                        .context_menu(|ui| menu(ui, None));
                    }
                }
            }
            st.cache = Some(cache);
            ui.add_space((body_bottom - ui.cursor().top()).max(0.0));
            search_row(ui, id, st, highlights);
        },
    );
}

/// Where the text of a pane goes: the next `height` points.
fn body_rect(ui: &Ui, height: f32) -> egui::Rect {
    let size = egui::vec2(ui.available_width(), height);
    egui::Rect::from_min_size(ui.cursor().min, size)
}

fn search_row(ui: &mut Ui, id: &str, st: &mut PaneState, highlights: usize) {
    // The pane this row closes: everything above it in the same column.
    let pane = ui.max_rect();
    let fields = crate::widgets::SearchFields {
        text: &mut st.search,
        case_sensitive: &mut st.case_sensitive,
        regex: &mut st.regex,
        cur: &mut st.cur,
        jump: &mut st.jump,
    };
    crate::widgets::SearchBar::new(id, fields, highlights)
        .editor_focused(st.focused)
        .show(ui, pane, || {
            take_command(EditorCommand::is_search).map(|c| match c {
                EditorCommand::SearchPrevious => crate::widgets::SearchKey::Previous,
                EditorCommand::SearchNext => crate::widgets::SearchKey::Next,
                _ => crate::widgets::SearchKey::Focus,
            })
        });
}

/// Burp's editable request pane (Repeater, Intruder): the same title, tabs and
/// search row as `message_pane`, with an editable, syntax-coloured body and a
/// line-number gutter. Returns true when the text changed.
#[cfg(test)]
pub fn editable_pane(
    ui: &mut Ui,
    id: &str,
    title: &str,
    text: &mut String,
    st: &mut PaneState,
    height: f32,
) -> bool {
    editable_pane_ex(ui, id, title, text, st, height, None)
}

/// A context-menu builder for an editable pane: gets the selected text.
pub type PaneMenu<'a> = &'a mut dyn FnMut(&mut Ui, Option<String>);

/// `editable_pane` with a right-click menu on the text (Repeater's request
/// editor menu).
pub fn editable_pane_ex(
    ui: &mut Ui,
    id: &str,
    title: &str,
    text: &mut String,
    st: &mut PaneState,
    height: f32,
    mut menu: Option<PaneMenu>,
) -> bool {
    let width = ui.available_width();
    let mut changed = false;
    // Set again below when the text view is showing and has the keyboard.
    st.focused = false;
    st.work = FrameWork {
        hashed: text.len(),
        ..Default::default()
    };
    let hash = Some(egui::util::hash(text.as_str()));
    let new_text = st.edit.text != hash;
    if new_text {
        st.edit.text = hash;
        st.edit.lines = text.split('\n').count();
        st.edit.highlights = None;
    }
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            ui.set_min_size(egui::vec2(width, height));
            ui.set_max_width(width);
            if title.is_empty() {
                // Intruder's positions editor: no title and no view tabs.
                st.view = 1;
            } else {
                ui.horizontal(|ui| {
                    ui.set_height(26.0);
                    ui.add_space(14.0);
                    ui.label(RichText::new(title).strong().size(14.0).color(theme::ink()));
                });
                // NX-17: a request that carries GraphQL gets a fourth tab.
                let gql = if new_text {
                    crate::gql_tab::Slot::update(&mut st.gql, text, pretty_body)
                } else {
                    crate::gql_tab::Slot::offered(st.gql.as_deref())
                };
                let labels: &[&str] = if gql {
                    &["Pretty", "Raw", "Hex", "GraphQL"]
                } else {
                    &["Pretty", "Raw", "Hex"]
                };
                // The view writes into the bytes behind the text, which two
                // tabs with the same text need not share (AR-09).
                let has_jwt = if new_text || st.view == crate::jwt_tab::VIEW {
                    st.jwt.scan(&message_of(st.raw.as_deref(), text))
                } else {
                    st.jwt.has_tokens()
                };
                let has_viewstate = if new_text || st.view == crate::viewstate_tab::VIEW {
                    st.viewstate.scan(&message_of(st.raw.as_deref(), text))
                } else {
                    st.viewstate.has_fields()
                };
                let extra_tabs = [has_jwt, has_viewstate];
                let tabs_rect = ui
                    .horizontal(|ui| {
                        view_tabs(ui, labels, extra_tabs, &mut st.view, 1);
                        st.editor_picked = crate::ext_follow::buttons(ui, &st.editors);
                    })
                    .response
                    .rect;
                ui.painter().hline(
                    tabs_rect.x_range(),
                    tabs_rect.bottom() + 1.0,
                    egui::Stroke::new(1.0, theme::line()),
                );
            }
            ui.add_space(3.0);
            let search_h = 30.0;
            // A horizontal scroll bar is drawn below the scrolled area: keep
            // room for it, so it does not push the search row out of the pane.
            let body_bottom = ui.cursor().top() + (ui.available_height() - search_h).max(40.0);
            let body_h = (ui.available_height() - search_h - ui.spacing().scroll.allocated_width())
                .max(40.0);
            let font = FontId::monospace(theme::mono_size());
            let highlights = match &st.edit.highlights {
                Some((search, cs, n)) if *search == st.search && *cs == st.look() => *n,
                _ => {
                    st.work.searched += text.len();
                    let n = match_ranges_cs(text, &st.search, &st.look()).len();
                    st.edit.highlights = Some((st.search.clone(), st.look(), n));
                    n
                }
            };
            let body = body_rect(ui, body_h);
            egui::ScrollArea::both()
                .id_salt((id, "edit"))
                .max_height(body_h)
                .min_scrolled_height(body_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let _theme = (st.view <= 2).then(|| theme::as_editor(ui, body));
                    if st.view == 3 {
                        if let Some(slot) = &mut st.gql {
                            changed |= slot.show(ui, id, text);
                        }
                        return;
                    }
                    if st.view == 2 {
                        // Edits go through the real bytes (AR-09).
                        let edits = {
                            let shown = message_of(st.raw.as_deref(), text);
                            crate::widgets::HexGrid::new((id, "hex"), &shown).show(ui)
                        };
                        for (i, b) in edits {
                            changed |= set_byte(&mut st.raw, text, i, b);
                        }
                        return;
                    }
                    if st.view == crate::jwt_tab::VIEW {
                        // The tokens were found in these same bytes.
                        let new = (st.jwt).editor(ui, id, &message_of(st.raw.as_deref(), text));
                        if let Some(new) = new {
                            set_message(&mut st.raw, text, new);
                            changed = true;
                        }
                        return;
                    }
                    if st.view == crate::viewstate_tab::VIEW {
                        // The fields were found in these same bytes.
                        let new =
                            (st.viewstate).editor(ui, id, &message_of(st.raw.as_deref(), text));
                        if let Some(new) = new {
                            set_message(&mut st.raw, text, new);
                            changed = true;
                        }
                        return;
                    }
                    let ec = theme::editor_colours();
                    let gutter = crate::widgets::gutter_width(st.edit.lines);
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let (g, _) = ui.allocate_exact_size(
                            egui::vec2(gutter + 6.0, body_h.max(20.0)),
                            egui::Sense::hover(),
                        );
                        let search = st.search.clone();
                        let look = st.look();
                        let font2 = font.clone();
                        let palette = theme::drawn_palette();
                        let mut laid = st.edit.laid.take();
                        let mut built = 0;
                        let (laid_now, built_now) = (&mut laid, &mut built);
                        let mut layouter =
                            move |ui: &egui::Ui, s: &dyn egui::TextBuffer, _wrap: f32| {
                                let s = s.as_str();
                                let key = EditKey {
                                    text: egui::util::hash(s),
                                    search: search.clone(),
                                    look: look.clone(),
                                    size: font2.size,
                                    colours: ec,
                                    palette,
                                    generation: crate::ui_prefs::editor_generation(),
                                };
                                if let Some((of, job)) = laid_now
                                    && *of == key
                                {
                                    return ui.painter().layout_job(job.clone());
                                }
                                *built_now += s.len();
                                let mut job = LayoutJob::default();
                                let colour = highlighted(s);
                                let tokens = colour
                                    .then(|| crate::syntax::EditorTokens::get(ui.ctx(), s))
                                    .flatten();
                                for (i, (kind, line)) in crate::syntax::editor_lines(s).enumerate()
                                {
                                    // The body's colour is the plain one.
                                    let kind = if colour { kind } else { LineKind::Body };
                                    let spans = match &tokens {
                                        Some(tokens) if kind != LineKind::Header => tokens.spans(
                                            i,
                                            (0, line.len()),
                                            &ec,
                                            line_spans(kind, line)[0].2,
                                        ),
                                        _ => line_spans(kind, line),
                                    };
                                    let mut lj = if line.contains('\u{00A7}') {
                                        marker_line_job(line, &font2, &spans)
                                    } else {
                                        line_job(line, &font2, &spans, &search, &look, &[])
                                    };
                                    if i > 0 {
                                        job.append(
                                            "\n",
                                            0.0,
                                            TextFormat::simple(font2.clone(), ec.text),
                                        );
                                    }
                                    job.sections.extend(lj.sections.drain(..).map(|mut sec| {
                                        let off = job.text.len();
                                        sec.byte_range = (sec.byte_range.start + off)
                                            ..(sec.byte_range.end + off);
                                        sec
                                    }));
                                    job.text.push_str(&lj.text);
                                }
                                *laid_now = Some((key, job.clone()));
                                ui.painter().layout_job(job)
                            };
                        // Same id `.id_salt((id, "text"))` gave, so focus and
                        // cursor survive; needed up front for paste handling.
                        let edit_id = ui.make_persistent_id(egui::Id::unique((id, "text")));
                        let focused = ui.memory(|m| m.has_focus(edit_id));
                        st.focused = focused;
                        if focused && take_paste(ui, edit_id, text, st.crlf_paste) {
                            changed = true;
                        }
                        // A "convert selection" hotkey pressed this frame.
                        let command = if focused {
                            take_command(|c| !c.is_search())
                        } else {
                            None
                        };
                        if let Some(EditorCommand::Explain) = command {
                            let picked = st
                                .sel
                                .filter(|(a, b)| a < b)
                                .map(|(a, b)| text[byte_at(text, a)..byte_at(text, b)].to_string());
                            match picked {
                                Some(p) => {
                                    *EXPLAIN
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(p);
                                    ui.ctx().request_repaint();
                                }
                                None => crate::feedback::toast(
                                    crate::feedback::Level::Warn,
                                    "Select the text to explain first",
                                ),
                            }
                        }
                        if let Some(EditorCommand::CopyPrettified) = command {
                            ui.ctx().copy_text(prettified(text, st.sel));
                            crate::feedback::toast(
                                crate::feedback::Level::Success,
                                "Copied prettified",
                            );
                        }
                        if let Some(EditorCommand::DeleteLine) = command {
                            let at = delete_line(text, st.sel.map_or(0, |s| s.0));
                            set_cursor(ui.ctx(), edit_id, at);
                            st.sel = Some((at, at));
                            changed = true;
                        }
                        if let Some(EditorCommand::Convert(t)) = command {
                            match st.sel.and_then(|sel| transform_selection(text, sel, t)) {
                                Some((a, b)) => {
                                    let mut state = egui::TextEdit::load_state(ui.ctx(), edit_id)
                                        .unwrap_or_default();
                                    state.cursor.set_char_range(Some(
                                        egui::text::CCursorRange::two(
                                            egui::text::CCursor::new(a),
                                            egui::text::CCursor::new(b),
                                        ),
                                    ));
                                    state.store(ui.ctx(), edit_id);
                                    st.sel = Some((a, b));
                                    changed = true;
                                }
                                None => crate::feedback::toast(
                                    crate::feedback::Level::Warn,
                                    "Select text that can be converted first",
                                ),
                            }
                        }
                        let typing = st.live_url_encode
                            && focused
                            && ui.input(|i| {
                                i.events.iter().any(|e| matches!(e, egui::Event::Text(_)))
                            });
                        let before = typing.then(|| text.clone());
                        let prev_sel = st.sel;
                        // As many rows as the pane holds: one more would show a
                        // scroll bar beside a short request.
                        let row_h = ui.ctx().fonts_mut(|f| f.row_height(&font));
                        let fits = ((body_h - 4.0) / row_h).floor() as usize;
                        let out = egui::TextEdit::multiline(text)
                            .id(edit_id)
                            .font(font.clone())
                            .code_editor()
                            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2)))
                            .desired_width(f32::INFINITY.min(4000.0))
                            .desired_rows(fits.max(4))
                            .layouter(&mut layouter)
                            .show(ui);
                        st.edit.laid = laid;
                        st.work.built += built;
                        // Accessible name, so UI automation (egui MCP, screen
                        // readers) can find the editor: "Request", "Payload positions".
                        let name = if title.is_empty() {
                            "Payload positions"
                        } else {
                            title
                        };
                        out.response.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::accesskit::Role::MultilineTextInput,
                                true,
                                name,
                            )
                        });
                        if out.response.changed() {
                            changed = true;
                            if let Some((encoded, cursor)) = before
                                .as_deref()
                                .and_then(|b| crate::reqfmt::live_url_encode(b, text))
                            {
                                *text = encoded;
                                set_cursor(ui.ctx(), edit_id, cursor);
                                ui.ctx().request_repaint();
                            }
                        }
                        // A right-click keeps the selection (egui would move the
                        // cursor to the click), so the context menu acts on it.
                        let secondary = out.response.hovered()
                            && ui.input(|i| {
                                i.pointer.secondary_pressed()
                                    || i.pointer.secondary_down()
                                    || i.pointer.secondary_released()
                            });
                        if secondary && let Some((a, b)) = prev_sel.filter(|(a, b)| a < b) {
                            let mut state =
                                egui::TextEdit::load_state(ui.ctx(), edit_id).unwrap_or_default();
                            state
                                .cursor
                                .set_char_range(Some(egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(a),
                                    egui::text::CCursor::new(b),
                                )));
                            state.store(ui.ctx(), edit_id);
                            st.sel = prev_sel;
                        }
                        if let Some(menu) = menu.as_mut() {
                            let picked = st.sel.filter(|(a, b)| a < b);
                            out.response.context_menu(|ui| {
                                let _window = theme::as_window();
                                let sel =
                                    picked.map(|(a, b)| text.chars().skip(a).take(b - a).collect());
                                menu(ui, sel);
                            });
                        }
                        // `focused` is the memory's view of the keyboard focus;
                        // `Response::has_focus` also needs the OS window to
                        // have it, which a scripted run may never give.
                        if (out.response.has_focus() || focused)
                            && !secondary
                            && let Some(cr) = out.cursor_range
                        {
                            let [a, b] = cr.sorted_cursors();
                            st.sel = Some((a.index.0, b.index.0));
                        }
                        crate::widgets::paint_line_numbers(
                            ui,
                            g,
                            gutter,
                            &out.galley,
                            out.galley_pos,
                        );
                    });
                });
            ui.add_space((body_bottom - ui.cursor().top()).max(0.0));
            search_row(ui, id, st, highlights);
        },
    );
    if changed && let Some(raw) = &mut st.raw {
        *raw = webprobe_core::text_edit::apply(raw, text);
    }
    changed
}

/// The bytes the Hex tab shows for editor `text`: the text's own bytes, or,
/// when its body is the lossy view of a remembered binary body (AR-09),
/// the message with that body's real bytes.
pub fn hex_bytes(text: &str) -> Vec<u8> {
    util::restore_binary_body(text.as_bytes())
}

/// The message behind an editor's `text`, as the Hex, JSON Web Token and
/// ViewState tabs show and write it: `raw` with what the text says now, or,
/// without it, the text with the bytes of a remembered binary body. A text
/// that says it all is not copied.
fn message_of<'a>(raw: Option<&[u8]>, text: &'a str) -> std::borrow::Cow<'a, [u8]> {
    if !text.contains('\u{fffd}') {
        return text.as_bytes().into();
    }
    match raw {
        Some(raw) => webprobe_core::text_edit::apply(raw, text).into(),
        None => hex_bytes(text).into(),
    }
}

/// Put an edited `message` into an editor. One that is not text is kept in
/// `raw` when the editor has it, else with the remembered binary bodies.
fn set_message(raw: &mut Option<Vec<u8>>, text: &mut String, message: Vec<u8>) {
    *text = String::from_utf8_lossy(&message).into_owned();
    match raw {
        Some(raw) => *raw = message,
        None => util::remember_binary_body(&message),
    }
}

/// Set byte `i` of the message in an editor, or append it when `i` is the
/// message's length; false past that.
fn set_byte(raw: &mut Option<Vec<u8>>, text: &mut String, i: usize, b: u8) -> bool {
    let mut message = message_of(raw.as_deref(), text).into_owned();
    if i > message.len() {
        return false;
    }
    if i == message.len() {
        message.push(b);
    } else {
        message[i] = b;
    }
    set_message(raw, text, message);
    true
}

/// Set byte `i` of the message behind `text` from a two-digit hex cell;
/// false when the cell is not valid hex or `i` is past the end. The edit
/// is made on the real bytes ([`hex_bytes`]). When the result is not
/// UTF-8 the editor keeps a lossy text view and the bytes of the body are
/// remembered, so the message is still sent as edited (AR-09). Bytes in
/// the request line or headers that are not UTF-8 are not kept.
#[cfg(test)]
pub fn set_hex_byte(text: &mut String, i: usize, cell: &str) -> bool {
    u8::from_str_radix(cell.trim(), 16).is_ok_and(|b| set_byte(&mut None, text, i, b))
}

/// Inspector state: which sections are expanded, keyed by section name, so
/// the state stays with its section when others (cookies, body parameters)
/// appear or disappear between messages; and the item being edited.
#[derive(Clone, Debug)]
pub struct InspectorState {
    pub open: std::collections::BTreeSet<String>,
    /// Item open for editing: section, index (past the end = new item), name, value.
    pub edit: Option<(Section, usize, String, String)>,
    /// A hash of the request the open edit belongs to: a different request
    /// (another row, or the editor changed it) drops the edit, so a stale
    /// index never lands on another message (#976 review).
    pub edit_req: u64,
    /// The sections of the message shown, split out once per message: the
    /// Inspector used to parse it on every frame.
    sections: crate::row_cache::RowCache<(u64, Option<u64>), InspectorSections>,
    /// What the last connection to the message's server agreed on
    /// (`net::tls_seen`); set by the view before it draws the panel.
    pub tls: Option<String>,
}

/// What [`insp::sections`] gives.
type InspectorSections = Vec<(Section, Vec<(String, String)>)>;

/// The key of a response's part of the sections: they read only its head.
fn response_head_key(resp: &[u8]) -> u64 {
    let end = |sep: &[u8]| {
        let at = resp.windows(sep.len()).position(|w| w == sep);
        at.map(|at| at + sep.len())
    };
    let head = end(b"\r\n\r\n").or_else(|| end(b"\n\n"));
    inspector_req_key(&resp[..head.unwrap_or(resp.len())])
}

#[cfg(test)]
impl InspectorState {
    /// How often the sections were split out, for the frame guard.
    pub(crate) fn rebuilds(&self) -> u64 {
        self.sections.rebuilds()
    }
}

impl Default for InspectorState {
    fn default() -> Self {
        Self {
            // Settings > User interface > Side panel: open by default.
            open: crate::ui_prefs::with(|p| p.side_panel.open_widgets.iter().cloned().collect()),
            edit: None,
            edit_req: 0,
            sections: Default::default(),
            tls: None,
        }
    }
}

/// The key `InspectorState::edit_req` compares.
pub(crate) fn inspector_req_key(req: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    req.hash(&mut h);
    h.finish()
}

use webprobe_core::inspector::{self as insp, Section};

/// Burp's Inspector panel, read-only (history, site map).
pub fn inspector(
    ui: &mut Ui,
    id: &str,
    req: Option<&[u8]>,
    resp: Option<&[u8]>,
    st: &mut InspectorState,
) {
    // Read-only, so the request is looked at through its preview prefix too:
    // the Inspector parses it every frame (#956 review).
    let req = req.map(|r| preview_of(r).0);
    let _ = inspector_ex(ui, id, req, resp, st, false);
}

/// Burp's Inspector panel: title row and one collapsible row per section with a
/// count lozenge. With `editable`, a row opens an editor (Apply changes /
/// Remove / Cancel) and request sections get an "Add" button; the rewritten
/// request is returned when an edit is applied.
pub fn inspector_ex(
    ui: &mut Ui,
    id: &str,
    req: Option<&[u8]>,
    resp: Option<&[u8]>,
    st: &mut InspectorState,
    editable: bool,
) -> Option<Vec<u8>> {
    // Every section opened (true) or closed at once.
    let mut all = None;
    ui.horizontal(|ui| {
        ui.add_space(10.0);
        ui.label(
            RichText::new("Inspector")
                .strong()
                .size(15.0)
                .color(theme::ink()),
        );
        if req.is_some() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(8.0);
                for (label, open) in [("Collapse all", false), ("Expand all", true)] {
                    if ui.small_button(label).clicked() {
                        all = Some(open);
                    }
                }
            });
        }
    });
    ui.add_space(6.0);
    // The Inspector parses the message every frame: a huge response is
    // looked at through its preview prefix only.
    let resp = resp.map(|r| preview_of(r).0);
    let Some(req) = req else {
        // Indented like the title above it.
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            ui.label(
                RichText::new("Select a message to inspect it.")
                    .size(12.0)
                    .color(theme::ink_hint()),
            );
        });
        return None;
    };
    let key = inspector_req_key(req);
    if st.edit_req != key {
        st.edit = None;
        st.edit_req = key;
    }
    if !editable {
        st.edit = None;
    }
    let ec = theme::editor_colours();
    let mut applied: Option<insp::Edit> = None;
    // Protocol control clicked: the request switched to HTTP/2 (true) or HTTP/1.
    let mut switched: Option<&'static str> = None;
    let sections = st
        .sections
        .rows_for((key, resp.map(response_head_key)), || {
            insp::sections(req, resp)
        });
    if let Some(open) = all {
        st.open.clear();
        if open {
            let names = sections.iter().map(|(section, _)| section.label());
            st.open.extend(names.map(String::from));
        }
    }
    egui::ScrollArea::vertical().id_salt(id).auto_shrink([false, false]).show(ui, |ui| {
        let (hidden, wrapped) = crate::ui_prefs::with(|p| {
            let side = &p.side_panel;
            (side.hidden_widgets.clone(), side.wrapped_widgets.clone())
        });
        for (section, rows) in sections.iter().map(|(section, rows)| (*section, rows)) {
            let name = section.label();
            if hidden.iter().any(|h| h == name) {
                continue;
            }
            let is_open = st.open.contains(name);
            let (rect, resp_) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), egui::Sense::click());
            if resp_.hovered() {
                ui.painter().rect_filled(rect, 0.0, theme::zebra());
            }
            ui.painter().hline(rect.x_range(), rect.bottom(), egui::Stroke::new(1.0, theme::line()));
            ui.painter().text(egui::pos2(rect.left() + 10.0, rect.center().y), egui::Align2::LEFT_CENTER, name, FontId::proportional(13.0), theme::ink_dim());
            let lz = egui::Rect::from_center_size(egui::pos2(rect.right() - 50.0, rect.center().y), egui::vec2(24.0, 18.0));
            ui.painter().rect_filled(lz, 9.0, theme::header_bg());
            ui.painter().text(lz.center(), egui::Align2::CENTER_CENTER, rows.len().to_string(), FontId::proportional(12.0), theme::ink_dim());
            ui.painter().text(
                egui::pos2(rect.right() - 18.0, rect.center().y),
                egui::Align2::CENTER_CENTER,
                if is_open { "\u{25B4}" } else { "\u{25BE}" },
                FontId::proportional(13.0),
                theme::ink_dim(),
            );
            if resp_.clicked() && !st.open.remove(name) {
                st.open.insert(name.to_string());
            }
            if !is_open {
                continue;
            }
            if section == Section::Attributes {
                let head = String::from_utf8_lossy(&req[..req.len().min(512)]);
                let h2 = crate::reqfmt::is_http2(&head);
                let h3 = crate::reqfmt::is_http3(&head);
                ui.horizontal(|ui| {
                    ui.add_space(10.0);
                    ui.label(RichText::new("Protocol").size(12.5).color(theme::ink_dim()));
                    ui.add_space(12.0);
                    // Burp's Inspector protocol switch: rewrites the request
                    // line's version, which decides how Repeater sends it.
                    ui.add_enabled_ui(editable, |ui| {
                        let h1 = !h2 && !h3;
                        if ui.selectable_label(h1, "HTTP/1").clicked() && !h1 {
                            switched = Some("HTTP/1.1");
                        }
                        if ui.selectable_label(h2, "HTTP/2").clicked() && !h2 {
                            switched = Some("HTTP/2");
                        }
                        // #1318: WebProbe's HTTP/3 entry (Burp has none). The
                        // request goes over QUIC to an HTTPS target.
                        if ui
                            .selectable_label(h3, "HTTP/3")
                            .on_hover_text("Send over HTTP/3 (QUIC); HTTPS targets only")
                            .clicked()
                            && !h3
                        {
                            switched = Some("HTTP/3");
                        }
                    });
                });
                if let Some(tls) = &st.tls {
                    ui.horizontal(|ui| {
                        ui.add_space(10.0);
                        ui.label(RichText::new("TLS").size(12.5).color(theme::ink_dim()));
                        ui.add_space(12.0);
                        ui.add(egui::Label::new(RichText::new(tls).size(12.5)).truncate())
                            .on_hover_text(
                                "The protocol and cipher suite agreed on the last connection \
                                 to this server in this session",
                            );
                    });
                }
                ui.add_space(6.0);
            }
            let full = ui.available_width() - 20.0;
            let can_edit = editable && section.editable();
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.set_width(full);
                    let (hr, _) = ui.allocate_exact_size(egui::vec2(full, 22.0), egui::Sense::hover());
                    ui.painter().rect_filled(hr, 0.0, theme::header_bg());
                    let half = full * 0.5;
                    ui.painter().text(egui::pos2(hr.left() + 4.0, hr.center().y), egui::Align2::LEFT_CENTER, "Name", FontId::proportional(12.5), theme::ink());
                    ui.painter().text(egui::pos2(hr.left() + half + 4.0, hr.center().y), egui::Align2::LEFT_CENTER, "Value", FontId::proportional(12.5), theme::ink());
                    let wrap = wrapped.iter().any(|w| w == name);
                    for (i, (k, v)) in rows.iter().enumerate() {
                        let sense = if can_edit { egui::Sense::click() } else { egui::Sense::hover() };
                        let k_text = inspector_text(ui, k, half - 8.0, ec.header_name, wrap);
                        let v_text = inspector_text(ui, v, full - half - 20.0, ec.header_value, wrap);
                        let height = (k_text.size().y.max(v_text.size().y) + 6.0).max(22.0);
                        let (rr, row) = ui.allocate_exact_size(egui::vec2(full, height), sense);
                        let editing = matches!(&st.edit, Some((s, j, _, _)) if *s == section && *j == i);
                        if row.hovered() && can_edit || editing {
                            ui.painter().rect_filled(rr, 0.0, theme::zebra());
                        }
                        let at = rr.left_top() + egui::vec2(4.0, 3.0);
                        ui.painter().galley(at, k_text, ec.header_name);
                        ui.painter().galley(at + egui::vec2(half, 0.0), v_text, ec.header_value);
                        ui.painter().text(egui::pos2(rr.right() - 8.0, rr.top() + 11.0), egui::Align2::CENTER_CENTER, "\u{203A}", FontId::proportional(14.0), theme::ink_dim());
                        if row.clicked() {
                            st.edit = if editing { None } else { Some((section, i, k.clone(), v.clone())) };
                        }
                        if editing
                            && let Some(e) = item_editor(ui, st, section) {
                                applied = Some(e);
                            }
                    }
                    if can_edit && section.can_add_remove() {
                        let adding = matches!(&st.edit, Some((s, j, _, _)) if *s == section && *j == rows.len());
                        if adding {
                            if let Some(e) = item_editor(ui, st, section) {
                                applied = Some(e);
                            }
                        } else if ui.small_button("Add").on_hover_text(format!("Add an item to {}", name.to_ascii_lowercase())).clicked() {
                            st.edit = Some((section, rows.len(), String::new(), String::new()));
                        }
                    }
                });
            });
            ui.add_space(8.0);
        }
    });
    if let Some(version) = switched {
        return Some(insp::with_version(req, version));
    }
    let edit = applied?;
    let out = insp::apply(req, &edit);
    if out.is_some() {
        st.edit = None;
    }
    out
}

/// A name or value of the Inspector: on one line that ends in an ellipsis when
/// it is longer than `width`, or on as many as it needs with `wrap`. A value can
/// be a whole upload, so there is an end to that too.
fn inspector_text(
    ui: &Ui,
    text: &str,
    width: f32,
    colour: egui::Color32,
    wrap: bool,
) -> std::sync::Arc<egui::Galley> {
    const LINES: usize = 100;
    let font = FontId::proportional(12.5);
    let mut job = egui::text::LayoutJob::simple(text.to_owned(), font, colour, width.max(1.0));
    job.wrap.break_anywhere = true;
    job.wrap.max_rows = if wrap { LINES } else { 1 };
    ui.painter().layout_job(job)
}

/// The editor under an Inspector row: Name and Value fields with Apply
/// changes, Remove (where the section allows it) and Cancel.
fn item_editor(ui: &mut Ui, st: &mut InspectorState, section: Section) -> Option<insp::Edit> {
    let (_, index, name, value) = st.edit.as_mut()?;
    let index = *index;
    let mut out = None;
    let mut close = false;
    egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(6, 6))
        .fill(theme::zebra())
        .show(ui, |ui| {
            egui::Grid::new(("insp-edit", section.label(), index))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Name").size(12.5).color(theme::ink_dim()));
                    let fixed = section == Section::Attributes;
                    ui.add_enabled(
                        !fixed,
                        egui::TextEdit::singleline(name).desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                    ui.label(RichText::new("Value").size(12.5).color(theme::ink_dim()));
                    ui.add(
                        egui::TextEdit::multiline(value)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                if ui.button("Apply changes").clicked() {
                    out = Some(insp::Edit {
                        section,
                        index,
                        item: Some((name.clone(), value.clone())),
                    });
                }
                if section.can_add_remove() && ui.button("Remove").clicked() {
                    out = Some(insp::Edit {
                        section,
                        index,
                        item: None,
                    });
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
    if close {
        st.edit = None;
    }
    out
}

/// The narrow right-hand dock with vertical "Inspector" / "Notes" labels.
pub fn side_dock(ui: &mut Ui, active: usize) -> Option<usize> {
    side_dock_of(ui, &["Inspector", "Notes"], active)
}

/// The narrow right-hand dock with the given vertical labels; `active` past
/// the end highlights none (the panel is collapsed).
pub fn side_dock_of(ui: &mut Ui, labels: &[&str], active: usize) -> Option<usize> {
    let mut picked = None;
    let w = ui.available_width();
    for (i, label) in labels.iter().enumerate() {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 120.0), egui::Sense::click());
        resp.widget_info(|| {
            egui::WidgetInfo::selected(egui::accesskit::Role::Tab, true, i == active, *label)
        });
        if i == active {
            ui.painter().rect_filled(
                rect,
                0.0,
                c(0xCADAF0).linear_multiply(if theme::appearance().0 == theme::Palette::Light {
                    1.0
                } else {
                    0.25
                }),
            );
        }
        let galley = ui.painter().layout_no_wrap(
            label.to_string(),
            FontId::proportional(12.5),
            theme::ink_dim(),
        );
        let pos = egui::pos2(rect.center().x + galley.size().y / 2.0, rect.top() + 14.0);
        ui.painter().add(
            egui::epaint::TextShape::new(pos, galley, theme::ink_dim())
                .with_angle(std::f32::consts::FRAC_PI_2),
        );
        ui.painter().hline(
            rect.x_range(),
            rect.bottom(),
            egui::Stroke::new(1.0, theme::line()),
        );
        if resp.clicked() {
            picked = Some(i);
        }
    }
    picked
}

pub(crate) fn sub_tabs(ui: &mut Ui, labels: &[&str], current: usize) -> Option<usize> {
    // Burp's sub-tab strip: plain labels, orange underline on the active one,
    // a rule under the whole row.
    let r = ui.horizontal(|ui| underline_tabs(ui, labels, current, 13.0));
    let rect = r.response.rect;
    ui.painter().hline(
        ui.max_rect().x_range(),
        rect.bottom(),
        egui::Stroke::new(1.0, theme::line()),
    );
    r.inner
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1878: a token written into a binary body leaves its other bytes.
    #[test]
    fn a_token_after_binary_bytes_is_written_where_it_stands() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln";
        let request = |token: &str| {
            let body = [b"\xff\xfet=".as_slice(), token.as_bytes(), b"&z=\x80"].concat();
            let head = format!(
                "POST /jwt-1878 HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            [head.as_bytes(), &body].concat()
        };
        let raw = request(token);
        util::remember_binary_body(&raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let message = message_of(None, &text);
        assert_eq!(message, raw);
        let found = webprobe_core::jwt_editor::find(&message);
        assert_eq!(found.len(), 1);
        let new = webprobe_core::jwt_editor::replace(&message, &found[0], "eyJ9.e30.");
        assert_eq!(new, request("eyJ9.e30."));
        assert!(matches!(
            message_of(None, "GET / HTTP/1.1\r\n\r\n"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn a_body_after_an_empty_head_is_shown_alone() {
        let lines = message_lines(b"\r\n\r\nfirst\nsecond", false);
        let shown: Vec<&str> = lines.iter().map(|(_, l)| l.as_str()).collect();
        assert_eq!(shown, ["first", "second"]);
    }

    #[test]
    fn hidden_headers_leave_the_first_line_and_body_alone() {
        let mut lines = message_lines(
            b"GET /date: HTTP/1.1\r\nDate: now\r\nHost: h.test\r\n\r\ndate: body",
            false,
        );
        assert_eq!(hide_headers(&mut lines, &["date".to_string()]), 1);
        let shown: Vec<&str> = lines.iter().map(|(_, l)| l.as_str()).collect();
        assert_eq!(
            shown,
            ["GET /date: HTTP/1.1", "Host: h.test", "", "date: body"]
        );
    }

    #[test]
    fn a_new_message_jumps_to_its_first_match_only_when_asked() {
        for (scroll, jumps) in [(true, true), (false, false)] {
            let mut st = PaneState {
                search: "a".into(),
                cur: 3,
                ..Default::default()
            };
            st.cache = Some(take_cache_with(&mut st, b"first", false));
            st.cache = Some(take_cache_with(&mut st, b"first", scroll));
            assert!(!st.jump, "the same message does not move");
            let _ = take_cache_with(&mut st, b"second", scroll);
            assert_eq!(st.jump, jumps);
            assert_eq!(st.cur, if jumps { 0 } else { 3 });
        }
    }

    /// #1398: evidence highlight ranges land on the right lines of the Raw
    /// view, a range over a line break is split across both lines, and a
    /// view whose lines are not the message's bytes paints nothing.
    #[test]
    fn highlight_ranges_map_onto_the_raw_lines_or_not_at_all() {
        let msg = b"POST /login HTTP/1.1\r\nHost: a\r\n\r\nuser=bob&pass=x";
        let lines = message_lines(msg, false);
        // "user=bob" in the body; "1.1\r\nHost" over the line break.
        let per_line = mark_line_ranges(msg, &lines, &[(33, 41), (17, 26)]).unwrap();
        assert_eq!(per_line[0], [(17, 20)]);
        assert_eq!(per_line[1], [(0, 4)]);
        assert!(per_line[2].is_empty());
        assert_eq!(per_line[3], [(0, 8)]);
        // A rewritten view (pretty JSON) is not the stored bytes: no paint.
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        let pretty = message_lines(json, true);
        if pretty.iter().any(|(_, l)| l.contains("\"a\": 1")) {
            assert!(mark_line_ranges(json, &pretty, &[(0, 4)]).is_none());
        }
    }

    /// A hidden Content-Type still says what the body is.
    #[test]
    fn the_body_kind_is_read_before_headers_are_hidden() {
        let mut cache = ViewCache::new(MsgKey::Content(0, 0));
        let msg = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\na{b:c}";
        cache.lines(msg, true, &mut FrameWork::default());
        assert_eq!(cache.kind, crate::body_kind::BodyKind::Css);
    }

    /// Payload markers keep their colours, and the text around them the
    /// colours of its tokens.
    #[test]
    fn payload_markers_in_a_coloured_line() {
        let (red, blue) = (Color32::RED, Color32::BLUE);
        let line = "ab=c\u{a7}d\u{a7}e";
        let job = marker_line_job(
            line,
            &FontId::monospace(12.0),
            &[(0, 2, red), (2, 10, blue)],
        );
        assert_eq!(job.text, line);
        let pieces: Vec<_> = job
            .sections
            .iter()
            .map(|s| {
                (
                    &job.text[s.byte_range.start.0..s.byte_range.end.0],
                    s.format.color,
                    s.format.background != Color32::TRANSPARENT,
                )
            })
            .collect();
        let marker = c(theme::ORANGE_1);
        assert_eq!(
            pieces,
            [
                ("ab", red, false),
                ("=c", blue, false),
                ("\u{a7}", marker, true),
                ("d", theme::ink(), true),
                ("\u{a7}", marker, true),
                ("e", blue, false),
            ]
        );
    }

    /// #1398: a highlighted range gets the highlight background in the
    /// line's layout; the rest of the line does not.
    #[test]
    fn a_highlighted_range_is_painted_in_the_line_layout() {
        let font = FontId::monospace(12.0);
        let line = "user=bob&pass=x";
        let spans = line_spans(LineKind::Body, line);
        let job = line_job(line, &font, &spans, "", &Look::default(), &[(0, 8)]);
        let painted: Vec<(&str, bool)> = job
            .sections
            .iter()
            .map(|s| {
                (
                    &job.text[s.byte_range.start.0..s.byte_range.end.0],
                    s.format.background == mark_bg(),
                )
            })
            .collect();
        assert!(painted.contains(&("user=bob", true)), "{painted:?}");
        assert!(
            painted.iter().any(|(t, bg)| t.contains("pass") && !bg),
            "{painted:?}"
        );
    }

    /// Second review, finding 9: lines are built once per message and view,
    /// and a different message of the same length is not served stale.
    #[test]
    fn pane_lines_are_cached_per_message_and_view() {
        let mut st = PaneState::default();
        let a = b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}";
        let b = b"HTTP/1.1 200 OK\r\n\r\n{\"b\":1}";
        let first = cached_lines(&mut st, a, true);
        assert!(
            std::sync::Arc::ptr_eq(&first, &cached_lines(&mut st, a, true)),
            "same message: cached"
        );
        assert!(
            !std::sync::Arc::ptr_eq(&first, &cached_lines(&mut st, a, false)),
            "other view: rebuilt"
        );
        assert!(
            cached_lines(&mut st, b, true)
                .iter()
                .any(|(_, l)| l.contains("\"b\"")),
            "same length, other content"
        );
    }

    /// F-27 slice 1 (#1318): the Pretty view of a gRPC message decodes its
    /// protobuf messages; Raw keeps the wire bytes.
    #[test]
    fn grpc_messages_read_decoded_in_pretty() {
        let mut m = b"HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\n\r\n".to_vec();
        m.extend([0, 0, 0, 0, 7, 0x0a, 2, b'h', b'i', 0x10, 0x96, 0x01]);
        let pretty: Vec<String> = message_lines(&m, true)
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        assert_eq!(
            pretty[pretty.len() - 3..],
            ["# message 1 (7 bytes)", "1: \"hi\"", "2: 150"],
            "{pretty:?}"
        );
        let raw = message_lines(&m, false);
        assert!(!raw.iter().any(|(_, l)| l.starts_with("# message")));
        // With trailers (slice 1b) the body is chunked; Pretty dechunks it
        // and shows the call status.
        let mut c = b"HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n".to_vec();
        c.extend([0, 0, 0, 0, 2, 0x08, 0x07]);
        c.extend(b"\r\n0\r\ngrpc-status: 0\r\n\r\n");
        let pretty: Vec<String> = message_lines(&c, true)
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        assert_eq!(
            pretty[pretty.len() - 3..],
            ["# message 1 (2 bytes)", "1: 7", "# trailer grpc-status: 0"],
            "{pretty:?}"
        );
        // Not gRPC: the usual Pretty view.
        let json = message_lines(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\"a\":1}",
            true,
        );
        assert!(json.iter().any(|(_, l)| l == "  \"a\": 1"), "{json:?}");
    }

    #[test]
    fn lines_are_tagged_first_header_body() {
        let l = message_lines(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n{\"a\":1}", true);
        assert_eq!(l[0], (LineKind::First, "GET / HTTP/1.1".into()));
        assert_eq!(l[1], (LineKind::Header, "Host: a".into()));
        assert_eq!(l[2], (LineKind::Body, String::new()));
        // Pretty view indents JSON.
        assert_eq!(l[3].1, "{");
        assert!(l[4].1.contains("\"a\": 1"));
        let raw = message_lines(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n{\"a\":1}", false);
        assert_eq!(raw.last().unwrap().1, "{\"a\":1}");
    }

    #[test]
    fn hex_cells_set_and_append_bytes() {
        let mut t = String::from("GET /");
        assert!(set_hex_byte(&mut t, 0, "50"));
        assert_eq!(t, "PET /");
        assert!(
            set_hex_byte(&mut t, 5, "41"),
            "the cell after the last byte appends"
        );
        assert_eq!(t, "PET /A");
        assert!(!set_hex_byte(&mut t, 1, "zz"));
        assert!(!set_hex_byte(&mut t, 9, "41"), "no gaps");
        assert_eq!(t, "PET /A");
    }

    /// #2047: an editor that has its message's bytes shows and changes those,
    /// in the head as in the body, and nothing is looked up by the text.
    #[test]
    fn an_editor_with_the_bytes_of_its_message_works_on_them() {
        let message = b"GET /caf\xe9-2047 HTTP/1.1\r\nHost: h\r\n\r\n\x89PNG\xfe".to_vec();
        let mut text = String::from_utf8_lossy(&message).into_owned();
        let mut raw = Some(message.clone());
        assert_eq!(message_of(raw.as_deref(), &text), message);
        // The body's first byte, then one after the end.
        let body = message.len() - 5;
        assert!(set_byte(&mut raw, &mut text, body, 0xff));
        assert!(set_byte(&mut raw, &mut text, message.len(), 0x80));
        assert!(!set_byte(&mut raw, &mut text, message.len() + 2, 0));
        let mut want = message;
        want[body] = 0xff;
        want.push(0x80);
        assert_eq!(raw.as_ref(), Some(&want));
        assert_eq!(text, String::from_utf8_lossy(&want));
        assert_eq!(util::binary_body_of(text.as_bytes()), None);
    }

    /// AR-09: a byte that is not UTF-8, typed into the body in the Hex tab,
    /// is what the tab shows afterwards and what gets sent, although the
    /// editor text can only hold a lossy view of it.
    #[test]
    fn hex_edit_of_a_body_keeps_bytes_that_are_not_utf8() {
        let mut t = String::from("POST /hexedit HTTP/1.1\r\nHost: h\r\n\r\nAB");
        let body_at = t.len() - 2;
        assert!(set_hex_byte(&mut t, body_at, "ff"));
        assert!(t.ends_with("\u{fffd}B"), "the text is a lossy view: {t:?}");
        let raw = hex_bytes(&t);
        assert_eq!(&raw[body_at..], &[0xff, b'B']);
        assert_eq!(
            util::restore_binary_body(t.as_bytes()),
            raw,
            "sent as edited"
        );
        // A second edit works on the real bytes, not on the lossy text.
        assert!(set_hex_byte(&mut t, body_at + 1, "00"));
        assert_eq!(&hex_bytes(&t)[body_at..], &[0xff, 0x00]);
        // Back to text: the bytes are the text's again.
        assert!(set_hex_byte(&mut t, body_at, "41"));
        assert!(set_hex_byte(&mut t, body_at + 1, "42"));
        assert!(t.ends_with("\r\n\r\nAB"));
        assert_eq!(hex_bytes(&t), t.as_bytes());
    }

    #[test]
    fn preview_is_bounded_and_leaves_small_messages_alone() {
        let small = vec![b'a'; 1000];
        assert_eq!(preview_of(&small), (&small[..], false));
        let exact = vec![b'a'; PREVIEW_MAX_BYTES];
        assert!(!preview_of(&exact).1);
        let big = vec![b'a'; PREVIEW_MAX_BYTES + 1];
        let (p, clipped) = preview_of(&big);
        assert!(clipped && p.len() == PREVIEW_MAX_BYTES);
    }

    /// A very large stored response selected in History: every view and the
    /// Inspector work on the preview only (no whole-body copy, hash, pretty
    /// print or parse), so a frame stays fast and the pane's line cache stays
    /// small. Small bodies keep their full text.
    #[test]
    fn huge_response_selection_is_previewed_not_expanded() {
        let mut msg = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        let line = b"{\"k\":\"0123456789abcdef0123456789abcdef\"}\n";
        while msg.len() < 96 * 1024 * 1024 {
            msg.extend_from_slice(line);
        }
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
        let started = std::time::Instant::now();
        for view in 0..4 {
            let mut st = PaneState {
                view,
                ..Default::default()
            };
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    message_pane(ui, "huge", "Response", Some(&msg), &mut st, true, 500.0);
                });
            })
            .drop_without_applying_deltas();
            let held = st.cache.as_ref().map_or(0, ViewCache::line_bytes);
            assert!(held <= 3 << 20, "view {view} held {held} bytes of lines");
        }
        let mut insp = InspectorState::default();
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                inspector(ui, "huge_insp", Some(&req), Some(&msg), &mut insp);
            });
        })
        .drop_without_applying_deltas();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "huge selection took {:?}",
            started.elapsed()
        );
    }

    /// #1709: what the server's last connection agreed on is shown with the
    /// request attributes, and nothing is when the view gave none.
    #[test]
    fn the_inspector_shows_the_agreed_tls_protocol_and_suite() {
        let ctx = egui::Context::default();
        let painted = |tls: Option<&str>| {
            let mut insp = InspectorState {
                tls: tls.map(str::to_string),
                ..Default::default()
            };
            insp.open.insert(Section::Attributes.label().to_string());
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(600.0, 600.0),
                )),
                ..Default::default()
            };
            let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
            let out = ctx.run_ui(raw, |ui| {
                inspector(ui, "tls_insp", Some(req), None, &mut insp);
            });
            let has = |want: &str| {
                out.shapes
                    .iter()
                    .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == want))
            };
            let found = (has("Protocol"), has("TLS 1.0, AES256-SHA"));
            out.drop_without_applying_deltas();
            found
        };
        assert_eq!(painted(Some("TLS 1.0, AES256-SHA")), (true, true));
        assert_eq!(painted(None), (true, false));
    }

    /// UAT-06, headless: click into the Repeater-style editor, then Ctrl+V
    /// (egui-winit delivers the clipboard as one Paste event with CRLF
    /// already folded to LF). The text lands at the cursor, once, with CRLF
    /// line breaks restored for an HTTP message.
    #[test]
    fn paste_into_editable_pane_inserts_at_cursor_with_crlf() {
        let ctx = egui::Context::default();
        let mut text = String::new();
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let frame = |events: Vec<egui::Event>, text: &mut String, st: &mut PaneState| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut changed = false;
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    changed |= editable_pane(ui, "uat06", "Request", text, st, 560.0);
                });
            })
            .drop_without_applying_deltas();
            changed
        };
        let at = egui::pos2(300.0, 150.0);
        frame(vec![], &mut text, &mut st);
        frame(vec![egui::Event::PointerMoved(at)], &mut text, &mut st);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(vec![press(true)], &mut text, &mut st);
        frame(vec![press(false)], &mut text, &mut st);
        let changed = frame(
            vec![egui::Event::Paste("GET /a HTTP/1.1\nHost: x\n\n".into())],
            &mut text,
            &mut st,
        );
        assert!(changed, "the paste reached the editor");
        assert_eq!(text, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
        // A second paste goes where the cursor now is (the end), not twice.
        frame(vec![egui::Event::Paste("body".into())], &mut text, &mut st);
        assert_eq!(text, "GET /a HTTP/1.1\r\nHost: x\r\n\r\nbody");
    }

    /// #1876: a frame in which nothing changed does not search or colour the
    /// text again, and one in which something did shows it.
    #[test]
    fn a_steady_frame_of_an_editor_only_reads_its_text() {
        let ctx = egui::Context::default();
        let mut text = format!(
            "POST /a HTTP/1.1\r\nHost: x\r\n\r\n{}",
            "key=value&".repeat(50)
        );
        let mut st = PaneState {
            view: 1,
            search: "key".into(),
            ..Default::default()
        };
        let frame = |text: &mut String, st: &mut PaneState| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(800.0, 600.0),
                )),
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    editable_pane(ui, "i1876", "Request", text, st, 560.0);
                });
            })
            .drop_without_applying_deltas();
            (st.work.built > 0, st.work.searched > 0)
        };
        let matches = |st: &PaneState| st.edit.highlights.as_ref().map(|h| h.2);
        assert_eq!(frame(&mut text, &mut st), (true, true));
        assert_eq!(matches(&st), Some(50));
        assert_eq!(frame(&mut text, &mut st), (false, false), "nothing changed");
        st.search = "value".into();
        assert_eq!(frame(&mut text, &mut st), (true, true), "another search");
        assert_eq!(frame(&mut text, &mut st), (false, false));
        text.push_str("value\n");
        assert_eq!(frame(&mut text, &mut st), (true, true), "another text");
        assert_eq!((matches(&st), st.edit.lines), (Some(51), 5));
        assert!(!st.jwt.has_tokens());
        // The tabs follow the text too.
        text = format!(
            "GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxIn0", "c2ln"].join(".")
        );
        frame(&mut text, &mut st);
        assert!(st.jwt.has_tokens());
        assert_eq!(frame(&mut text, &mut st), (false, false));
        assert!(st.jwt.has_tokens());
    }

    /// E-06 headless: with "URL-encode as you type" on, a typed '&' lands
    /// as %26 and the next keystroke continues after it.
    #[test]
    fn url_encode_as_you_type_in_editable_pane() {
        let ctx = egui::Context::default();
        let mut text = String::from("GET /?a=1");
        let mut st = PaneState {
            view: 1,
            live_url_encode: true,
            ..Default::default()
        };
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let frame = |events: Vec<egui::Event>, text: &mut String, st: &mut PaneState| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    editable_pane(ui, "e06", "Request", text, st, 560.0);
                });
            })
            .drop_without_applying_deltas();
        };
        let at = egui::pos2(300.0, 150.0);
        frame(vec![], &mut text, &mut st);
        frame(vec![egui::Event::PointerMoved(at)], &mut text, &mut st);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(vec![press(true)], &mut text, &mut st);
        frame(vec![press(false)], &mut text, &mut st);
        frame(vec![egui::Event::Text("&".into())], &mut text, &mut st);
        assert_eq!(text, "GET /?a=1%26");
        frame(vec![egui::Event::Text("b".into())], &mut text, &mut st);
        assert_eq!(
            text, "GET /?a=1%26b",
            "the cursor sits after the encoded run"
        );
        st.live_url_encode = false;
        frame(vec![egui::Event::Text("=".into())], &mut text, &mut st);
        assert_eq!(text, "GET /?a=1%26b=");
    }

    #[test]
    fn image_bodies_are_recognised_and_decoded() {
        // A 3 x 2 PNG made here: red, green, blue / white, black, half-clear.
        let pixels: [u8; 24] = [
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255, 0, 0, 0, 255, 9, 9,
            9, 128,
        ];
        let mut png = Vec::new();
        image::ImageEncoder::write_image(
            image::codecs::png::PngEncoder::new(&mut png),
            &pixels,
            3,
            2,
            image::ExtendedColorType::Rgba8,
        )
        .unwrap();
        assert_eq!(image_kind(&png), Some("PNG"));
        assert_eq!(decode_image(&png), Some((3, 2, pixels.to_vec())));
        // As a response: the body is found after the head.
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".to_vec();
        response.extend_from_slice(&png);
        assert_eq!(body_of(&response), &png[..]);
        // Other formats by their magic bytes; text is not an image.
        assert_eq!(image_kind(&[0xff, 0xd8, 0xff, 0xe0]), Some("JPEG"));
        assert_eq!(image_kind(b"GIF89a..."), Some("GIF"));
        assert_eq!(image_kind(b"<html>"), None);
        // A truncated picture is recognised but not decodable.
        assert_eq!(image_kind(&png[..20]), Some("PNG"));
        assert_eq!(decode_image(&png[..20]), None);
    }

    #[test]
    fn render_drops_tags_and_scripts() {
        let r = render_text("<html><body><h1>Hi</h1><p>there</p></body></html>");
        assert!(
            r.contains("Hi") && r.contains("there") && !r.contains("<p>"),
            "{r}"
        );
    }

    /// Burp's convert-selection hotkeys: only the selection changes, and
    /// the new selection covers the result.
    #[test]
    fn convert_selection_hotkeys_replace_only_the_selection() {
        let mut t = "a=\u{e9}<b>&c".to_string();
        // Characters 3..8 are "<b>&c", after the two-byte e-acute.
        assert_eq!(
            transform_selection(&mut t, (3, 8), Transform::HtmlEncodeKey),
            Some((3, 18))
        );
        assert_eq!(t, "a=\u{e9}&lt;b&gt;&amp;c");
        assert_eq!(
            transform_selection(&mut t, (3, 18), Transform::HtmlDecode),
            Some((3, 8))
        );
        assert_eq!(t, "a=\u{e9}<b>&c");

        assert_eq!(
            transform_text(Transform::UrlEncodeKey, "a b&c=d").as_deref(),
            Some("a%20b%26c%3dd")
        );
        assert_eq!(
            transform_text(Transform::UrlDecode, "a%20b%26c").as_deref(),
            Some("a b&c")
        );
        assert_eq!(
            transform_text(Transform::Base64Encode, "hi there").as_deref(),
            Some("aGkgdGhlcmU=")
        );
        assert_eq!(
            transform_text(Transform::Base64Decode, "aGkgdGhlcmU=").as_deref(),
            Some("hi there")
        );
        // Not Base64, or bytes that are not text: left alone.
        assert_eq!(transform_text(Transform::Base64Decode, "***"), None);
        assert_eq!(transform_text(Transform::Base64Decode, "//4="), None);
        // Copy prettified: the selection alone, or the whole message.
        let msg = "POST / HTTP/1.1\r\nHost: h\r\n\r\n{\"a\":1}";
        let whole = prettified(msg, None);
        assert!(whole.starts_with("POST / HTTP/1.1\nHost: h\n"), "{whole}");
        assert!(whole.contains("\"a\": 1"), "{whole}");
        let body_at = msg.find('{').unwrap();
        let picked = prettified(msg, Some((body_at, msg.len())));
        assert!(
            picked.starts_with('{') && picked.contains("\"a\": 1"),
            "{picked}"
        );
        // Delete line: the line under the cursor goes, with its break.
        let mut lines = "one\r\ntwo\r\nthree".to_string();
        assert_eq!(delete_line(&mut lines, 6), 5);
        assert_eq!(lines, "one\r\nthree");
        assert_eq!(delete_line(&mut lines, 7), 5);
        assert_eq!(lines, "one\r\n");
        assert_eq!(delete_line(&mut lines, 0), 0);
        assert_eq!(lines, "");
        let mut same = "abc".to_string();
        assert_eq!(
            transform_selection(&mut same, (1, 1), Transform::UrlDecode),
            None
        );
        assert_eq!(same, "abc");
    }

    /// The Pretty view re-spaces JSON without re-ordering it: keys stay in
    /// the order the server sent, and values read as on the wire.
    #[test]
    fn pretty_json_keeps_key_order_and_the_original_values() {
        let body = r#"{"zeta":1.50,"alpha":{"b":[],"a":{}},"s":"a,b:{\"x\"}","list":[1,{"k":null}],"zeta":2}"#;
        let want = "{\n  \"zeta\": 1.50,\n  \"alpha\": {\n    \"b\": [],\n    \"a\": {}\n  },\n  \"s\": \"a,b:{\\\"x\\\"}\",\n  \"list\": [\n    1,\n    {\n      \"k\": null\n    }\n  ],\n  \"zeta\": 2\n}";
        assert_eq!(pretty_body(body), want);
        // Already spaced input gives the same layout.
        assert_eq!(pretty_body(want), want);
        // Not JSON: left alone.
        assert_eq!(pretty_body("{not json}"), "{not json}");
    }

    /// #1693 fixtures: a response of about `size` bytes whose body is JSON on
    /// many lines, JSON on one line, or HTML.
    fn sized_response(kind: &str, size: usize) -> Vec<u8> {
        let (ctype, open, item, close): (&str, &str, &dyn Fn(usize) -> String, &str) = match kind {
            "json-lines" => (
                "application/json",
                "[\n",
                &|i| {
                    format!(
                        "  {{\"id\": {i}, \"name\": \"item {i}\", \"tags\": [\"a\", \"b\"]}},\n"
                    )
                },
                "  {}\n]",
            ),
            "json-one-line" => (
                "application/json",
                "[",
                &|i| format!("{{\"id\":{i},\"name\":\"item {i}\",\"tags\":[\"a\",\"b\"]}},"),
                "{}]",
            ),
            _ => (
                "text/html",
                "<html><body>\n",
                &|i| {
                    format!(
                        "<div class=\"row\"><a href=\"/item/{i}\">item {i}</a> <span>text</span></div>\n"
                    )
                },
                "</body></html>",
            ),
        };
        let mut msg =
            format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n\r\n{open}").into_bytes();
        for i in 0.. {
            let next = item(i);
            if msg.len() + next.len() + close.len() > size {
                break;
            }
            msg.extend_from_slice(next.as_bytes());
        }
        msg.extend_from_slice(close.as_bytes());
        msg
    }

    /// One frame of a read-only pane, 900 x 600, with the pointer over it.
    /// Returns the texts painted.
    fn pane_frame(
        ctx: &egui::Context,
        msg: &[u8],
        st: &mut PaneState,
        frame: usize,
    ) -> Vec<String> {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events: vec![egui::Event::PointerMoved(egui::pos2(
                300.0 + (frame % 7) as f32 * 9.0,
                250.0 + (frame % 5) as f32 * 7.0,
            ))],
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                message_pane(ui, "i1693", "Response", Some(msg), st, true, 560.0);
            });
        });
        let texts = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    /// #2101, #2093: in a narrow pane the "Reflections" and "Compare" buttons
    /// are left out before they would sit on the last view tab, and the other
    /// toggles stay.
    #[test]
    fn the_buttons_of_a_response_are_never_on_a_tab() {
        // As large as the app draws them, in both densities.
        for density in [theme::Density::Compact, theme::Density::Comfortable] {
            let ctx = egui::Context::default();
            theme::install_fonts(&ctx, None);
            theme::apply_as(&ctx, theme::Palette::Light, density, 1.0);
            let mut st = PaneState::default();
            // How many widths have none, one and both of them.
            let mut seen = [0; 3];
            for width in 250..500 {
                let size = egui::vec2(width as f32, 400.0);
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                };
                let msg = b"HTTP/1.1 200 OK\r\n\r\nhi";
                let out = ctx.run_ui(raw, |ui| {
                    st.reflections
                        .offer(|| unreachable!("off"), || unreachable!("off"));
                    st.diff
                        .offer(|| unreachable!("off"), |_| unreachable!("off"));
                    message_pane(ui, "narrow", "Response", Some(msg), &mut st, true, 380.0);
                });
                let place = |text: &str| {
                    out.shapes.iter().find_map(|cs| match &cs.shape {
                        egui::epaint::Shape::Text(t) if t.galley.text() == text => {
                            Some(t.visual_bounding_rect())
                        }
                        _ => None,
                    })
                };
                let tab = place("Render").expect("the last tab");
                let icons = [theme::icon::FLIP_HORIZONTAL, theme::icon::GIT_DIFF];
                let buttons: Vec<_> = icons.into_iter().filter_map(place).collect();
                seen[buttons.len()] += 1;
                for button in buttons {
                    let frame = button.left() - ctx.global_style().spacing.button_padding.x;
                    let gap = frame - tab.right();
                    assert!(gap >= 8.0, "{width}: a gap of {gap}");
                }
                out.drop_without_applying_deltas();
            }
            assert!(seen.iter().all(|n| *n > 0), "{seen:?}");
        }
    }

    /// #1704: the gutter's line stays beside the numbered lines and does
    /// not run through the "Preview only" notice above them.
    #[test]
    fn the_gutter_line_does_not_cross_the_preview_notice() {
        let ctx = egui::Context::default();
        let mut msg = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        msg.extend(std::iter::repeat_n(*b"line of text\n", 120_000).flatten());
        assert!(preview_of(&msg).1, "the message is clipped");
        let mut st = PaneState::default();
        let mut notice = None;
        let mut lines: Vec<[egui::Pos2; 2]> = Vec::new();
        for frame in 0..3 {
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    message_pane(ui, "i1704", "Response", Some(&msg), &mut st, true, 560.0);
                });
            });
            if frame == 2 {
                for cs in &out.shapes {
                    match &cs.shape {
                        egui::epaint::Shape::Text(t)
                            if t.galley.text().starts_with("Preview only") =>
                        {
                            notice = Some(t.visual_bounding_rect());
                        }
                        egui::epaint::Shape::LineSegment { points, .. }
                            if (points[0].x - points[1].x).abs() < 0.5 =>
                        {
                            lines.push(*points);
                        }
                        _ => {}
                    }
                }
            }
            out.drop_without_applying_deltas();
        }
        let notice = notice.expect("the notice is painted");
        assert!(!lines.is_empty(), "the gutter line is painted");
        for [a, b] in lines {
            let crosses = a.x > notice.left()
                && a.x < notice.right()
                && a.y.min(b.y) < notice.bottom() - 1.0
                && a.y.max(b.y) > notice.top() + 1.0;
            assert!(!crosses, "a vertical line {a:?}-{b:?} crosses {notice:?}");
        }
    }

    /// #1693: the first frame of a 1 MiB message builds its lines and row
    /// positions; after that a frame where nothing changed does no work
    /// that grows with the message (nothing hashed, rebuilt, measured or
    /// searched) and lays out only the rows in view, in every view, wrapped
    /// or not, for many lines and for one very long line.
    #[test]
    fn a_steady_frame_costs_the_rows_in_view_not_the_message() {
        for kind in ["json-lines", "json-one-line", "html"] {
            let msg = sized_response(kind, 1 << 20);
            for view in 0..3 {
                for wrap in [false, true] {
                    let ctx = egui::Context::default();
                    let mut st = PaneState {
                        view,
                        wrap,
                        search: "item 3".into(),
                        ..Default::default()
                    };
                    let what = format!("{kind} view {view} wrap {wrap}");
                    // A stored body: known by its place, as History passes it.
                    st.stable = Some((0x1000, msg.len()));
                    pane_frame(&ctx, &msg, &mut st, 0);
                    let first = st.work;
                    assert_eq!(first.hashed, 0, "{what}: {first:?}");
                    assert!(first.per_message() >= msg.len(), "{what}: {first:?}");
                    for frame in 1..6 {
                        st.stable = Some((0x1000, msg.len()));
                        pane_frame(&ctx, &msg, &mut st, frame);
                        let w = st.work;
                        assert_eq!(w.per_message(), 0, "{what} frame {frame}: {w:?}");
                        // 560 px of rows about 15 px high, at most two
                        // pieces of a long line each.
                        assert!(w.jobs > 0 && w.jobs <= 90, "{what} frame {frame}: {w:?}");
                        assert!(w.job_bytes <= 16 * 1024, "{what} frame {frame}: {w:?}");
                    }
                    // Without an identity the bytes are fingerprinted to see
                    // that the message is the same one, and nothing more.
                    // (The first such frame starts a new cache: the key
                    // differs from the stored one.)
                    pane_frame(&ctx, &msg, &mut st, 6);
                    pane_frame(&ctx, &msg, &mut st, 7);
                    let w = st.work;
                    assert_eq!(w.hashed, msg.len(), "{what}: {w:?}");
                    assert_eq!(w.per_message(), msg.len(), "{what}: {w:?}");
                    // A new search is counted once, then costs nothing.
                    st.stable = Some((0x2000, msg.len()));
                    pane_frame(&ctx, &msg, &mut st, 8);
                    st.search = "item 4".into();
                    st.stable = Some((0x2000, msg.len()));
                    pane_frame(&ctx, &msg, &mut st, 9);
                    let w = st.work;
                    assert!(w.searched > 0 && w.built == 0, "{what}: {w:?}");
                    st.stable = Some((0x2000, msg.len()));
                    pane_frame(&ctx, &msg, &mut st, 10);
                    assert_eq!(st.work.per_message(), 0, "{what}: {:?}", st.work);
                }
            }
        }
    }

    /// #1693: only the rows in view are painted, with their line numbers;
    /// a search match far down is reached with the search buttons (the old
    /// pane stopped at 4000 lines), and painting it is still bounded.
    #[test]
    fn rows_out_of_view_are_not_painted_and_a_far_match_is_reached() {
        let msg = sized_response("json-lines", 1 << 20);
        let lines = message_lines(&msg, false);
        assert!(lines.len() > 10_000, "{}", lines.len());
        let last_item = lines.len() - 7;
        let needle = format!("\"item {last_item}\"");
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let top = pane_frame(&ctx, &msg, &mut st, 0);
        assert!(top.iter().any(|t| t == "HTTP/1.1 200 OK"), "{top:?}");
        assert!(top.iter().any(|t| t == "1"), "line number 1: {top:?}");
        assert!(!top.iter().any(|t| t.contains(&needle)));
        assert!(top.len() < 200, "{} texts painted", top.len());
        st.search = format!("item {last_item}\"");
        st.jump = true;
        pane_frame(&ctx, &msg, &mut st, 1);
        assert!(!st.jump, "the jump was taken");
        // The scroll is animated over a few frames.
        let mut far = Vec::new();
        for frame in 2..60 {
            far = pane_frame(&ctx, &msg, &mut st, frame);
            assert!(st.work.jobs <= 90, "frame {frame}: {:?}", st.work);
            if far.iter().any(|t| t.contains(&needle)) {
                break;
            }
        }
        assert!(far.iter().any(|t| t.contains(&needle)), "{far:?}");
        assert!(!far.iter().any(|t| t == "HTTP/1.1 200 OK"));
        assert!(far.len() < 200, "{} texts painted", far.len());
        // The "N highlights" count is the whole message's.
        assert!(far.iter().any(|t| t == "1 highlight"), "{far:?}");
    }

    /// #1693: the caches belong to one message. Another message replaces
    /// them, no message drops them, and what is held is bounded by the
    /// message shown.
    #[test]
    fn the_caches_follow_the_selection_and_are_dropped_with_it() {
        let big = sized_response("json-one-line", 1 << 20);
        let small = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello".to_vec();
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 0,
            wrap: true,
            search: "item".into(),
            ..Default::default()
        };
        pane_frame(&ctx, &big, &mut st, 0);
        let held = st.cache.as_ref().unwrap();
        let rows = held.rows.as_ref().unwrap();
        // A few integers per row and line, not a layout per line.
        assert!(held.line_bytes() <= 4 << 20, "{}", held.line_bytes());
        assert!(rows.seg_byte.len() <= big.len(), "{}", rows.seg_byte.len());
        let lines = held.lines.as_ref().unwrap().1.clone();
        assert_eq!(std::sync::Arc::strong_count(&lines), 2);
        pane_frame(&ctx, &small, &mut st, 1);
        assert_eq!(
            std::sync::Arc::strong_count(&lines),
            1,
            "the big message's lines are no longer held"
        );
        assert!(st.cache.as_ref().unwrap().line_bytes() < 100);
        // No selection: nothing is kept.
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                message_pane(ui, "i1693", "Response", None, &mut st, true, 560.0);
            });
        })
        .drop_without_applying_deltas();
        assert!(st.cache.is_none());
    }

    fn row_params(wrap_w: Option<f32>, show_np: bool) -> RowParams {
        RowParams {
            wrap_w,
            show_np,
            advance: 8.0,
            scale: 1.0,
        }
    }

    /// #1693: rows and pieces. A wrapped line breaks where the width runs
    /// out; an unwrapped long line is cut into pieces placed side by side;
    /// every cut is on a character boundary; the quick path for plain
    /// ASCII and the per-character path agree.
    #[test]
    fn lines_are_placed_in_rows_and_long_lines_in_pieces() {
        let long = "x".repeat(1300);
        let uni = "\u{00e9}\u{4e16}a".repeat(500);
        let lines = vec![
            (LineKind::First, "HTTP/1.1 200 OK".to_string()),
            (LineKind::Body, String::new()),
            (LineKind::Body, long.clone()),
            (LineKind::Body, uni.clone()),
        ];
        let mut cell = |_: char| 8.0f32;
        // Wrapped at 10 cells.
        let quick = build_rows(&lines, row_params(Some(80.0), false), Some(8.0), &mut cell);
        let slow = build_rows(&lines, row_params(Some(80.0), false), None, &mut cell);
        assert_eq!(quick.line_seg, slow.line_seg);
        assert_eq!(quick.seg_byte, slow.seg_byte);
        assert_eq!(quick.line_seg, [0, 2, 3, 133, 283]);
        assert_eq!(quick.rows(), 283);
        assert_eq!(&quick.seg_byte[..3], [0, 10, 0]);
        assert_eq!(quick.seg_bytes(0, 1, 15), (10, 15));
        assert_eq!(quick.line_of_seg(132), 2);
        assert_eq!(quick.line_of_seg(133), 3);
        assert_eq!(quick.seg_at(2, 25), 3 + 2);
        assert!(quick.seg_x.is_empty() && quick.width <= 80.0);
        for seg in quick.segs(3) {
            let (a, b) = quick.seg_bytes(3, seg, uni.len());
            assert!(uni.is_char_boundary(a) && uni.is_char_boundary(b));
            assert_eq!(uni[a..b].chars().count(), 10);
        }
        // Not wrapped: one row per line, long lines in pieces.
        let quick = build_rows(&lines, row_params(None, false), Some(8.0), &mut cell);
        let slow = build_rows(&lines, row_params(None, false), None, &mut cell);
        assert_eq!(quick.seg_byte, slow.seg_byte);
        assert_eq!(quick.seg_x, slow.seg_x);
        assert_eq!(quick.rows(), 4);
        assert_eq!(quick.segs(2), 2..5);
        assert_eq!(&quick.seg_byte[2..5], [0, 512, 1024]);
        assert_eq!(&quick.seg_x[2..5], [0.0, 4096.0, 8192.0]);
        assert_eq!(quick.width, 1500.0 * 8.0);
        for seg in quick.segs(3) {
            let (a, b) = quick.seg_bytes(3, seg, uni.len());
            assert!(uni.is_char_boundary(a) && uni.is_char_boundary(b));
        }
        // The "\n" toggle's suffix is part of the line it ends.
        let np = build_rows(&lines, row_params(Some(80.0), true), Some(8.0), &mut cell);
        assert_eq!(
            np.segs(1),
            2..3,
            "an empty line shows the suffix on one row"
        );
        assert_eq!(np.segs(0).len(), 2, "15 + 4 characters at 10 a row");
        assert_eq!(shown_slice("abc", NP_SUFFIX, 1, 5), "bc\\r");
        assert_eq!(shown_slice("abc", NP_SUFFIX, 4, 7), "r\\n");
        assert_eq!(shown_slice("abc", NP_SUFFIX, 0, 2), "ab");
    }

    #[test]
    fn a_pane_reads_its_search_text_anew_when_it_changes() {
        let mut st = PaneState::default();
        (st.search, st.regex, st.case_sensitive) = ("a.c".into(), true, false);
        let found = |st: &PaneState| match_ranges_cs("abc A.C", &st.search, &st.look()).len();
        assert_eq!(found(&st), 2);
        st.case_sensitive = true;
        assert_eq!(found(&st), 1);
        st.search = "[A-Z]".into();
        assert_eq!(found(&st), 2);
        st.regex = false;
        assert_eq!(found(&st), 0);
    }

    #[test]
    fn a_pane_finds_an_expression_in_a_line() {
        let line = "id=12; ID=345";
        assert_eq!(
            match_ranges_cs(line, r"id=\d+", &Look::new(r"id=\d+", false, true)),
            [(0, 5), (7, 13)]
        );
        assert_eq!(
            match_ranges_cs(line, r"id=\d+", &Look::new(r"id=\d+", true, true)),
            [(0, 5)]
        );
        // Neither what is not valid nor what has no length is a match.
        assert!(match_ranges_cs(line, "(", &Look::new("(", false, true)).is_empty());
        assert!(match_ranges_cs(line, "x*", &Look::new("x*", false, true)).is_empty());
        assert!(match_ranges_cs(line, r"id=\d+", &Look::default()).is_empty());
    }

    /// #1693: the matches painted in a piece of a long line are the ones a
    /// search of the whole line finds there.
    #[test]
    fn a_piece_of_a_long_line_shows_the_matches_inside_it() {
        let line = "ab-\u{00e9}needle-".repeat(1000);
        let whole = match_ranges_cs(&line, "NEEDLE", &Look::default());
        assert_eq!(whole.len(), 1000);
        for (a, b) in [
            (0, 512),
            (509, 1031),
            (4096, 4611),
            (line.len() - 40, line.len()),
        ] {
            let (mut a, mut b) = (a, b);
            while !line.is_char_boundary(a) {
                a += 1;
            }
            while !line.is_char_boundary(b) {
                b += 1;
            }
            assert_eq!(
                window_hits(&line, "", (a, b), "NEEDLE", &Look::default()),
                clip_ranges(&whole, a, b),
                "{a}..{b}"
            );
        }
        // The suffix of the "\n" toggle can be found too.
        assert_eq!(
            window_hits(
                "abc",
                NP_SUFFIX,
                (0, 7),
                "c\\r",
                &Look::new("c\\r", true, false)
            ),
            [(2, 5)]
        );
    }

    /// #1693: the Hex view's rows are the lines `util::hex_view` writes.
    #[test]
    fn hex_rows_match_the_hex_dump() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let dump = util::hex_view(&bytes, 65536);
        let rows: Vec<String> = bytes
            .chunks(16)
            .enumerate()
            .map(|(i, c)| hex_row(i * 16, c, 4))
            .collect();
        assert_eq!(dump.lines().collect::<Vec<_>>(), rows);
        assert!(hex_row(0x10000, b"ab", 6).starts_with("010000  61 62 "));
        // Every row has the width the view allocates.
        assert!(
            rows.iter()
                .all(|r| r.len() == 4 + 2 + 48 + 2 + 16 + 1 || r.len() == 4 + 2 + 48 + 2 + 8 + 1)
        );
    }

    /// #1693: the Hex view shows the whole preview (it stopped at 64 KiB),
    /// keeps its rows selectable labels, and counts the matches.
    #[test]
    fn the_hex_view_paints_rows_in_view_and_counts_matches() {
        let mut msg = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        msg.resize(200_000, b'z');
        msg.extend_from_slice(b"needle");
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 2,
            search: "6e 65 65 64".into(),
            ..Default::default()
        };
        let texts = pane_frame(&ctx, &msg, &mut st, 0);
        assert!(
            texts.iter().any(|t| t.starts_with("000000  48 54 54 50")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("1 highlight")), "{texts:?}");
        assert!(st.work.jobs <= 60, "{:?}", st.work);
    }

    /// #1693: a piece of an unwrapped long line is drawn where the pieces
    /// before it end: the placing agrees with egui's own layout.
    #[test]
    fn pieces_are_placed_where_the_layout_puts_them() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| {
            let font = FontId::monospace(theme::mono_size());
            let (advance, scale) = mono_metrics(ui, &font);
            let ascii: String = (0..2000).map(|i| (b' ' + (i % 95) as u8) as char).collect();
            let mixed = "h\u{00e9}llo w\u{00f6}rld \u{4e16}\u{754c} ".repeat(150);
            for text in [ascii, mixed] {
                let lines: Lines = std::sync::Arc::new(vec![(LineKind::Body, text.clone())]);
                let mut cache = ViewCache::new(MsgKey::Content(0, 0));
                let params = RowParams {
                    wrap_w: None,
                    show_np: false,
                    advance,
                    scale,
                };
                let rows = cache.rows(&lines, params, ui.ctx(), &font, &mut FrameWork::default());
                assert!(rows.segs(0).len() >= 3);
                for seg in rows.segs(0) {
                    let at = rows.seg_byte[seg] as usize;
                    let real = ui
                        .painter()
                        .layout_no_wrap(text[..at].to_string(), font.clone(), Color32::WHITE)
                        .size()
                        .x;
                    assert!(
                        (rows.seg_x[seg] - real).abs() <= 1.0,
                        "piece {seg}: placed at {}, laid out at {real}",
                        rows.seg_x[seg]
                    );
                }
            }
        })
        .drop_without_applying_deltas();
    }

    /// One frame of the pane with `events`: the texts painted with their
    /// rectangles, and the texts copied to the clipboard.
    fn pane_frame_with(
        ctx: &egui::Context,
        msg: &[u8],
        st: &mut PaneState,
        events: Vec<egui::Event>,
    ) -> (Vec<(String, egui::Rect)>, Vec<String>) {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                message_pane(ui, "i1693", "Response", Some(msg), st, true, 560.0);
            });
        });
        let texts = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some((
                    t.galley.text().to_string(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()),
                )),
                _ => None,
            })
            .collect();
        let copied = out
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        (texts, copied)
    }

    /// #1693: rows keep their place. Wrapped rows of one long line stack
    /// without overlap and stay inside the pane, the line number left of
    /// them; unwrapped, only the piece of the line in view is painted.
    #[test]
    fn rows_stack_and_only_the_piece_in_view_is_painted() {
        let msg = sized_response("json-one-line", 1 << 20);
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 1,
            wrap: true,
            ..Default::default()
        };
        let body = |texts: &[(String, egui::Rect)]| -> Vec<(String, egui::Rect)> {
            texts
                .iter()
                .filter(|(t, _)| t.contains("\"id\":"))
                .cloned()
                .collect()
        };
        let (texts, _) = pane_frame_with(&ctx, &msg, &mut st, Vec::new());
        let rows = body(&texts);
        assert!(rows.len() > 10, "{}", rows.len());
        let number = texts.iter().find(|(t, _)| t == "4").expect("line number 4");
        for pair in rows.windows(2) {
            let ((_, a), (_, b)) = (&pair[0], &pair[1]);
            assert!(b.top() >= a.bottom() - 0.5, "rows overlap: {a:?} {b:?}");
            assert_eq!(a.left(), b.left());
            assert!(a.right() <= 900.0, "a wrapped row leaves the pane: {a:?}");
            assert!(number.1.right() < a.left());
        }
        // The rows together are the line, in order.
        let joined: String = rows.iter().map(|(t, _)| t.as_str()).collect();
        assert!(String::from_utf8_lossy(&msg).contains(&joined));
        assert!(joined.starts_with("[{\"id\":0,"), "{joined}");

        st.wrap = false;
        let (texts, _) = pane_frame_with(&ctx, &msg, &mut st, Vec::new());
        let pieces = body(&texts);
        // One piece fills the pane; the megabyte after it is not laid out.
        assert_eq!(pieces.len(), 1, "the pieces in view: {pieces:?}");
        let (first, a) = &pieces[0];
        assert_eq!(first.chars().count(), PIECE_CHARS);
        assert!(first.starts_with("[{\"id\":0,"), "{first}");
        assert!(number.1.right() < a.left());
        assert!(st.work.job_bytes < 2 * PIECE_CHARS, "{:?}", st.work);
    }

    /// #1693: the Hex view's rows stay selectable labels, as the one big
    /// label was: a drag over a row selects its text and Copy copies it.
    #[test]
    fn hex_rows_can_be_selected_and_copied() {
        let msg = b"HTTP/1.1 200 OK\r\n\r\nhello hex rows".to_vec();
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 2,
            ..Default::default()
        };
        let (texts, _) = pane_frame_with(&ctx, &msg, &mut st, Vec::new());
        let (row, rect) = texts
            .iter()
            .find(|(t, _)| t.starts_with("0010  "))
            .expect("the second hex row")
            .clone();
        let (from, to) = (rect.left_center(), rect.right_center());
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for events in [
            vec![egui::Event::PointerMoved(from)],
            vec![button(from, true)],
            vec![egui::Event::PointerMoved(to)],
            vec![button(to, false)],
            Vec::new(),
        ] {
            pane_frame_with(&ctx, &msg, &mut st, events);
        }
        let (_, copied) = pane_frame_with(&ctx, &msg, &mut st, vec![egui::Event::Copy]);
        assert_eq!(copied, [row]);
    }

    /// The work of the last frame, for the timing report.
    fn work_note(st: &PaneState) -> String {
        let w = st.work;
        format!(
            "{} bytes hashed, {} walked otherwise, {} jobs of {} bytes",
            w.hashed,
            w.per_message() - w.hashed,
            w.jobs,
            w.job_bytes
        )
    }

    /// #1693, for the report only: UI build time per frame of the read-only
    /// pane with a 1 MiB response, per body shape and view. Run with
    /// `cargo test -p webprobe --bin webprobe i1693_frame_times -- --ignored --nocapture`.
    #[test]
    #[ignore = "prints timings; not an assertion"]
    fn i1693_frame_times() {
        for kind in ["json-lines", "json-one-line", "html"] {
            let msg = sized_response(kind, 1 << 20);
            for (view, name) in [(0, "Pretty"), (1, "Raw"), (2, "Hex")] {
                // Not stored: the pane fingerprints the bytes on every frame.
                // Stored: History's panes, which know the body by its place.
                for (wrap, stored) in [(false, false), (true, false), (false, true)] {
                    let ctx = egui::Context::default();
                    let mut st = PaneState {
                        view,
                        wrap,
                        ..Default::default()
                    };
                    let id = stored.then_some((0x1000, msg.len()));
                    st.stable = id;
                    let t0 = std::time::Instant::now();
                    pane_frame(&ctx, &msg, &mut st, 0);
                    let first = t0.elapsed();
                    let mut times = Vec::new();
                    for frame in 1..=12 {
                        st.stable = id;
                        let t = std::time::Instant::now();
                        pane_frame(&ctx, &msg, &mut st, frame);
                        times.push(t.elapsed().as_secs_f64() * 1000.0);
                    }
                    times.sort_by(f64::total_cmp);
                    println!(
                        "i1693 {kind:14} {name:6} wrap={wrap:5} stored={stored:5} first {:9.2} ms, later median {:8.3} ms, worst {:8.3} ms; last frame: {}",
                        first.as_secs_f64() * 1000.0,
                        times[times.len() / 2],
                        times[times.len() - 1],
                        work_note(&st),
                    );
                }
            }
        }
    }

    /// Resident memory of this process, in MiB (Linux; 0 elsewhere).
    fn rss_mib() -> f64 {
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<f64>().ok())
            .map_or(0.0, |pages| pages * 4096.0 / (1024.0 * 1024.0))
    }

    /// #1693, for the report only: resident memory as one pane shows large
    /// messages one after another and then a small one. Run alone, with
    /// `cargo test -p webprobe --bin webprobe i1693_memory -- --ignored --nocapture`.
    #[test]
    #[ignore = "prints memory use; not an assertion"]
    fn i1693_memory() {
        let ctx = egui::Context::default();
        let mut st = PaneState::default();
        let small = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello".to_vec();
        for frame in 0..5 {
            pane_frame(&ctx, &small, &mut st, frame);
        }
        println!("i1693 rss {:7.1} MiB at start (1 KB response)", rss_mib());
        for (kind, view, name) in [
            ("json-lines", 0, "Pretty"),
            ("json-lines", 1, "Raw"),
            ("json-lines", 2, "Hex"),
            ("html", 0, "Pretty"),
            ("json-one-line", 0, "Pretty"),
            ("json-one-line", 1, "Raw"),
        ] {
            let msg = sized_response(kind, 1 << 20);
            st.view = view;
            for frame in 0..5 {
                pane_frame(&ctx, &msg, &mut st, frame);
            }
            drop(msg);
            println!("i1693 rss {:7.1} MiB after {kind} {name}", rss_mib());
        }
        st.view = 0;
        for frame in 0..5 {
            pane_frame(&ctx, &small, &mut st, frame);
        }
        println!(
            "i1693 rss {:7.1} MiB after the 1 KB response again",
            rss_mib()
        );
    }

    /// Text in the Raw view can be selected and copied: a drag across two
    /// lines, a double-click on a word, Ctrl+A.
    #[test]
    fn raw_text_can_be_selected_and_copied() {
        let msg = b"HTTP/1.1 200 OK\r\nX-Token: abc_123 tail\r\n\r\nbody".to_vec();
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 1,
            wrap: false,
            show_np: false,
            ..Default::default()
        };
        let (texts, _) = pane_frame_with(&ctx, &msg, &mut st, Vec::new());
        let rect_of = |needle: &str| {
            texts
                .iter()
                .find(|(t, _)| t == needle)
                .unwrap_or_else(|| panic!("{needle} is painted: {texts:?}"))
                .1
        };
        let (first, second) = (rect_of("HTTP/1.1 200 OK"), rect_of("X-Token: abc_123 tail"));
        let cell = first.width() / 15.0;
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        // From before "200" on line 1 to after "X-Token" on line 2.
        let from = egui::pos2(first.left() + cell * 9.0, first.center().y);
        let to = egui::pos2(second.left() + cell * 7.0, second.center().y);
        for events in [
            vec![egui::Event::PointerMoved(from)],
            vec![button(from, true)],
            vec![egui::Event::PointerMoved(to)],
            vec![button(to, false)],
            Vec::new(),
        ] {
            pane_frame_with(&ctx, &msg, &mut st, events);
        }
        let (_, copied) = pane_frame_with(&ctx, &msg, &mut st, vec![egui::Event::Copy]);
        assert_eq!(copied, ["200 OK\r\nX-Token"]);

        // Ctrl+A, then copy: the whole message.
        let all = egui::Event::Key {
            key: egui::Key::A,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        let raw = |events: Vec<egui::Event>| events;
        pane_frame_with(&ctx, &msg, &mut st, raw(vec![all]));
        let (_, copied) = pane_frame_with(&ctx, &msg, &mut st, vec![egui::Event::Copy]);
        assert_eq!(copied, [String::from_utf8(msg.clone()).unwrap()]);
    }

    #[test]
    fn words_and_selected_text() {
        assert_eq!(word_at("X-Token: abc_123 tail", 11), (9, 16));
        assert_eq!(word_at("X-Token: abc_123 tail", 7), (7, 8));
        assert_eq!(word_at("", 0), (0, 0));
        assert_eq!(word_at("h\u{e9}llo x", 2), (0, 6));
        let lines = vec![
            (LineKind::First, "GET / HTTP/1.1".to_string()),
            (LineKind::Header, "Host: a".to_string()),
        ];
        let p = |line, byte| TextPos { line, byte };
        assert_eq!(
            selected_text(&lines, p(0, 4), p(1, 4), true),
            "/ HTTP/1.1\r\nHost"
        );
        assert_eq!(
            selected_text(&lines, p(0, 4), p(1, 4), false),
            "/ HTTP/1.1\nHost"
        );
        assert_eq!(selected_text(&lines, p(1, 0), p(1, 99), true), "Host: a");
        assert_eq!(
            ordered(Some((true, p(1, 2), p(0, 3))), true),
            Some((p(0, 3), p(1, 2)))
        );
        assert_eq!(ordered(Some((true, p(1, 2), p(1, 2))), true), None);
        assert_eq!(ordered(Some((false, p(0, 0), p(1, 2))), true), None);
    }
}
