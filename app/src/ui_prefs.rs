//! User interface customizations, a user setting like hotkeys and the tab
//! order, kept in `~/.config/webprobe/ui.json`: the accent colour, colour
//! overrides on top of the palette, the message editor's font size, which
//! tool tabs and status bar items show, table striping, corner style and
//! the tab WebProbe opens on. The colours and corner style also travel as a
//! theme file (Settings > Appearance > Export theme / Import theme).
//!
//! The values live in one process-wide slot read by `theme` every frame, so
//! no field is added to `App` (ADR 0002).

use serde::{Deserialize, Serialize};

/// An sRGB colour as `#RRGGBB` in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    pub fn hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.0[0], self.0[1], self.0[2])
    }

    pub fn parse(s: &str) -> Option<Rgb> {
        let s = s.trim().trim_start_matches('#');
        if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let byte = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).ok();
        Some(Rgb([byte(0)?, byte(2)?, byte(4)?]))
    }

    pub fn color(self) -> egui::Color32 {
        egui::Color32::from_rgb(self.0[0], self.0[1], self.0[2])
    }

    pub fn from_color(c: egui::Color32) -> Rgb {
        Rgb([c.r(), c.g(), c.b()])
    }
}

impl Serialize for Rgb {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.hex())
    }
}

impl<'de> Deserialize<'de> for Rgb {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Rgb::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("not a #RRGGBB colour: {s}")))
    }
}

/// Colours that replace the palette's own. `None` keeps the palette's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Colors {
    /// Panels, editors and window chrome.
    pub background: Option<Rgb>,
    /// Body and editor text.
    pub text: Option<Rgb>,
    /// Rules, borders and widget outlines.
    pub border: Option<Rgb>,
    /// Selected rows and selected text.
    pub selection: Option<Rgb>,
    /// Table header rows.
    pub header: Option<Rgb>,
    /// Links.
    pub link: Option<Rgb>,
    /// Text inside a selection.
    pub selected_text: Option<Rgb>,
    /// The row under the pointer in tables.
    pub row_hover: Option<Rgb>,
    /// The shade of alternate table rows.
    pub zebra: Option<Rgb>,
    /// Message editor and text field background.
    pub editor_background: Option<Rgb>,
    /// Hints and captions, the dimmest text.
    pub hint_text: Option<Rgb>,
    /// Secondary labels and section headings.
    pub secondary_text: Option<Rgb>,
    /// The menu bar and the status bar.
    pub bars: Option<Rgb>,
    /// Success messages and "OK" states.
    pub success: Option<Rgb>,
    /// Warnings ("held", "not listening", notes).
    pub warning: Option<Rgb>,
    /// Errors.
    pub error: Option<Rgb>,
    /// Floating windows, menus and pop-ups.
    pub window_background: Option<Rgb>,
    /// Buttons, check boxes and other controls at rest.
    pub button: Option<Rgb>,
    /// A control under the pointer.
    pub button_hover: Option<Rgb>,
    /// The text cursor.
    pub text_cursor: Option<Rgb>,
    /// Line numbers in the message editors.
    pub line_numbers: Option<Rgb>,
    /// The rule between the line numbers and the text.
    pub gutter_border: Option<Rgb>,
    /// Search matches in the message editors.
    pub search_highlight: Option<Rgb>,
    /// A tab under the pointer, in the tool row and sub-tab strips.
    pub tab_hover: Option<Rgb>,
}

/// Issue severity colours. `None` keeps Burp's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeverityColors {
    pub high: Option<Rgb>,
    pub medium: Option<Rgb>,
    pub low: Option<Rgb>,
    pub info: Option<Rgb>,
}

/// Message editor syntax colours. `None` keeps the palette's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyntaxColors {
    /// The request or status line.
    pub first_line: Option<Rgb>,
    pub header_name: Option<Rgb>,
    pub header_value: Option<Rgb>,
    pub param_name: Option<Rgb>,
    pub param_value: Option<Rgb>,
    /// Quoted strings in bodies.
    pub literal_string: Option<Rgb>,
    /// Tags in XML and HTML, selectors in styles.
    pub tag_name: Option<Rgb>,
    /// Words of a body's language.
    pub keyword: Option<Rgb>,
    pub comment: Option<Rgb>,
}

/// Shape, spacing and motion.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Feel {
    /// Widget corner radius in pixels (ignored with square corners).
    pub corner_radius: u8,
    /// Multiplies every border and outline width.
    pub border_width: f32,
    /// Drop shadows under windows and menus.
    pub shadows: bool,
    /// Multiplies the gaps between widgets and the padding inside buttons.
    pub spacing: f32,
    /// Scroll bar width in pixels; `None` keeps the palette's.
    pub scrollbar_width: Option<f32>,
    /// Scroll bars that float over the content instead of taking a gutter.
    pub floating_scrollbars: bool,
    /// Animated expand, collapse and fades.
    pub animations: bool,
    /// Seconds the pointer rests before a tooltip shows.
    pub tooltip_delay: f32,
    /// A blinking text cursor.
    pub cursor_blink: bool,
    /// Text cursor width in pixels.
    pub cursor_width: f32,
    /// A pointing-hand mouse pointer over buttons and links.
    pub hand_cursor: bool,
    /// Frames around buttons; off draws them as plain text until hovered.
    pub button_frames: bool,
    /// Indentation of nested items (trees, collapsing sections), in pixels.
    pub indent: f32,
    /// Animated scrolling for the mouse wheel and jumps.
    pub smooth_scrolling: bool,
    /// How far from a panel edge or splitter a drag resizes it, in pixels.
    pub splitter_grab: f32,
    /// How many pixels a control grows under the pointer.
    pub hover_grow: f32,
    /// Sliders filled from the start to the handle.
    pub slider_fill: bool,
    /// Check box and radio button size, in pixels.
    pub checkbox_size: f32,
}

impl Default for Feel {
    fn default() -> Self {
        Feel {
            corner_radius: 2,
            border_width: 1.0,
            shadows: true,
            spacing: 1.0,
            scrollbar_width: None,
            floating_scrollbars: false,
            animations: true,
            tooltip_delay: 0.5,
            cursor_blink: true,
            cursor_width: 2.0,
            hand_cursor: false,
            button_frames: true,
            indent: 18.0,
            smooth_scrolling: true,
            splitter_grab: 5.0,
            hover_grow: 1.0,
            slider_fill: false,
            checkbox_size: 14.0,
        }
    }
}

/// Interface font sizes, each a multiple of the size the font-size setting
/// gives.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fonts {
    pub heading_scale: f32,
    pub small_scale: f32,
    pub button_scale: f32,
}

impl Default for Fonts {
    fn default() -> Self {
        Fonts {
            heading_scale: 1.0,
            small_scale: 1.0,
            button_scale: 1.0,
        }
    }
}

/// How the tool tabs show, as Burp has it since 2026.12.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabStyle {
    TextAndIcon,
    Icon,
    /// A column at the left of the window. A new installation has it; one
    /// from before this setting keeps its row of names.
    Vertical,
    /// Also what an unknown name reads as.
    #[default]
    #[serde(other)]
    Text,
}

impl TabStyle {
    pub const ALL: [TabStyle; 4] = [
        TabStyle::Text,
        TabStyle::TextAndIcon,
        TabStyle::Icon,
        TabStyle::Vertical,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TabStyle::Text => "Text",
            TabStyle::TextAndIcon => "Text and icons",
            TabStyle::Icon => "Icons",
            TabStyle::Vertical => "Vertical",
        }
    }
}

/// The look of the tool tabs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolTabs {
    pub style: TabStyle,
    /// Only the icons in the column of vertical tabs.
    pub collapsed: bool,
    /// Label size in pixels.
    pub font_size: f32,
    /// Space left and right of each label, in pixels.
    pub padding: f32,
    /// Height of the tab row, in pixels.
    pub row_height: f32,
    /// Shade a tab under the pointer.
    pub hover_highlight: bool,
    /// Draw the selected tab's underline along its top edge.
    pub underline_top: bool,
    /// Labels in capitals.
    pub uppercase: bool,
}

impl Default for ToolTabs {
    fn default() -> Self {
        ToolTabs {
            style: TabStyle::Text,
            collapsed: false,
            font_size: 12.5,
            padding: 11.0,
            row_height: 38.0,
            hover_highlight: true,
            underline_top: false,
            uppercase: false,
        }
    }
}

/// The status bar's look.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatusBar {
    /// Height in pixels.
    pub height: f32,
    /// A clock at the right end, in local time.
    pub clock: bool,
    /// The bar under the tool tabs instead of at the bottom of the window.
    pub at_top: bool,
}

impl Default for StatusBar {
    fn default() -> Self {
        StatusBar {
            height: 36.0,
            clock: false,
            at_top: false,
        }
    }
}

/// The window around the tools.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    /// Space around the tool area, in pixels.
    pub content_margin: f32,
    /// The title in the menu bar; `{project}` becomes the project's name.
    /// Empty hides it.
    pub title_format: String,
    /// The user's own buttons at the right of the menu bar: ids of commands
    /// (`shortcuts::ACTIONS`), and [`SEPARATOR`] for a line.
    pub title_actions: Vec<String>,
    /// The Target site map's Inspector starts open.
    pub target_inspector_open: bool,
}

pub const DEFAULT_TITLE: &str = "WebProbe - {project}";

/// The line between two title bar buttons, in `title_actions`.
pub const SEPARATOR: &str = "-";

/// Most entries `title_actions` keeps.
pub const TITLE_ACTIONS_MAX: usize = 20;

impl Default for Layout {
    fn default() -> Self {
        Layout {
            content_margin: 10.0,
            title_format: DEFAULT_TITLE.to_string(),
            title_actions: Vec::new(),
            target_inspector_open: true,
        }
    }
}

/// The corner notifications pop up in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Corner {
    TopLeft,
    TopRight,
    BottomLeft,
    /// Also what an unknown name reads as.
    #[default]
    #[serde(other)]
    BottomRight,
}

impl Corner {
    pub const ALL: [Corner; 4] = [
        Corner::TopLeft,
        Corner::TopRight,
        Corner::BottomLeft,
        Corner::BottomRight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Corner::TopLeft => "Top left",
            Corner::TopRight => "Top right",
            Corner::BottomLeft => "Bottom left",
            Corner::BottomRight => "Bottom right",
        }
    }
}

/// Pop-up notifications (toasts).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Toasts {
    /// Show notifications; off keeps errors only.
    pub enabled: bool,
    pub corner: Corner,
    /// Seconds a notification stays.
    pub seconds: f32,
    /// Most notifications on screen at once.
    pub max: u8,
}

impl Default for Toasts {
    fn default() -> Self {
        Toasts {
            enabled: true,
            corner: Corner::BottomRight,
            seconds: 6.0,
            max: 4,
        }
    }
}

/// How the tabs of an issue with several pieces of evidence show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTabs {
    /// One tab for each piece; the open one shows its request and response.
    Collapsed,
    Expanded,
    /// Every request and response while there are two pieces or fewer. Also
    /// what an unknown name reads as.
    #[default]
    #[serde(other)]
    Auto,
}

impl EvidenceTabs {
    pub const ALL: [EvidenceTabs; 3] = [
        EvidenceTabs::Collapsed,
        EvidenceTabs::Auto,
        EvidenceTabs::Expanded,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EvidenceTabs::Collapsed => "Collapsed",
            EvidenceTabs::Auto => "Auto (expanded for two or fewer)",
            EvidenceTabs::Expanded => "Expanded",
        }
    }

    pub fn expanded(self, evidence: usize) -> bool {
        match self {
            EvidenceTabs::Collapsed => evidence < 2,
            EvidenceTabs::Auto => evidence <= 2,
            EvidenceTabs::Expanded => true,
        }
    }
}

/// The view a message editor opens in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorView {
    Raw,
    Hex,
    /// Also what an unknown name reads as.
    #[default]
    #[serde(other)]
    Pretty,
}

impl EditorView {
    pub const ALL: [EditorView; 3] = [EditorView::Pretty, EditorView::Raw, EditorView::Hex];

    pub fn label(self) -> &'static str {
        match self {
            EditorView::Pretty => "Pretty",
            EditorView::Raw => "Raw",
            EditorView::Hex => "Hex",
        }
    }

    /// The message pane's view index.
    pub fn index(self) -> usize {
        match self {
            EditorView::Pretty => 0,
            EditorView::Raw => 1,
            EditorView::Hex => 2,
        }
    }
}

/// The colours messages are shown in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorTheme {
    Light,
    Dark,
    /// Those of the window; also what an unknown name reads as.
    #[default]
    #[serde(other)]
    Window,
}

impl EditorTheme {
    pub const ALL: [EditorTheme; 3] = [EditorTheme::Window, EditorTheme::Light, EditorTheme::Dark];

    pub fn label(self) -> &'static str {
        match self {
            EditorTheme::Window => "Same as the window",
            EditorTheme::Light => "Light",
            EditorTheme::Dark => "Dark",
        }
    }
}

/// How messages are shown, and how a new message editor starts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Editor {
    pub theme: EditorTheme,
    pub wrap: bool,
    pub show_non_printing: bool,
    pub default_view: EditorView,
    pub case_sensitive_search: bool,
    pub regex_search: bool,
    pub highlight_requests: bool,
    pub highlight_responses: bool,
    /// Resting on encoded text shows what it says.
    pub decode_on_hover: bool,
    /// `auto` (from the headers), `default` (UTF-8), `raw` (bytes), or a
    /// character set's name.
    pub charset: String,
    /// A new message brings its first search match into view.
    pub scroll_to_match: bool,
    /// Leave the listed headers out of the Pretty view.
    pub hide_request_headers: bool,
    pub hidden_request_headers: Vec<String>,
    pub hide_response_headers: bool,
    pub hidden_response_headers: Vec<String>,
}

impl Default for Editor {
    fn default() -> Self {
        Editor {
            theme: EditorTheme::Window,
            wrap: true,
            show_non_printing: false,
            default_view: EditorView::Pretty,
            case_sensitive_search: false,
            regex_search: false,
            highlight_requests: true,
            highlight_responses: true,
            decode_on_hover: true,
            charset: CHARSET_AUTO.to_string(),
            scroll_to_match: false,
            hide_request_headers: false,
            hidden_request_headers: Vec::new(),
            hide_response_headers: false,
            hidden_response_headers: Vec::new(),
        }
    }
}

pub const CHARSET_AUTO: &str = "auto";
pub const CHARSET_DEFAULT: &str = "default";
pub const CHARSET_RAW: &str = "raw";

impl Editor {
    pub fn display_charset(&self) -> webprobe_core::charset::DisplayCharset<'_> {
        use webprobe_core::charset::DisplayCharset;
        match self.charset.as_str() {
            CHARSET_AUTO => DisplayCharset::FromHeaders,
            CHARSET_DEFAULT => DisplayCharset::PlatformDefault,
            CHARSET_RAW => DisplayCharset::RawBytes,
            name => DisplayCharset::Named(name),
        }
    }

    /// The header names the Pretty view leaves out of a request or a
    /// response; empty while hiding is off.
    pub fn hidden_headers(&self, response: bool) -> &[String] {
        match response {
            false if self.hide_request_headers => &self.hidden_request_headers,
            true if self.hide_response_headers => &self.hidden_response_headers,
            _ => &[],
        }
    }

    /// What the message panes show depends on these; a change rebuilds what
    /// they cached.
    fn shows_differently(&self, other: &Editor) -> bool {
        self.charset != other.charset
            || self.hidden_headers(false) != other.hidden_headers(false)
            || self.hidden_headers(true) != other.hidden_headers(true)
    }
}

/// The side panel beside a message (Settings > User interface > Side panel).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SidePanel {
    /// Start with the panel closed, however much room there is.
    pub always_collapsed: bool,
    /// Inspector sections (by name) that start open.
    pub open_widgets: Vec<String>,
    /// Inspector sections (by name) left out.
    pub hidden_widgets: Vec<String>,
    /// Inspector sections (by name) that show long names and values whole, on
    /// several lines.
    pub wrapped_widgets: Vec<String>,
}

/// Settings that concern the whole program: start-up, closing, temporary
/// files and the project backup.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Suite {
    pub pause_tasks_on_start: bool,
    /// "Always trust project files": open a project this computer did not
    /// save with all its settings, without a question.
    pub trust_projects: bool,
    /// Ask before the window closes (Burp's "Don't confirm before closing"
    /// unticked).
    pub confirm_close: bool,
    /// Where temporary files go; empty is the default directory. Read at
    /// start.
    pub temp_dir: String,
    /// Where the performance log goes; empty is no log.
    pub perf_dir: String,
    pub backup_enabled: bool,
    pub backup_minutes: u32,
    pub backup_in_scope_only: bool,
    pub backup_delete_on_exit: bool,
}

impl Default for Suite {
    fn default() -> Self {
        Suite {
            pause_tasks_on_start: true,
            trust_projects: false,
            confirm_close: true,
            temp_dir: String::new(),
            perf_dir: String::new(),
            backup_enabled: false,
            backup_minutes: 30,
            backup_in_scope_only: false,
            backup_delete_on_exit: true,
        }
    }
}

/// The settings a user options file carries under
/// `user_options.webprobe`; Burp has no key WebProbe maps for them.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct UserOptions {
    editor: Option<Editor>,
    side_panel: Option<SidePanel>,
    suite: Option<Suite>,
}

/// The editor, side panel and suite settings for a user options file.
pub fn user_options_json() -> serde_json::Value {
    with(|p| {
        serde_json::to_value(UserOptions {
            editor: Some(p.editor.clone()),
            side_panel: Some(p.side_panel.clone()),
            suite: Some(p.suite.clone()),
        })
        .unwrap_or_default()
    })
}

/// `prefs` with what a user options file's `webprobe` section names.
pub fn with_user_options(
    mut prefs: UiPrefs,
    section: &serde_json::Value,
) -> Result<UiPrefs, serde_json::Error> {
    let options = UserOptions::deserialize(section)?;
    if let Some(editor) = options.editor {
        prefs.editor = editor;
    }
    if let Some(side_panel) = options.side_panel {
        prefs.side_panel = side_panel;
    }
    if let Some(suite) = options.suite {
        prefs.suite = suite;
    }
    Ok(sanitized(prefs))
}

/// Changes whenever what the message panes show would.
pub fn editor_generation() -> u64 {
    slot()
        .editor_generation
        .load(std::sync::atomic::Ordering::Relaxed)
}

/// How times show in tables. All are local time (#2176).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeFormat {
    /// `2026-11-15 22:05:18`.
    Iso,
    /// `10:05:18 PM 15 Nov 2026`.
    TwelveHour,
    /// `22:05:18`.
    TimeOnly,
    /// Burp's `22:05:18 15 Nov 2026`; also what an unknown name reads as.
    #[default]
    #[serde(other)]
    Burp,
}

impl TimeFormat {
    pub const ALL: [TimeFormat; 4] = [
        TimeFormat::Burp,
        TimeFormat::Iso,
        TimeFormat::TwelveHour,
        TimeFormat::TimeOnly,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TimeFormat::Burp => "22:05:18 15 Nov 2026",
            TimeFormat::Iso => "2026-11-15 22:05:18",
            TimeFormat::TwelveHour => "10:05:18 PM 15 Nov 2026",
            TimeFormat::TimeOnly => "22:05:18",
        }
    }
}

/// Data tables.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tables {
    /// Cell text size in pixels.
    pub font_size: f32,
    /// Header text size in pixels.
    pub header_font_size: f32,
    /// Shade the row under the pointer.
    pub hover_wash: bool,
    /// Lines between header cells.
    pub column_dividers: bool,
    pub time_format: TimeFormat,
}

impl Default for Tables {
    fn default() -> Self {
        Tables {
            font_size: 12.5,
            header_font_size: 12.5,
            hover_wash: true,
            column_dividers: true,
            time_format: TimeFormat::Burp,
        }
    }
}

/// The tool bar's buttons right of the tabs that a user may hide.
pub const TOOLBAR_ITEMS: [&str; 5] = [
    "WebProbe AI",
    "Settings",
    "Search",
    "Command palette",
    "Browser",
];

/// Status bar items a user may hide.
/// The tool tabs' names in the tab row's order. `ui::TABS` must list the
/// same names (a test in ui/tests.rs checks).
pub const TAB_NAMES: [&str; 15] = [
    "Dashboard",
    "Target",
    "Proxy",
    "Intruder",
    "Repeater",
    "Collaborator",
    "Sequencer",
    "Decoder",
    "Comparer",
    "Logger",
    "Organizer",
    "Extensions",
    "Discover",
    "Locator",
    "API",
];

pub const STATUS_ITEMS: [&str; 5] = ["Event log", "All issues", "Proxy", "Scan", "Memory"];

/// "Default Proxy interception state".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptAtStart {
    /// What was selected when WebProbe closed.
    Restore,
    Enable,
    #[default]
    Disable,
}

/// "Proxy history logging": what happens when the scope gets its first entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLogging {
    /// Stop logging out-of-scope items.
    Stop,
    /// Ask me what to do each time.
    #[default]
    Ask,
    DoNothing,
}

/// Where a new Intruder tab's configuration comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewIntruderTab {
    #[default]
    Default,
    CopyFirst,
    CopyLast,
}

impl NewIntruderTab {
    pub fn key(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CopyFirst => "copy_first",
            Self::CopyLast => "copy_last",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        [Self::Default, Self::CopyFirst, Self::CopyLast]
            .into_iter()
            .find(|v| v.key() == key)
    }
}

/// The tools' user settings (Burp's "User setting" rows on the Settings
/// pages): kept with the installation, carried by user options JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolPrefs {
    pub intercept_at_start: InterceptAtStart,
    /// Interception when last seen, for "Restore".
    pub last_intercept: bool,
    /// Proxy history opens on the original rather than the auto-modified
    /// request.
    pub original_requests: bool,
    pub original_responses: bool,
    pub scope_logging: ScopeLogging,
    pub intruder_new_tab: NewIntruderTab,
    /// "Append to base parameter value" for Auto positions.
    pub intruder_append_payloads: bool,
    /// New Intruder tabs open with the side panel closed.
    pub intruder_panel_collapsed: bool,
    pub repeater_scrolling_tabs: bool,
    /// "Sync views in new Comparer results windows".
    pub comparer_sync_views: bool,
    pub browser_store_data: bool,
    /// Empty: the default folder.
    pub browser_data_folder: String,
    pub browser_log: bool,
    /// Empty: the default folder.
    pub browser_log_folder: String,
    /// DOM Invader is on for the browser WebProbe opens (#2147).
    pub dom_invader: bool,
    /// The text DOM Invader follows. Empty: one is made when it is needed.
    pub dom_invader_canary: String,
    /// DOM Invader also reports a sink that is given an element.
    pub dom_invader_clobbering: bool,
}

impl ToolPrefs {
    /// Whether interception is on when WebProbe starts.
    pub fn intercepts_at_start(&self) -> bool {
        match self.intercept_at_start {
            InterceptAtStart::Restore => self.last_intercept,
            InterceptAtStart::Enable => true,
            InterceptAtStart::Disable => false,
        }
    }
}

/// Every customization, as saved.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    /// Replaces the orange accent (selected tab, active widgets, links).
    pub accent: Option<Rgb>,
    pub colors: Colors,
    /// Message editor font size, a multiple of the default (13 px).
    pub editor_font_scale: f32,
    /// The font file for messages and code; empty for the built-in font.
    pub editor_font: String,
    /// Tool tabs left out of the tab row (still reachable from the command
    /// palette and the View menu).
    pub hidden_tabs: Vec<String>,
    /// Status bar items left out (names from [`STATUS_ITEMS`]).
    pub hidden_status: Vec<String>,
    /// Alternate row shading in tables.
    pub striped_rows: bool,
    /// Square corners instead of rounded ones.
    pub square_corners: bool,
    /// The tab WebProbe opens on (a tab name); `None` is the Dashboard.
    pub startup_tab: Option<String>,
    pub severity: SeverityColors,
    pub syntax: SyntaxColors,
    pub feel: Feel,
    /// Thickness of the selected tab's underline, in pixels.
    pub tab_underline: f32,
    /// The selected tab's label drawn in the accent colour.
    pub accent_selected_tab: bool,
    /// Tool bar buttons left out (names from [`TOOLBAR_ITEMS`]).
    pub hidden_toolbar: Vec<String>,
    /// Tool tabs renamed in the tab row: tab name to label.
    pub tab_labels: std::collections::BTreeMap<String, String>,
    /// "Send to Repeater" and the like open that tool. Off: its tab is marked
    /// and the user stays where they are, as in Burp.
    pub open_tool_on_send: bool,
    /// Hide the whole status bar.
    pub hide_status_bar: bool,
    pub fonts: Fonts,
    pub tool_tabs: ToolTabs,
    pub status_bar: StatusBar,
    pub layout: Layout,
    pub toasts: Toasts,
    pub editor: Editor,
    pub side_panel: SidePanel,
    pub suite: Suite,
    pub tables: Tables,
    pub evidence_tabs: EvidenceTabs,
    /// The folder a save or export last went to (#1702): where the next
    /// one starts. Absolute; see `save_dir`.
    pub last_save_dir: Option<String>,
    pub tools: ToolPrefs,
}

impl Default for UiPrefs {
    fn default() -> Self {
        UiPrefs {
            accent: None,
            colors: Colors::default(),
            editor_font_scale: 1.0,
            editor_font: String::new(),
            hidden_tabs: Vec::new(),
            hidden_status: Vec::new(),
            striped_rows: true,
            square_corners: false,
            startup_tab: None,
            severity: SeverityColors::default(),
            syntax: SyntaxColors::default(),
            feel: Feel::default(),
            tab_underline: 3.0,
            accent_selected_tab: false,
            hidden_toolbar: Vec::new(),
            tab_labels: std::collections::BTreeMap::new(),
            open_tool_on_send: false,
            hide_status_bar: false,
            fonts: Fonts::default(),
            tool_tabs: ToolTabs::default(),
            status_bar: StatusBar::default(),
            layout: Layout::default(),
            toasts: Toasts::default(),
            editor: Editor::default(),
            side_panel: SidePanel::default(),
            suite: Suite::default(),
            tables: Tables::default(),
            evidence_tabs: EvidenceTabs::default(),
            last_save_dir: None,
            tools: ToolPrefs::default(),
        }
    }
}

/// A shareable theme: the look, without the layout choices.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeFile {
    /// Always "webprobe-theme".
    pub kind: String,
    /// `dark`, `light` or `high_contrast`.
    pub palette: String,
    pub accent: Option<Rgb>,
    pub colors: Colors,
    pub square_corners: bool,
    pub severity: SeverityColors,
    pub syntax: SyntaxColors,
    pub feel: Option<Feel>,
    pub fonts: Option<Fonts>,
}

pub const THEME_KIND: &str = "webprobe-theme";

/// Why a theme file was not loaded or saved.
#[derive(Debug)]
pub enum ThemeError {
    Read {
        path: String,
        source: std::io::Error,
    },
    Write {
        path: String,
        source: std::io::Error,
    },
    Parse(String),
}

impl std::fmt::Display for ThemeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThemeError::Read { path, source } => write!(f, "cannot read {path}: {source}"),
            ThemeError::Write { path, source } => write!(f, "cannot write {path}: {source}"),
            ThemeError::Parse(why) => write!(f, "not a WebProbe theme: {why}"),
        }
    }
}

impl std::error::Error for ThemeError {}

impl ThemeFile {
    pub fn from_json(text: &str) -> Result<ThemeFile, ThemeError> {
        let theme: ThemeFile =
            serde_json::from_str(text).map_err(|e| ThemeError::Parse(e.to_string()))?;
        if theme.kind != THEME_KIND {
            return Err(ThemeError::Parse(format!(
                "\"kind\" is {:?}, expected {THEME_KIND:?}",
                theme.kind
            )));
        }
        Ok(theme)
    }
}

/// The customizations in force.
#[derive(Default)]
struct Slot {
    prefs: std::sync::RwLock<UiPrefs>,
    editor_generation: std::sync::atomic::AtomicU64,
}

#[cfg(not(test))]
fn slot() -> &'static Slot {
    static SLOT: std::sync::OnceLock<Slot> = std::sync::OnceLock::new();
    SLOT.get_or_init(Slot::default)
}

/// Tests that share a process run at the same time, and one that changes a
/// setting must not change what another draws: each thread has its own.
#[cfg(test)]
fn slot() -> &'static Slot {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex, PoisonError};
    static SLOTS: LazyLock<Mutex<HashMap<std::thread::ThreadId, &'static Slot>>> =
        LazyLock::new(Default::default);
    SLOTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(std::thread::current().id())
        .or_insert_with(|| Box::leak(Box::default()))
}

/// The current customizations.
pub fn get() -> UiPrefs {
    with(UiPrefs::clone)
}

/// Read one value without cloning the rest. A poisoned lock still holds a
/// complete value (writers only swap it whole), so it is read anyway.
pub fn with<T>(f: impl FnOnce(&UiPrefs) -> T) -> T {
    let guard = slot()
        .prefs
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&guard)
}

/// Replace the customizations (not saved; see [`save`]).
pub fn set(prefs: UiPrefs) {
    let prefs = sanitized(prefs);
    let slot = slot();
    let mut held = slot
        .prefs
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.editor.shows_differently(&prefs.editor) {
        slot.editor_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    *held = prefs;
}

fn sanitized(mut p: UiPrefs) -> UiPrefs {
    p.editor_font_scale = if p.editor_font_scale.is_finite() {
        p.editor_font_scale.clamp(0.7, 2.0)
    } else {
        1.0
    };
    let f = &mut p.feel;
    f.corner_radius = f.corner_radius.min(16);
    f.border_width = finite_or(f.border_width, 1.0).clamp(0.0, 4.0);
    f.spacing = finite_or(f.spacing, 1.0).clamp(0.5, 2.0);
    f.scrollbar_width = f
        .scrollbar_width
        .filter(|w| w.is_finite())
        .map(|w| w.clamp(4.0, 24.0));
    f.tooltip_delay = finite_or(f.tooltip_delay, 0.5).clamp(0.0, 3.0);
    f.cursor_width = finite_or(f.cursor_width, 2.0).clamp(1.0, 6.0);
    f.indent = finite_or(f.indent, 18.0).clamp(0.0, 40.0);
    f.splitter_grab = finite_or(f.splitter_grab, 5.0).clamp(1.0, 16.0);
    f.hover_grow = finite_or(f.hover_grow, 1.0).clamp(0.0, 4.0);
    f.checkbox_size = finite_or(f.checkbox_size, 14.0).clamp(10.0, 28.0);
    let fonts = &mut p.fonts;
    for scale in [
        &mut fonts.heading_scale,
        &mut fonts.small_scale,
        &mut fonts.button_scale,
    ] {
        *scale = finite_or(*scale, 1.0).clamp(0.7, 2.0);
    }
    let t = &mut p.tool_tabs;
    t.font_size = finite_or(t.font_size, 12.5).clamp(9.0, 20.0);
    t.padding = finite_or(t.padding, 11.0).clamp(2.0, 30.0);
    t.row_height = finite_or(t.row_height, 38.0).clamp(24.0, 64.0);
    p.status_bar.height = finite_or(p.status_bar.height, 36.0).clamp(20.0, 60.0);
    let l = &mut p.layout;
    l.content_margin = finite_or(l.content_margin, 10.0).clamp(0.0, 40.0);
    l.title_format = l
        .title_format
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    l.title_actions.retain(|id| id.len() <= 80);
    l.title_actions.truncate(TITLE_ACTIONS_MAX);
    p.toasts.seconds = finite_or(p.toasts.seconds, 6.0).clamp(1.0, 60.0);
    p.toasts.max = p.toasts.max.clamp(1, 10);
    let tb = &mut p.tables;
    tb.font_size = finite_or(tb.font_size, 12.5).clamp(9.0, 20.0);
    tb.header_font_size = finite_or(tb.header_font_size, 12.5).clamp(9.0, 20.0);
    p.tab_underline = finite_or(p.tab_underline, 3.0).clamp(0.0, 8.0);
    p.hidden_toolbar
        .retain(|s| TOOLBAR_ITEMS.contains(&s.as_str()));
    p.hidden_toolbar.sort();
    p.hidden_toolbar.dedup();
    p.tab_labels.retain(|name, label| {
        TAB_NAMES.contains(&name.as_str()) && !label.trim().is_empty() && label != name
    });
    for label in p.tab_labels.values_mut() {
        *label = label.trim().chars().take(32).collect();
    }
    p.hidden_tabs.sort();
    p.hidden_tabs.dedup();
    p.hidden_status
        .retain(|s| STATUS_ITEMS.contains(&s.as_str()));
    p.hidden_status.sort();
    p.hidden_status.dedup();
    p.last_save_dir = p
        .last_save_dir
        .filter(|d| std::path::Path::new(d).is_absolute());
    for names in [
        &mut p.editor.hidden_request_headers,
        &mut p.editor.hidden_response_headers,
    ] {
        names.retain(|n| !n.trim().is_empty());
    }
    p.suite.backup_minutes = p.suite.backup_minutes.clamp(1, 24 * 60);
    p
}

fn finite_or(v: f32, fallback: f32) -> f32 {
    if v.is_finite() { v } else { fallback }
}

pub fn config_path() -> std::path::PathBuf {
    // Next to hotkeys.json (shortcuts.rs).
    webprobe_core::paths::config_dir()
        .unwrap_or_else(|| "webprobe".into())
        .join("ui.json")
}

/// Load the saved customizations at start. A missing or unreadable file
/// keeps the defaults.
pub fn load() {
    // --use-defaults (F-11): Burp's "Start with default settings".
    if std::env::var_os("WEBPROBE_USE_DEFAULTS").is_some() {
        return;
    }
    if let Ok(text) = std::fs::read_to_string(config_path()) {
        set(serde_json::from_str(&text).unwrap_or_default());
    } else if is_new_installation(&config_path()) {
        // Saved at once: next time there are other files of this one's.
        update(|p| *p = new_installation());
    }
}

/// Whether nobody used WebProbe with this configuration folder before.
/// Someone who never changed how it looks has no `ui.json`, but a list of
/// projects or hotkeys.
fn is_new_installation(ui_file: &std::path::Path) -> bool {
    [
        "ui.json",
        "tabs.json",
        "hotkeys.json",
        "recent-projects.json",
    ]
    .iter()
    .all(|name| !ui_file.with_file_name(name).exists())
}

/// What a new installation starts with, where that is not what a file
/// without the setting means.
pub fn new_installation() -> UiPrefs {
    let mut prefs = UiPrefs::default();
    prefs.tool_tabs.style = TabStyle::Vertical;
    prefs
}

/// Save the current customizations.
pub fn save() -> std::io::Result<()> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(&get()).unwrap_or_default();
    std::fs::write(path, text)
}

/// Record the folder a save last went to and save the file. Only this
/// field is touched, under the lock, so a save finishing on a worker
/// thread does not put back an older copy of the other settings.
pub fn set_last_save_dir(dir: String) {
    slot()
        .prefs
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .last_save_dir = Some(dir);
    if let Err(e) = save() {
        tracing::warn!(error = %e, "could not save the last used folder");
    }
}

/// Apply `change` to the current customizations and save them.
pub fn update(change: impl FnOnce(&mut UiPrefs)) {
    let mut p = get();
    change(&mut p);
    set(p);
    // A test that clicks a setting must not rewrite the user's own file.
    if cfg!(test) {
        return;
    }
    if let Err(e) = save() {
        tracing::warn!(error = %e, "could not save the UI customizations");
    }
}

pub fn tab_hidden(name: &str) -> bool {
    with(|p| p.hidden_tabs.iter().any(|t| t == name))
}

pub fn status_shown(item: &str) -> bool {
    with(|p| !p.hidden_status.iter().any(|t| t == item))
}

pub fn striped() -> bool {
    with(|p| p.striped_rows)
}

pub fn toolbar_shown(item: &str) -> bool {
    with(|p| !p.hidden_toolbar.iter().any(|t| t == item))
}

/// The label a tool tab shows: the user's name for it, else its own, in
/// capitals when the user asked for them.
pub fn tab_label(name: &str) -> String {
    with(|p| {
        let label = p
            .tab_labels
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string());
        if p.tool_tabs.uppercase {
            label.to_uppercase()
        } else {
            label
        }
    })
}

/// The menu bar title for a project, or `None` when the user emptied it.
pub fn title(project: &str) -> Option<String> {
    with(|p| {
        let f = p.layout.title_format.trim();
        (!f.is_empty()).then(|| f.replace("{project}", project))
    })
}

/// The current look as a theme file.
pub fn export_theme(palette: &str) -> ThemeFile {
    with(|p| ThemeFile {
        kind: THEME_KIND.to_string(),
        palette: palette.to_string(),
        accent: p.accent,
        colors: p.colors.clone(),
        square_corners: p.square_corners,
        severity: p.severity.clone(),
        syntax: p.syntax.clone(),
        feel: Some(p.feel.clone()),
        fonts: Some(p.fonts.clone()),
    })
}

pub fn write_theme(path: &str, theme: &ThemeFile) -> Result<(), ThemeError> {
    let text = serde_json::to_string_pretty(theme).unwrap_or_default();
    std::fs::write(path, text).map_err(|source| ThemeError::Write {
        path: path.to_string(),
        source,
    })
}

pub fn read_theme(path: &str) -> Result<ThemeFile, ThemeError> {
    let text = std::fs::read_to_string(path).map_err(|source| ThemeError::Read {
        path: path.to_string(),
        source,
    })?;
    ThemeFile::from_json(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_options_section_replaces_only_what_it_names() {
        let mine = UiPrefs {
            editor: Editor {
                highlight_requests: false,
                hide_response_headers: true,
                hidden_response_headers: vec!["Date".into()],
                scroll_to_match: true,
                charset: CHARSET_RAW.into(),
                ..Default::default()
            },
            side_panel: SidePanel {
                open_widgets: vec!["Request cookies".into()],
                ..Default::default()
            },
            suite: Suite {
                pause_tasks_on_start: false,
                confirm_close: false,
                backup_enabled: true,
                backup_in_scope_only: true,
                backup_minutes: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let exported = serde_json::json!({
            "editor": &mine.editor, "side_panel": &mine.side_panel, "suite": &mine.suite,
        });
        let back = with_user_options(UiPrefs::default(), &exported).expect("section");
        assert_eq!(back.editor, mine.editor);
        assert_eq!(back.side_panel, mine.side_panel);
        assert_eq!(back.suite, mine.suite);
        let only = serde_json::json!({"suite": {"backup_minutes": 0}});
        let back = with_user_options(mine.clone(), &only).expect("section");
        assert_eq!(back.editor, mine.editor);
        assert_eq!(back.suite.backup_minutes, 1, "clamped");
    }

    #[test]
    fn colours_round_trip_as_hex_and_bad_ones_are_refused() {
        assert_eq!(Rgb::parse("#ff6633"), Some(Rgb([0xFF, 0x66, 0x33])));
        assert_eq!(Rgb::parse("00aaFF"), Some(Rgb([0x00, 0xAA, 0xFF])));
        assert_eq!(Rgb([1, 2, 3]).hex(), "#010203");
        for bad in ["", "#fff", "#ggg000", "#1234567"] {
            assert_eq!(Rgb::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn saved_prefs_round_trip_and_an_old_file_keeps_defaults() {
        let p = UiPrefs {
            accent: Some(Rgb([0x22, 0x88, 0xEE])),
            colors: Colors {
                background: Some(Rgb([0x10, 0x10, 0x10])),
                ..Default::default()
            },
            editor_font_scale: 1.25,
            editor_font: "/home/u/fonts/mono.ttf".into(),
            tools: Default::default(),
            hidden_tabs: vec!["Sequencer".into()],
            hidden_status: vec!["Memory".into()],
            striped_rows: false,
            square_corners: true,
            startup_tab: Some("Proxy".into()),
            severity: SeverityColors {
                high: Some(Rgb([0xFF, 0, 0])),
                ..Default::default()
            },
            syntax: SyntaxColors {
                header_name: Some(Rgb([0, 0, 0xFF])),
                ..Default::default()
            },
            feel: Feel {
                corner_radius: 6,
                animations: false,
                scrollbar_width: Some(10.0),
                ..Default::default()
            },
            tab_underline: 2.0,
            accent_selected_tab: true,
            hidden_toolbar: vec!["WebProbe AI".into()],
            tab_labels: [("Repeater".to_string(), "Rep".to_string())].into(),
            open_tool_on_send: true,
            hide_status_bar: true,
            fonts: Fonts {
                heading_scale: 1.5,
                ..Default::default()
            },
            tool_tabs: ToolTabs {
                uppercase: true,
                ..Default::default()
            },
            status_bar: StatusBar {
                clock: true,
                ..Default::default()
            },
            layout: Layout {
                title_format: "{project}".into(),
                title_actions: vec!["open_command_palette".into(), SEPARATOR.into()],
                ..Default::default()
            },
            toasts: Toasts {
                corner: Corner::TopLeft,
                ..Default::default()
            },
            editor: Editor {
                default_view: EditorView::Hex,
                charset: "windows-1251".into(),
                ..Default::default()
            },
            side_panel: SidePanel {
                always_collapsed: true,
                ..Default::default()
            },
            suite: Suite {
                temp_dir: "/var/tmp/wp".into(),
                perf_dir: "/var/tmp/wp-perf".into(),
                ..Default::default()
            },
            tables: Tables {
                time_format: TimeFormat::Iso,
                ..Default::default()
            },
            evidence_tabs: EvidenceTabs::Expanded,
            last_save_dir: Some("/home/u/exports".into()),
        };
        let json = serde_json::to_string(&p).expect("json");
        assert!(json.contains("\"#2288EE\""), "{json}");
        assert_eq!(serde_json::from_str::<UiPrefs>(&json).expect("parse"), p);
        // A file from before a field existed: the missing ones default.
        let old: UiPrefs = serde_json::from_str(r##"{"accent":"#00FF00"}"##).expect("old");
        assert_eq!(old.accent, Some(Rgb([0, 255, 0])));
        assert!(old.striped_rows);
        assert_eq!(old.editor_font_scale, 1.0);
        assert_eq!(old.feel, Feel::default());
        assert_eq!(old.tab_underline, 3.0);
        assert!(!old.hide_status_bar);
        assert_eq!(old.tool_tabs, ToolTabs::default());
        assert_eq!(old.layout.title_format, DEFAULT_TITLE);
        assert_eq!(old.toasts, Toasts::default());
        assert_eq!(old.editor, Editor::default());
        assert_eq!(old.tables, Tables::default());
    }

    #[test]
    fn unknown_choice_names_fall_back_instead_of_dropping_the_file() {
        let p: UiPrefs = serde_json::from_str(
            r##"{"accent":"#00FF00","toasts":{"corner":"middle"},"editor":{"default_view":"render"},"tables":{"time_format":"martian"}}"##,
        )
        .expect("still loads");
        assert_eq!(p.accent, Some(Rgb([0, 255, 0])));
        assert_eq!(p.toasts.corner, Corner::BottomRight);
        assert_eq!(p.editor.default_view, EditorView::Pretty);
        assert_eq!(p.tables.time_format, TimeFormat::Burp);
        // And the names it writes read back.
        for c in Corner::ALL {
            let json = serde_json::to_string(&c).expect("json");
            assert_eq!(serde_json::from_str::<Corner>(&json).expect("parse"), c);
        }
    }

    #[test]
    fn the_defaults_are_todays_look() {
        let p = UiPrefs::default();
        assert_eq!(
            sanitized(p.clone()),
            p,
            "sanitizing the defaults changes nothing"
        );
        assert_eq!(p.tool_tabs.font_size, 12.5);
        assert_eq!(p.tool_tabs.row_height, 38.0);
        assert_eq!(p.status_bar.height, 36.0);
        assert_eq!(p.layout.content_margin, 10.0);
        assert_eq!(p.toasts.seconds, 6.0);
        assert_eq!(p.toasts.max, 4);
        assert!(p.editor.wrap && !p.editor.show_non_printing);
        assert_eq!(p.feel.indent, 18.0);
        assert_eq!(p.feel.checkbox_size, 14.0);
    }

    #[test]
    fn sanitizing_clamps_the_new_sizes_and_the_title() {
        let mut p = UiPrefs::default();
        p.feel.indent = 500.0;
        p.feel.splitter_grab = 0.0;
        p.feel.hover_grow = f32::NAN;
        p.feel.checkbox_size = 2.0;
        p.fonts.heading_scale = 9.0;
        p.fonts.small_scale = 0.1;
        p.fonts.button_scale = f32::INFINITY;
        p.tool_tabs.font_size = 100.0;
        p.tool_tabs.padding = -3.0;
        p.tool_tabs.row_height = 1.0;
        p.status_bar.height = 500.0;
        p.layout.content_margin = -1.0;
        p.layout.title_format = format!("a\nb{}", "x".repeat(200));
        p.layout.title_actions = vec!["x".repeat(81)];
        p.layout
            .title_actions
            .extend(vec![SEPARATOR.to_string(); 40]);
        p.toasts.seconds = 0.0;
        p.toasts.max = 0;
        p.tables.font_size = 1.0;
        p.tables.header_font_size = f32::NAN;
        let p = sanitized(p);
        assert_eq!(p.feel.indent, 40.0);
        assert_eq!(p.feel.splitter_grab, 1.0);
        assert_eq!(p.feel.hover_grow, 1.0);
        assert_eq!(p.feel.checkbox_size, 10.0);
        assert_eq!(p.fonts.heading_scale, 2.0);
        assert_eq!(p.fonts.small_scale, 0.7);
        assert_eq!(p.fonts.button_scale, 1.0);
        assert_eq!(p.tool_tabs.font_size, 20.0);
        assert_eq!(p.tool_tabs.padding, 2.0);
        assert_eq!(p.tool_tabs.row_height, 24.0);
        assert_eq!(p.status_bar.height, 60.0);
        assert_eq!(p.layout.content_margin, 0.0);
        assert_eq!(p.layout.title_format.chars().count(), 80);
        assert!(!p.layout.title_format.contains('\n'));
        assert_eq!(
            p.layout.title_actions,
            vec![SEPARATOR.to_string(); TITLE_ACTIONS_MAX]
        );
        assert_eq!(p.toasts.seconds, 1.0);
        assert_eq!(p.toasts.max, 1);
        assert_eq!(p.tables.font_size, 9.0);
        assert_eq!(p.tables.header_font_size, 12.5);
        let mut big = UiPrefs::default();
        big.toasts.max = 200;
        assert_eq!(sanitized(big).toasts.max, 10);
    }

    #[test]
    fn sanitizing_bounds_the_feel_and_drops_unknown_tabs_and_buttons() {
        let mut p = UiPrefs::default();
        p.feel.corner_radius = 200;
        p.feel.border_width = f32::INFINITY;
        p.feel.spacing = 0.0;
        p.feel.scrollbar_width = Some(f32::NAN);
        p.feel.tooltip_delay = -1.0;
        p.tab_underline = 50.0;
        p.hidden_toolbar = vec!["Search".into(), "Nope".into()];
        p.tab_labels = [
            ("Proxy".to_string(), "  Intercept  ".to_string()),
            ("Nope".to_string(), "X".to_string()),
            ("Logger".to_string(), "   ".to_string()),
            ("Target".to_string(), "Target".to_string()),
        ]
        .into();
        let p = sanitized(p);
        assert_eq!(p.feel.corner_radius, 16);
        assert_eq!(p.feel.border_width, 1.0);
        assert_eq!(p.feel.spacing, 0.5);
        assert_eq!(p.feel.scrollbar_width, None);
        assert_eq!(p.feel.tooltip_delay, 0.0);
        assert_eq!(p.tab_underline, 8.0);
        assert_eq!(p.hidden_toolbar, vec!["Search".to_string()]);
        assert_eq!(
            p.tab_labels,
            [("Proxy".to_string(), "Intercept".to_string())].into()
        );
    }

    #[test]
    fn sanitizing_clamps_the_font_and_drops_unknown_status_items() {
        let p = sanitized(UiPrefs {
            editor_font_scale: 9.0,
            hidden_status: vec!["Memory".into(), "Nope".into(), "Memory".into()],
            ..Default::default()
        });
        assert_eq!(p.editor_font_scale, 2.0);
        assert_eq!(p.hidden_status, vec!["Memory".to_string()]);
        assert_eq!(
            sanitized(UiPrefs {
                editor_font_scale: f32::NAN,
                ..Default::default()
            })
            .editor_font_scale,
            1.0
        );
    }

    #[test]
    fn an_exported_theme_reads_back_from_disk() {
        let dir = std::env::temp_dir().join(format!("wp-theme-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("t.json");
        let path = path.to_str().expect("utf-8 path");
        let mut theme = ThemeFile {
            kind: THEME_KIND.into(),
            palette: "light".into(),
            accent: Some(Rgb([0x8E, 0x44, 0xAD])),
            square_corners: false,
            ..Default::default()
        };
        theme.severity.high = Some(Rgb([0, 0, 0]));
        theme.feel = Some(Feel {
            corner_radius: 9,
            hand_cursor: true,
            ..Default::default()
        });
        theme.colors.warning = Some(Rgb([0xEE, 0xAA, 0]));
        write_theme(path, &theme).expect("write");
        assert_eq!(read_theme(path).expect("read"), theme);
        assert!(read_theme(&format!("{path}.missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_theme_file_must_say_it_is_one() {
        let theme = ThemeFile {
            kind: THEME_KIND.into(),
            palette: "dark".into(),
            accent: Some(Rgb([1, 2, 3])),
            colors: Colors::default(),
            square_corners: true,
            severity: SeverityColors::default(),
            syntax: SyntaxColors {
                param_value: Some(Rgb([9, 9, 9])),
                ..Default::default()
            },
            feel: Some(Feel::default()),
            fonts: Some(Fonts {
                small_scale: 1.2,
                ..Default::default()
            }),
        };
        let json = serde_json::to_string(&theme).expect("json");
        assert_eq!(ThemeFile::from_json(&json).expect("theme"), theme);
        assert!(ThemeFile::from_json(r#"{"kind":"other"}"#).is_err());
        assert!(ThemeFile::from_json("not json").is_err());
    }

    #[test]
    fn only_a_new_installation_starts_with_vertical_tabs() {
        assert_eq!(new_installation().tool_tabs.style, TabStyle::Vertical);
        // A file from before the setting, and a style of a later version.
        for old in [
            r#"{"tool_tabs":{"padding":9.0}}"#,
            r#"{"tool_tabs":{"style":"round"}}"#,
        ] {
            let old: UiPrefs = serde_json::from_str(old).expect("old");
            assert_eq!(old.tool_tabs.style, TabStyle::Text);
        }
        let dir = std::env::temp_dir().join(format!("webprobe-new-ui-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ui = dir.join("ui.json");
        assert!(is_new_installation(&ui));
        // The certificate authority is made before the settings are read.
        std::fs::write(dir.join("ca.json"), "{}").unwrap();
        assert!(is_new_installation(&ui));
        std::fs::write(dir.join("recent-projects.json"), "[]").unwrap();
        assert!(!is_new_installation(&ui));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
