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
pub const TAB_NAMES: [&str; 13] = [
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
];

pub const STATUS_ITEMS: [&str; 5] = ["Event log", "All issues", "Proxy", "Scan", "Memory"];

/// Every customization, as saved.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    /// Replaces the orange accent (selected tab, active widgets, links).
    pub accent: Option<Rgb>,
    pub colors: Colors,
    /// Message editor font size, a multiple of the default (13 px).
    pub editor_font_scale: f32,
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
    /// Hide the whole status bar.
    pub hide_status_bar: bool,
}

impl Default for UiPrefs {
    fn default() -> Self {
        UiPrefs {
            accent: None,
            colors: Colors::default(),
            editor_font_scale: 1.0,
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
            hide_status_bar: false,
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

fn slot() -> &'static std::sync::RwLock<UiPrefs> {
    static SLOT: std::sync::OnceLock<std::sync::RwLock<UiPrefs>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::RwLock::new(UiPrefs::default()))
}

/// The current customizations.
pub fn get() -> UiPrefs {
    with(UiPrefs::clone)
}

/// Read one value without cloning the rest. A poisoned lock still holds a
/// complete value (writers only swap it whole), so it is read anyway.
pub fn with<T>(f: impl FnOnce(&UiPrefs) -> T) -> T {
    let guard = slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&guard)
}

/// Replace the customizations (not saved; see [`save`]).
pub fn set(prefs: UiPrefs) {
    let prefs = sanitized(prefs);
    *slot()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = prefs;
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
    p
}

fn finite_or(v: f32, fallback: f32) -> f32 {
    if v.is_finite() { v } else { fallback }
}

pub fn config_path() -> std::path::PathBuf {
    // Next to hotkeys.json (shortcuts.rs): $XDG_CONFIG_HOME/webprobe, else
    // ~/.config/webprobe.
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("webprobe")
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
    }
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

/// Apply `change` to the current customizations and save them.
pub fn update(change: impl FnOnce(&mut UiPrefs)) {
    let mut p = get();
    change(&mut p);
    set(p);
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

/// The label a tool tab shows: the user's name for it, else its own.
pub fn tab_label(name: &str) -> String {
    with(|p| p.tab_labels.get(name).cloned()).unwrap_or_else(|| name.to_string())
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
            hide_status_bar: true,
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
            ..Default::default()
        });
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
        };
        let json = serde_json::to_string(&theme).expect("json");
        assert_eq!(ThemeFile::from_json(&json).expect("theme"), theme);
        assert!(ThemeFile::from_json(r#"{"kind":"other"}"#).is_err());
        assert!(ThemeFile::from_json("not json").is_err());
    }
}
