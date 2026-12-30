// Theme constants transcribed from burp/theme/DarkTheme.json (MECHANICS.md).
// Greys come from the `black` swatch shades, accent from the `orange` swatch.

use eframe::egui::{self, Color32};

pub const ORANGE: u32 = 0xFF6633; // accent
pub const ORANGE_1: u32 = 0xDB612F; // orange[1]
pub const ORANGE_5: u32 = 0xFFB090; // links
pub const MONO1: u32 = 0x2B2B2B; // panel dark
pub const ZEBRA: u32 = 0x3A3D3F; // alternating table row (a clear step above mono[1])
pub const MONO1X: u32 = 0x323334; // message editor background (mono[1])
pub const MONO2: u32 = 0x424244; // mono[2]
pub const MONO3: u32 = 0x525255;
pub const MONO4: u32 = 0x9AA0A6; // secondary text: >= 4.5:1 on MONO1/MONO1X
pub const MONO6: u32 = 0xC5C7C8; // disabled / unknown
pub const MONO7: u32 = 0xFFFFFF;
pub const EDITOR_TEXT: u32 = 0xCECECE;
pub const EDITOR_CUR_LINE: u32 = 0x35383A;
pub const SEL_BG: u32 = 0x2C5175; // selectionBackground (secondary[2])
pub const METHOD_GET: u32 = 0xD37FA4; // magenta[3]
pub const METHOD_POST: u32 = 0x9189FE; // purple[3]
pub const METHOD_OTHER: u32 = 0x83CDD1; // teal[3]
pub const GOOD: u32 = 0x7DC164; // green[4]
pub const WARN: u32 = 0xE1B156; // yellow[3]
pub const BAD: u32 = 0xDF4C63; // red[3]
pub const HEADER_BLUE: u32 = 0xD1E8F9;

/// Icon glyphs (Phosphor regular).
pub use egui_phosphor::regular as icon;

pub const fn c(v: u32) -> Color32 {
    Color32::from_rgb(
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    )
}

// ---------- palette-aware chrome tokens ----------
//
// The constants above describe Burp's dark theme. Widgets that used to paint
// `c(MONO1)` or colour labels `c(MONO6)` now ask for the semantic token below,
// which resolves against the live palette. The dark column is the legacy
// constant verbatim, so switching to Light is the only thing that changes
// pixels; Dark stays identical.

/// Resolved chrome colours for one palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tokens {
    pub chrome: Color32,
    pub chrome_alt: Color32,
    pub surface: Color32,
    pub header_bg: Color32,
    pub line: Color32,
    pub line_strong: Color32,
    pub zebra: Color32,
    pub row_hover_bg: Color32,
    pub selection_bg: Color32,
    pub subtle_bg: Color32,
    pub ink: Color32,
    pub ink_dim: Color32,
    pub ink_faint: Color32,
    pub ink_hint: Color32,
    pub header_ink: Color32,
    pub editor_ink: Color32,
    pub url_key: Color32,
    pub url_value: Color32,
}

impl Tokens {
    /// The mapping for an explicit palette (pure, so tests need no global state).
    pub fn for_palette(p: Palette) -> Self {
        match p {
            // Burp's light UI: near-white panels, white content, cool grey rules,
            // near-black body text and a dark blue for header/request lines.
            Palette::Light => Self {
                // burp/theme/LightTheme.json: mono = white swatch, 1-based
                // (mono[1] #FFFFFF, [2] #FBFBFB, [3] #EEEEEE, [4] #DFDFDF,
                // [5] #C9C9C9, [7] #4B4B4B, [8] #2B2B2B). Sampled against the
                // live 52685 window: menu/sub-tab/status rows #FBFBFB, tab row
                // and content #FFFFFF, table header #EEEEEE, odd rows #FAFAFA,
                // selected row background.5 = secondary[7] #EBF1F6.
                chrome: c(0xFBFBFB),
                chrome_alt: c(0xFBFBFB),
                surface: c(0xFFFFFF),
                header_bg: c(0xEEEEEE),
                line: c(0xDFDFDF),
                line_strong: c(0xC9C9C9),
                zebra: c(0xFAFAFA),
                row_hover_bg: c(0xF0F0F0),
                selection_bg: c(0xEBF1F6),
                subtle_bg: c(0xEEEEEE),
                ink: c(0x000000),
                ink_dim: c(0x2B2B2B),
                ink_faint: c(0x4B4B4B),
                ink_hint: c(0x787878),
                // editor.message.httpFirstLine / headerName / text
                header_ink: c(0x000075),
                editor_ink: c(0x141414),
                url_key: c(0x0000C0),
                url_value: c(0xA01010),
            },
            // Dark (and high contrast, which still renders on the dark base)
            // keep the legacy constants.
            _ => Self {
                chrome: c(MONO1),
                chrome_alt: c(MONO1X),
                surface: c(MONO1X),
                header_bg: c(MONO1X),
                line: c(MONO2),
                line_strong: c(MONO3),
                zebra: c(ZEBRA),
                row_hover_bg: c(0x46494B),
                selection_bg: c(SEL_BG),
                subtle_bg: c(SELECTION_SUBTLE),
                ink: c(MONO7),
                ink_dim: c(EDITOR_TEXT),
                ink_faint: c(MONO6),
                ink_hint: c(MONO4),
                header_ink: c(HEADER_BLUE),
                editor_ink: c(EDITOR_TEXT),
                url_key: c(URL_KEY),
                url_value: c(URL_VALUE),
            },
        }
    }

    pub fn current() -> Self {
        let own = Self::for_palette(drawn_palette());
        if own_palette().is_some() {
            // The user's window colours were picked for the window's theme.
            return own;
        }
        own.customized(&crate::ui_prefs::with(|p| p.colors.clone()))
    }

    /// The user's colour overrides (Settings > Appearance) on top.
    pub fn customized(mut self, colors: &crate::ui_prefs::Colors) -> Self {
        if let Some(bg) = colors.background {
            let bg = bg.color();
            let ink = colors.text.map_or_else(|| contrast_ink(bg), |t| t.color());
            self.chrome = bg;
            self.chrome_alt = mix(bg, ink, 0.03);
            self.surface = bg;
            self.zebra = mix(bg, ink, 0.04);
            self.row_hover_bg = mix(bg, ink, 0.08);
            self.subtle_bg = mix(bg, ink, 0.05);
            self.header_bg = mix(bg, ink, 0.07);
            if colors.text.is_none() {
                self.ink = ink;
                self.ink_dim = mix(ink, bg, 0.25);
                self.editor_ink = ink;
                self.header_ink = ink;
            }
        }
        if let Some(text) = colors.text {
            self.ink = text.color();
            self.ink_dim = text.color();
            self.header_ink = text.color();
            self.editor_ink = text.color();
        }
        if let Some(border) = colors.border {
            self.line = border.color();
            self.line_strong = border.color();
        }
        if let Some(sel) = colors.selection {
            self.selection_bg = sel.color();
        }
        if let Some(header) = colors.header {
            self.header_bg = header.color();
        }
        if let Some(zebra) = colors.zebra {
            self.zebra = zebra.color();
        }
        if let Some(hover) = colors.row_hover {
            self.row_hover_bg = hover.color();
        }
        if let Some(hint) = colors.hint_text {
            self.ink_hint = hint.color();
        }
        if let Some(faint) = colors.secondary_text {
            self.ink_faint = faint.color();
        }
        if let Some(bars) = colors.bars {
            self.chrome = bars.color();
            self.chrome_alt = bars.color();
        }
        self
    }
}

/// Success colour: the user's (Settings > Appearance), else Burp's green.
pub fn good() -> Color32 {
    crate::ui_prefs::with(|p| p.colors.success).map_or(c(GOOD), |v| v.color())
}

/// Warning colour: the user's, else Burp's yellow.
pub fn warn() -> Color32 {
    crate::ui_prefs::with(|p| p.colors.warning).map_or(c(WARN), |v| v.color())
}

/// Error colour: the user's, else Burp's red.
pub fn bad() -> Color32 {
    crate::ui_prefs::with(|p| p.colors.error).map_or(c(BAD), |v| v.color())
}

/// Fill of a tab under the pointer: the user's, else the zebra shade.
pub fn tab_hover() -> Color32 {
    crate::ui_prefs::with(|p| p.colors.tab_hover).map_or_else(zebra, |v| v.color())
}

/// Where the selected tab's underline of width `thick` runs in `rect`:
/// along the bottom, or the top when the user asked for it.
pub fn tab_underline_y(rect: egui::Rect, thick: f32) -> f32 {
    if crate::ui_prefs::with(|p| p.tool_tabs.underline_top) {
        rect.top() + thick / 2.0
    } else {
        rect.bottom() - thick / 2.0
    }
}

/// The user's colour for a severity (Settings > Appearance), if any.
pub fn severity_override(sev: &str) -> Option<Color32> {
    crate::ui_prefs::with(|p| {
        let s = &p.severity;
        match sev.to_ascii_lowercase().as_str() {
            "high" => s.high,
            "medium" => s.medium,
            "low" => s.low,
            "info" | "information" | "informational" => s.info,
            _ => None,
        }
    })
    .map(|c| c.color())
}

/// Thickness of the selected tab's underline.
pub fn tab_underline() -> f32 {
    crate::ui_prefs::with(|p| p.tab_underline)
}

/// Colour of a tab label: the accent on the selected tab when the user
/// asked for it, else the ink.
pub fn tab_label_ink(selected: bool) -> Color32 {
    if selected && crate::ui_prefs::with(|p| p.accent_selected_tab) {
        accent_strong()
    } else {
        ink()
    }
}

/// Relative luminance of a colour, 0 (black) to 1 (white).
fn luminance(c: Color32) -> f32 {
    (0.2126 * f32::from(c.r()) + 0.7152 * f32::from(c.g()) + 0.0722 * f32::from(c.b())) / 255.0
}

/// Black or white, whichever reads on `bg`.
fn contrast_ink(bg: Color32) -> Color32 {
    if luminance(bg) < 0.5 {
        Color32::from_rgb(0xE6, 0xE6, 0xE6)
    } else {
        Color32::from_rgb(0x1E, 0x1E, 0x1E)
    }
}

/// `a` moved `t` (0..1) of the way to `b`.
fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// The accent colour: the user's (Settings > Appearance), else Burp's
/// orange.
pub fn accent() -> Color32 {
    crate::ui_prefs::with(|p| p.accent).map_or(c(ORANGE), |a| a.color())
}

/// The strong accent (selected tab underline): the user's accent, else
/// Burp's orange[1].
pub fn accent_strong() -> Color32 {
    crate::ui_prefs::with(|p| p.accent).map_or(c(ORANGE_1), |a| a.color())
}

/// The message editor font size: the default monospace size times the
/// user's editor font scale.
pub fn mono_size() -> f32 {
    FONT_MONO * crate::ui_prefs::with(|p| p.editor_font_scale)
}

/// Window chrome behind the menu/tool/status bars.
pub fn chrome() -> Color32 {
    Tokens::current().chrome
}
/// The menu bar strip, one step off `chrome`.
pub fn chrome_alt() -> Color32 {
    Tokens::current().chrome_alt
}
/// Content surface: central panel, cards, editors, toasts.
pub fn surface() -> Color32 {
    Tokens::current().surface
}
/// Table header strip.
pub fn header_bg() -> Color32 {
    Tokens::current().header_bg
}
/// Ordinary border / divider.
pub fn line() -> Color32 {
    Tokens::current().line
}
/// Border that has to stay visible against a busy surface.
pub fn line_strong() -> Color32 {
    Tokens::current().line_strong
}
/// Alternating table row.
pub fn zebra() -> Color32 {
    Tokens::current().zebra
}
/// Hovered table row, subordinate to selection and manual highlights.
pub fn row_hover_bg() -> Color32 {
    Tokens::current().row_hover_bg
}
/// Selected table row / list item.
pub fn selection_bg() -> Color32 {
    Tokens::current().selection_bg
}
/// Primary text: headings and strong labels.
pub fn ink() -> Color32 {
    Tokens::current().ink
}
/// Body text and monospace values.
pub fn ink_dim() -> Color32 {
    Tokens::current().ink_dim
}
/// Secondary labels, table headers, muted states.
pub fn ink_faint() -> Color32 {
    Tokens::current().ink_faint
}
/// Hints and captions, the dimmest readable step.
pub fn ink_hint() -> Color32 {
    Tokens::current().ink_hint
}
/// Whether what is being drawn has the light palette: the window, or a
/// message editor with a theme of its own.
pub fn is_light() -> bool {
    drawn_palette() == Palette::Light
}

// ---------- the message editors' own theme (#2103) ----------

/// The palette of the message editor being drawn, while that is not the
/// window's: 0 none, 1 dark, 2 light. Only the thread that draws uses it.
#[cfg(not(test))]
fn editor() -> &'static AtomicU8 {
    static EDITOR: AtomicU8 = AtomicU8::new(0);
    &EDITOR
}

/// Tests draw on many threads at once, each with a palette of its own.
#[cfg(test)]
fn editor() -> &'static AtomicU8 {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex, PoisonError};
    static EDITORS: LazyLock<Mutex<HashMap<std::thread::ThreadId, &'static AtomicU8>>> =
        LazyLock::new(Default::default);
    EDITORS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(std::thread::current().id())
        .or_insert_with(|| Box::leak(Box::default()))
}

fn own_palette() -> Option<Palette> {
    match editor().load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(Palette::Dark),
        2 => Some(Palette::Light),
        _ => None,
    }
}

/// Draw with `palette` until the result is dropped.
fn draw_with(palette: Option<Palette>) -> DrawnWith {
    let before = own_palette();
    set_own_palette(palette);
    DrawnWith(before)
}

fn set_own_palette(palette: Option<Palette>) {
    let own = match palette {
        None => 0,
        Some(Palette::Light) => 2,
        Some(_) => 1,
    };
    editor().store(own, std::sync::atomic::Ordering::Relaxed);
}

/// The palette of what is being drawn.
pub fn drawn_palette() -> Palette {
    own_palette().unwrap_or_else(|| appearance().0)
}

/// Puts back the palette that was drawn with before.
#[must_use = "the palette only lasts as long as this"]
pub struct DrawnWith(Option<Palette>);

impl Drop for DrawnWith {
    fn drop(&mut self) {
        set_own_palette(self.0);
    }
}

/// Draw with the window's palette again: a menu or a tooltip opened from a
/// message editor belongs to the window.
pub fn as_window() -> DrawnWith {
    draw_with(None)
}

/// Draw the message editor that fills `rect` in the theme the user chose for
/// editors, until the result is dropped.
pub fn as_editor(ui: &mut egui::Ui, rect: egui::Rect) -> DrawnWith {
    let (theme, same_window, background) = crate::ui_prefs::with(|p| {
        (
            p.editor.theme,
            p.colors.background.is_none(),
            p.colors.editor_background,
        )
    });
    let own = editor_palette(theme, appearance().0, same_window);
    let before = draw_with(own);
    if let Some(palette) = own {
        let (t, ec) = (Tokens::for_palette(palette), editor_colours());
        let base = if palette == Palette::Light {
            egui::Visuals::light()
        } else {
            egui::Visuals::dark()
        };
        let surface = background.map_or(t.surface, |b| b.color());
        let v = ui.visuals_mut();
        v.dark_mode = base.dark_mode;
        v.extreme_bg_color = surface;
        v.faint_bg_color = t.zebra;
        v.override_text_color = Some(ec.text);
        v.weak_text_color = Some(ec.text);
        v.widgets.noninteractive.fg_stroke.color = ec.text;
        v.selection.bg_fill = t.selection_bg;
        v.selection.stroke.color = t.ink;
        v.text_cursor.stroke.color = base.text_cursor.stroke.color;
        ui.painter().rect_filled(rect, 0.0, surface);
    }
    before
}

/// The palette of the message editors, when it is not simply the window's.
/// `plain`: the window has its palette's own background.
fn editor_palette(
    theme: crate::ui_prefs::EditorTheme,
    window: Palette,
    plain: bool,
) -> Option<Palette> {
    use crate::ui_prefs::EditorTheme;
    let own = match theme {
        EditorTheme::Window => return None,
        EditorTheme::Light => Palette::Light,
        EditorTheme::Dark => Palette::Dark,
    };
    (own != window || !plain).then_some(own)
}

/// ui.target.method.* (Dark: shade 3, Light: shade 2 of the same swatch).
pub fn method_color(m: &str) -> Color32 {
    let m = m.to_ascii_uppercase();
    let light = is_light();
    match m.as_str() {
        "GET" | "OPTIONS" => c(if light { 0x87486F } else { METHOD_GET }),
        "POST" => c(if light { 0x4B44AE } else { METHOD_POST }),
        "" => {
            if light {
                c(0x4B4B4B)
            } else {
                c(MONO6)
            }
        }
        _ => c(if light { 0x2A828E } else { METHOD_OTHER }),
    }
}

#[expect(dead_code, reason = "no caller at present")]
pub fn status_color(s: &str) -> Color32 {
    // Burp's history table prints status codes in body ink in the light theme
    // (live 52685 window); the dark palette keeps its tinted codes.
    if is_light() {
        return c(0x2B2B2B);
    }
    if s.is_empty() {
        return c(MONO6);
    }
    if s.starts_with('2') {
        c(GOOD)
    } else if s.starts_with('3') {
        c(WARN)
    } else if s.starts_with('4') || s.starts_with('5') {
        c(BAD)
    } else {
        c(MONO6)
    }
}

/// Message-editor syntax colours (ui.editor.message.* in Light/DarkTheme.json).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorColours {
    pub first_line: Color32,
    pub header_name: Color32,
    pub header_value: Color32,
    pub text: Color32,
    pub line_numbers: Color32,
    pub current_line: Color32,
    pub gutter_border: Color32,
    pub param_name: Color32,
    pub param_value: Color32,
    pub tag_name: Color32,
    pub literal_string: Color32,
    /// Words of a body's language, `true` and `null` among them.
    pub keyword: Color32,
    pub comment: Color32,
    pub search_highlight: Color32,
}

pub fn editor_colours() -> EditorColours {
    let mut e = palette_editor_colours();
    crate::ui_prefs::with(|p| {
        let s = &p.syntax;
        let set = |slot: &mut Color32, v: Option<crate::ui_prefs::Rgb>| {
            if let Some(v) = v {
                *slot = v.color();
            }
        };
        set(&mut e.first_line, s.first_line);
        set(&mut e.header_name, s.header_name);
        set(&mut e.header_value, s.header_value);
        set(&mut e.param_name, s.param_name);
        set(&mut e.param_value, s.param_value);
        set(&mut e.literal_string, s.literal_string);
        set(&mut e.tag_name, s.tag_name);
        set(&mut e.keyword, s.keyword);
        set(&mut e.comment, s.comment);
        set(&mut e.line_numbers, p.colors.line_numbers);
        set(&mut e.gutter_border, p.colors.gutter_border);
        set(&mut e.search_highlight, p.colors.search_highlight);
        // Picked for the window's background, not for an editor's own.
        if let Some(t) = p.colors.text.filter(|_| own_palette().is_none()) {
            e.text = t.color();
        }
    });
    e
}

/// The palette's own editor colours, before the user's overrides.
pub fn palette_editor_colours() -> EditorColours {
    palette_colours(is_light())
}

fn palette_colours(light: bool) -> EditorColours {
    if light {
        EditorColours {
            first_line: c(0x141414),
            header_name: c(0x000075),
            header_value: c(0x202020),
            text: c(0x141414),
            line_numbers: c(0x787878),
            current_line: c(0xF0F0F0),
            gutter_border: c(0xDDDDDD),
            param_name: c(0x0000C0),
            param_value: c(0xA01010),
            tag_name: c(0xB000C0),
            literal_string: c(0x008000),
            keyword: c(0x7A3E00),
            comment: c(0x6A6A6A),
            search_highlight: c(0xFFFF00),
        }
    } else {
        EditorColours {
            first_line: c(0xD1E8F9),
            header_name: c(0xD1E8F9),
            header_value: c(0xBABABA),
            text: c(EDITOR_TEXT),
            line_numbers: c(0xA0A0A0),
            current_line: c(EDITOR_CUR_LINE),
            gutter_border: c(MONO2),
            param_name: c(0xBBCDFF),
            param_value: c(0xA5C35B),
            tag_name: c(0xE9C063),
            literal_string: c(0x93C763),
            keyword: c(0xF0A070),
            comment: c(0xA0A0A0),
            search_highlight: c(0x7A6A00),
        }
    }
}

/// ui.issue.* severity colours.
pub fn issue_colour(sev: &str) -> Color32 {
    if let Some(c) = severity_override(sev) {
        return c;
    }
    let light = is_light();
    match sev.to_ascii_lowercase().as_str() {
        "high" => c(if light { 0xD6213F } else { BAD }),
        "medium" => c(ORANGE),
        "low" => c(if light { 0x26649D } else { METHOD_OTHER }),
        _ => {
            if light {
                c(0xB0AFAF)
            } else {
                c(MONO6)
            }
        }
    }
}

pub fn apply(ctx: &egui::Context) {
    use_fonts(ctx, crate::ui_prefs::with(|p| p.editor_font.clone()));
    // The dark palette starts from the context's style; give it egui 0.29's
    // default button padding (0.37 widened it to 8x2).
    ctx.all_styles_mut(|s| s.spacing.button_padding = egui::vec2(4.0, 1.0));
    // egui 0.37 pads text edits by spacing.button_padding; 0.29 used 4x2.
    ctx.replace_widget_theme::<egui::widget_style::TextEditStyle>(TextEditMargin);
    let (p, d, f) = appearance();
    apply_as(ctx, p, d, f);
}

/// The default text edit style with egui 0.29's fixed 4x2 text margin in
/// place of the button padding egui 0.37 uses.
struct TextEditMargin;

impl egui::theme::StyleProvider<egui::widget_style::TextEditStyle> for TextEditMargin {
    fn style(
        &mut self,
        args: &egui::widget_style::StyleArgs<'_>,
    ) -> egui::widget_style::TextEditStyle {
        let mut s = egui::theme::StyleProvider::<egui::widget_style::TextEditStyle>::style(
            &mut egui::theme::DefaultStyle,
            args,
        );
        let pad = args.style.spacing.button_padding;
        let (dx, dy) = ((pad.x - 4.0).round() as i8, (pad.y - 2.0).round() as i8);
        let m = &mut s.atom_layout.frame.inner_margin;
        m.left -= dx;
        m.right -= dx;
        m.top -= dy;
        m.bottom -= dy;
        s
    }
}

/// The interface faces, unmodified, SIL Open Font License (`assets/fonts/`).
const ROBOTO: &[u8] = include_bytes!("../assets/fonts/Roboto.ttf");
const SOURCE_CODE_PRO: &[u8] = include_bytes!("../assets/fonts/SourceCodePro-Regular.ttf");

/// Roboto for interface text, Source Code Pro for messages and code, each ahead
/// of egui's own faces, which stay as fallbacks: a character drawn before is
/// still drawn. egui's proportional faces lack some arrows and symbols the UI
/// prints, and a missing glyph draws as a box. Hack (egui's monospace face) has
/// them, so it joins the proportional family as a last resort. Call once at
/// start-up: replacing the fonts rebuilds the glyph atlas. `code` goes ahead of
/// Source Code Pro.
pub(crate) fn install_fonts(ctx: &egui::Context, code: Option<egui::FontData>) {
    let mut fonts = egui::FontDefinitions::default();
    for (family, name, bytes) in [
        (egui::FontFamily::Proportional, "Roboto", ROBOTO),
        (
            egui::FontFamily::Monospace,
            "Source Code Pro",
            SOURCE_CODE_PRO,
        ),
    ] {
        fonts.font_data.insert(
            name.to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(bytes)),
        );
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, name.to_owned());
    }
    // Phosphor icon font (egui-phosphor): Burp's toolbar glyphs (globe,
    // terminal, search, gear, funnel, check) without drawing them by hand.
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional)
        && !family.iter().any(|name| name == "Hack")
    {
        family.push("Hack".to_owned());
    }
    if let Some(code) = code {
        let name = "The user's font".to_owned();
        fonts.font_data.insert(name.clone(), code.into());
        let family = fonts.families.entry(egui::FontFamily::Monospace);
        family.or_default().insert(0, name);
    }
    ctx.set_fonts(fonts);
}

/// The font file at `path`, for messages and code. An error says why it cannot
/// be used: the message views place characters on a grid, so each printable
/// ASCII character must have the same width.
pub fn read_code_font(path: &str) -> Result<egui::FontData, String> {
    use skrifa::MetadataProvider as _;
    const MAX_BYTES: u64 = 64 << 20;
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !size.is_file() || size.len() > MAX_BYTES {
        return Err("not a font file".into());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let widths: Option<Vec<f32>> = {
        let font = skrifa::FontRef::from_index(&bytes, 0)
            .map_err(|_| "not a TrueType or OpenType font")?;
        let at = skrifa::instance::LocationRef::default();
        let glyphs = font.glyph_metrics(skrifa::instance::Size::unscaled(), at);
        let chars = font.charmap();
        (' '..='~')
            .map(|c| glyphs.advance_width(chars.map(c)?))
            .collect()
    };
    let widths = widths.ok_or("the font lacks some of the ASCII characters")?;
    if widths[0] <= 0.0 || widths.iter().any(|w| *w != widths[0]) {
        return Err("the characters of this font differ in width; pick a monospaced one".into());
    }
    Ok(egui::FontData::from_owned(bytes))
}

/// The font file in use for messages and code.
static CODE_FONT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Put the fonts in force. A font file that cannot be used is said once, and
/// the built-in font stays.
fn use_fonts(ctx: &egui::Context, path: String) {
    let code = (!path.is_empty()).then(|| read_code_font(&path));
    let code = match code {
        Some(Err(why)) => {
            webprobe_core::notice::toast(
                webprobe_core::notice::Level::Warn,
                format!("The font {path} is not used: {why}"),
            );
            None
        }
        read => read.and_then(Result::ok),
    };
    install_fonts(ctx, code);
    *CODE_FONT.lock().unwrap_or_else(|p| p.into_inner()) = path;
}

// ---------- design tokens (M-01) ----------

/// Spacing scale (logical pixels).
pub const SPACE_XS: f32 = 4.0;
pub const SPACE_S: f32 = 8.0;
pub const SPACE_M: f32 = 12.0;
/// Typography scale.
pub const FONT_H1: f32 = 18.0;
pub const FONT_BODY: f32 = 13.0;
pub const FONT_SMALL: f32 = 11.0;
/// `display.http_message_display.font_size` (UserDefaults.json) = 13.
pub const FONT_MONO: f32 = 13.0;

/// Named colours that had no token (kept here so widgets never inline hex).
pub const URL_KEY: u32 = 0xBBCDFF;
pub const URL_VALUE: u32 = 0xA5C35B;
pub const SELECTION_SUBTLE: u32 = 0x1A2250;

/// UI density.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Density {
    Compact,
    Comfortable,
}

impl Density {
    pub fn parse(s: &str) -> Self {
        match s {
            "compact" => Density::Compact,
            _ => Density::Comfortable,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Density::Compact => "compact",
            Density::Comfortable => "comfortable",
        }
    }
    /// Height of one table row / list item.
    pub fn row_height(self) -> f32 {
        match self {
            Density::Compact => 20.0,
            Density::Comfortable => 26.0,
        }
    }
}

/// Colour palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Palette {
    Dark,
    Light,
    HighContrast,
}

impl Palette {
    pub fn parse(s: &str) -> Self {
        match s {
            "light" => Palette::Light,
            // Project files have the label, theme files the name.
            "high_contrast" | "high contrast" => Palette::HighContrast,
            _ => Palette::Dark,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Palette::Dark => "dark",
            Palette::Light => "light",
            Palette::HighContrast => "high contrast",
        }
    }
    fn panel_fill(self) -> Color32 {
        match self {
            Palette::Dark => c(MONO1),
            Palette::Light => Color32::from_rgb(0xFB, 0xFB, 0xFB),
            Palette::HighContrast => Color32::from_rgb(0x00, 0x00, 0x00),
        }
    }
    fn editor_bg(self) -> Color32 {
        match self {
            Palette::Dark => c(MONO1X),
            Palette::Light => Color32::from_rgb(0xFF, 0xFF, 0xFF),
            Palette::HighContrast => Color32::from_rgb(0x00, 0x00, 0x00),
        }
    }
    fn text(self) -> Color32 {
        match self {
            Palette::Dark => c(EDITOR_TEXT),
            Palette::Light => Color32::from_rgb(0x2B, 0x2B, 0x2B),
            Palette::HighContrast => Color32::from_rgb(0xFF, 0xFF, 0xFF),
        }
    }
    fn faint_bg(self) -> Color32 {
        match self {
            Palette::Dark => c(EDITOR_CUR_LINE),
            Palette::Light => Color32::from_rgb(0xF0, 0xF0, 0xF0),
            Palette::HighContrast => Color32::from_rgb(0x1A, 0x1A, 0x1A),
        }
    }
    fn widget_bg(self) -> Color32 {
        match self {
            Palette::Dark => c(MONO3),
            Palette::Light => Color32::from_rgb(0xFF, 0xFF, 0xFF),
            Palette::HighContrast => Color32::from_rgb(0x3A, 0x3A, 0x3A),
        }
    }
    fn border(self) -> Color32 {
        match self {
            Palette::Dark => c(MONO2),
            Palette::Light => Color32::from_rgb(0xC9, 0xC9, 0xC9),
            Palette::HighContrast => Color32::from_rgb(0xFF, 0xFF, 0xFF),
        }
    }
}

/// The light palette's scroll bars (#1669): grey thumbs in their own gutter.
///
/// egui draws a solid bar's thumb in the widget text colour, which is near
/// black here, and applies the opacities only to floating bars. So the bars
/// are floating ones that keep the full width and their own gutter (nothing
/// overlays the content), which lets the opacity turn the thumb grey.
fn light_scroll_bars(scroll: &mut egui::style::ScrollStyle) {
    const WIDTH: f32 = 8.0;
    scroll.floating = true;
    scroll.bar_width = WIDTH;
    scroll.floating_width = WIDTH;
    scroll.floating_allocated_width = WIDTH + scroll.bar_inner_margin + scroll.bar_outer_margin;
    scroll.dormant_handle_opacity = 0.3;
    scroll.active_handle_opacity = 0.3;
    scroll.interact_handle_opacity = 0.6;
    scroll.dormant_background_opacity = 0.0;
    scroll.active_background_opacity = 0.0;
    scroll.interact_background_opacity = 0.0;
}

/// The font scale the context's zoom factor currently carries (context data).
#[derive(Clone, Copy)]
struct ZoomScale(f32);

/// Make the Font size setting scale everything (#1701): it is applied as
/// egui's zoom factor, so text with a size in points, icons, rows and spacing
/// all grow together.
///
/// The effective zoom is `font_scale` times the user's own keyboard zoom
/// (Ctrl+Plus, Ctrl+Minus). Ctrl+0 returns to the font scale alone. The zoom
/// is set only when the scale changes, and not while a pointer button is
/// down, so dragging the setting does not move the widget under the pointer.
fn apply_zoom(ctx: &egui::Context, font_scale: f32) {
    let font_scale = font_scale.clamp(0.7, 2.0);
    let id = egui::Id::unique("theme_zoom_font_scale");
    let carried = ctx
        .data(|d| d.get_temp::<ZoomScale>(id))
        .map_or(1.0, |z| z.0);
    // egui's own Ctrl+0 sets the zoom to exactly 1.0 for the next frame.
    // Note that, so the font scale is put back on top of it.
    let reset = ctx.options(|o| o.zoom_with_keyboard)
        && ctx.input(|i| {
            i.raw.events.iter().any(|e| {
                matches!(e, egui::Event::Key { key: egui::Key::Num0, pressed: true, modifiers, .. }
                    if modifiers.matches_logically(egui::Modifiers::COMMAND))
            })
        });
    if reset {
        ctx.data_mut(|d| d.insert_temp(id, ZoomScale(1.0)));
        ctx.request_repaint();
        return;
    }
    if carried == font_scale || ctx.input(|i| i.pointer.any_down()) {
        return;
    }
    let zoom = ctx.zoom_factor() / carried * font_scale;
    if zoom.is_finite() && zoom > 0.0 {
        ctx.set_zoom_factor(zoom);
        ctx.data_mut(|d| d.insert_temp(id, ZoomScale(font_scale)));
        ctx.request_repaint();
    }
}

/// Apply the full appearance (M-01/M-05): palette, density and font scale.
///
/// The font scale is the zoom factor, not a multiplier on the text styles:
/// multiplying both would scale styled text twice.
pub fn apply_as(ctx: &egui::Context, palette: Palette, density: Density, font_scale: f32) {
    apply_zoom(ctx, font_scale);
    let mut sty = (*ctx.global_style()).clone();
    sty.spacing.item_spacing = egui::vec2(SPACE_S, SPACE_S);
    // A scroll bar you can actually see: egui's default floats over the content
    // and is nearly invisible on a dark palette. Ours allocates its own gutter.
    sty.spacing.scroll.floating = false;
    sty.spacing.scroll.bar_width = 12.0;
    sty.spacing.scroll.handle_min_length = 32.0;
    sty.spacing.scroll.bar_inner_margin = 2.0;
    sty.spacing.scroll.bar_outer_margin = 2.0;
    sty.spacing.button_padding = egui::vec2(SPACE_S, SPACE_XS);
    sty.spacing.window_margin = egui::Margin::symmetric(SPACE_M as i8, SPACE_M as i8);
    if palette == Palette::Dark {
        // The dark palette keeps the original Burp-derived styling.
        let mut dark = (*ctx.global_style()).clone();
        let v = &mut dark.visuals;
        *v = egui::Visuals::dark();
        v.panel_fill = c(MONO1);
        v.window_fill = c(MONO1);
        v.extreme_bg_color = c(MONO1);
        v.faint_bg_color = c(EDITOR_CUR_LINE);
        v.selection.bg_fill = c(SEL_BG);
        v.selection.stroke.color = c(MONO7);
        v.override_text_color = Some(c(EDITOR_TEXT));
        v.window_stroke = egui::Stroke::new(1.0, c(MONO2));
        v.widgets.noninteractive.bg_fill = c(MONO2);
        v.widgets.noninteractive.bg_stroke = egui::Stroke::new(0.5, c(MONO3));
        v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, c(EDITOR_TEXT));
        v.widgets.inactive.bg_fill = c(MONO3);
        v.widgets.inactive.bg_stroke = egui::Stroke::new(0.5, c(MONO4));
        v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, c(MONO6));
        v.widgets.hovered.bg_fill = c(MONO4);
        v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, c(MONO7));
        v.widgets.active.bg_fill = c(ORANGE_1);
        v.widgets.active.fg_stroke = egui::Stroke::new(1.0, c(MONO7));
        v.hyperlink_color = c(ORANGE_5);
        dark.text_styles = base_text_styles();
        // The light palette paints scroll handles in the widget fill; the
        // others keep egui's text-coloured handle.
        dark.spacing.scroll.foreground_color = true;
        sty = dark;
    } else {
        sty.spacing.scroll.foreground_color = true;
        let v = &mut sty.visuals;
        *v = if palette == Palette::HighContrast {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = palette.panel_fill();
        v.window_fill = palette.panel_fill();
        v.extreme_bg_color = palette.editor_bg();
        v.faint_bg_color = palette.faint_bg();
        v.override_text_color = Some(palette.text());
        v.window_stroke = egui::Stroke::new(1.0, palette.border());
        v.widgets.noninteractive.bg_fill = palette.faint_bg();
        v.widgets.noninteractive.bg_stroke = egui::Stroke::new(0.5, palette.border());
        v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, palette.text());
        v.widgets.inactive.bg_fill = palette.widget_bg();
        v.widgets.inactive.bg_stroke = egui::Stroke::new(0.5, palette.border());
        v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, palette.text());
        v.widgets.hovered.bg_fill = palette.faint_bg();
        v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, palette.text());
        v.widgets.active.bg_fill = c(ORANGE_1);
        v.widgets.active.fg_stroke = egui::Stroke::new(1.0, c(MONO7));
        v.hyperlink_color = c(ORANGE_5);
        if palette == Palette::Light {
            // egui paints a scroll handle in the text colour by default,
            // which made every light-palette scroll bar a near-black slab
            // (#1669). Paint it in the widget fill instead, a mid grey on
            // the white track, as Burp's light theme does.
            sty.spacing.scroll.foreground_color = false;
            v.widgets.inactive.bg_fill = Color32::from_rgb(0xCD, 0xCD, 0xCD);
            v.widgets.hovered.bg_fill = Color32::from_rgb(0xB4, 0xB4, 0xB4);
            // egui's stock light selection is a saturated blue that fights the
            // orange accent; use Burp's pale selection tint with dark ink.
            let t = Tokens::for_palette(palette);
            v.selection.bg_fill = t.selection_bg;
            v.selection.stroke = egui::Stroke::new(1.0, t.ink);
            // Strong text (egui's widgets.active text colour) is ui.text.header
            // black in Burp's light theme, not white.
            v.widgets.active.fg_stroke = egui::Stroke::new(1.0, t.ink);
            // ui.text.link = primary[1] (LightTheme.json).
            v.hyperlink_color = c(0xAD5B28);
            // Burp's light scroll bars are thin grey thumbs, not ink-black.
            light_scroll_bars(&mut sty.spacing.scroll);
        }
        sty.text_styles = base_text_styles();
    }
    let prefs = crate::ui_prefs::get();
    customize_visuals(&mut sty.visuals, &prefs);
    // egui 0.37 changed these widget defaults; keep the egui 0.29 look.
    // Square corners are the user's choice (Settings > Appearance).
    let radius = if prefs.square_corners {
        0
    } else {
        prefs.feel.corner_radius
    };
    let (r2, r3) = if prefs.square_corners {
        (0, 0)
    } else {
        (radius, radius.saturating_add(1))
    };
    let w = &mut sty.visuals.widgets;
    w.noninteractive.corner_radius = egui::CornerRadius::same(r2);
    w.inactive.corner_radius = egui::CornerRadius::same(r2);
    w.hovered.corner_radius = egui::CornerRadius::same(r3);
    w.active.corner_radius = egui::CornerRadius::same(r2);
    w.open.corner_radius = egui::CornerRadius::same(r2);
    if prefs.square_corners {
        sty.visuals.window_corner_radius = egui::CornerRadius::ZERO;
        sty.visuals.menu_corner_radius = egui::CornerRadius::ZERO;
    } else if radius != crate::ui_prefs::Feel::default().corner_radius {
        sty.visuals.window_corner_radius = egui::CornerRadius::same(radius.saturating_mul(2));
        sty.visuals.menu_corner_radius = egui::CornerRadius::same(radius.saturating_mul(2));
    }
    w.hovered.expansion = 1.0;
    w.active.expansion = 1.0;
    if palette != Palette::Light {
        // Button fills of egui 0.29's Visuals::dark().
        w.inactive.weak_bg_fill = Color32::from_gray(60);
        w.hovered.weak_bg_fill = Color32::from_gray(70);
        w.active.weak_bg_fill = Color32::from_gray(55);
    }
    // The user's control colours go on last, over the fills above.
    if let Some(b) = prefs.colors.button {
        w.inactive.bg_fill = b.color();
        w.inactive.weak_bg_fill = b.color();
    }
    if let Some(h) = prefs.colors.button_hover {
        w.hovered.bg_fill = h.color();
        w.hovered.weak_bg_fill = h.color();
    }
    // egui 0.29 rasterised glyphs unhinted, at whole-pixel positions, with
    // alpha = coverage^0.55 (matched by ink density against 0.29 shots), and
    // drew hint text in override_text_color (always set here), not dimmed.
    sty.visuals.text_options.color_transfer_function =
        egui::epaint::FontColorTransferFunction::Gamma(0.55);
    sty.visuals.text_options.font_hinting = false;
    sty.visuals.text_options.subpixel_binning = false;
    sty.visuals.weak_text_color = Some(sty.visuals.text_color());
    sty.animation_time = 1.0 / 12.0;
    sty.interaction.resize_grab_radius_side = 5.0;
    // Density applies in every palette.
    let row = density.row_height();
    sty.spacing.interact_size = egui::vec2(row, row);
    customize_feel(&mut sty, &prefs.feel);
    ctx.set_global_style(sty);
}

/// The user's shape, spacing and motion choices on egui's style. The
/// defaults change nothing.
fn customize_feel(sty: &mut egui::Style, feel: &crate::ui_prefs::Feel) {
    let v = &mut sty.visuals;
    if (feel.border_width - 1.0).abs() > f32::EPSILON {
        let k = feel.border_width;
        v.window_stroke.width *= k;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.bg_stroke.width *= k;
        }
    }
    if !feel.shadows {
        v.window_shadow = egui::epaint::Shadow::NONE;
        v.popup_shadow = egui::epaint::Shadow::NONE;
    }
    if !feel.cursor_blink {
        v.text_cursor.blink = false;
    }
    if (feel.cursor_width - 2.0).abs() > f32::EPSILON {
        v.text_cursor.stroke.width = feel.cursor_width;
    }
    if (feel.spacing - 1.0).abs() > f32::EPSILON {
        sty.spacing.item_spacing *= feel.spacing;
        sty.spacing.button_padding *= feel.spacing;
    }
    if let Some(w) = feel.scrollbar_width {
        sty.spacing.scroll.bar_width = w;
        // The light palette's bars keep one width and their own gutter.
        if sty.spacing.scroll.floating_allocated_width > 0.0 {
            sty.spacing.scroll.floating_width = w;
            sty.spacing.scroll.floating_allocated_width =
                w + sty.spacing.scroll.bar_inner_margin + sty.spacing.scroll.bar_outer_margin;
        }
    }
    if feel.floating_scrollbars {
        // Over the content, thin until the pointer is near.
        let stock = egui::style::ScrollStyle::floating();
        sty.spacing.scroll.floating = true;
        sty.spacing.scroll.floating_width = stock.floating_width;
        sty.spacing.scroll.floating_allocated_width = 0.0;
    }
    if !feel.animations {
        sty.animation_time = 0.0;
    }
    // Set every frame (the style carries over between frames), so a value
    // put back to its default takes effect too.
    sty.interaction.tooltip_delay = feel.tooltip_delay;
    if feel.hand_cursor {
        sty.visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
    }
    if !feel.button_frames {
        sty.visuals.button_frame = false;
    }
    if feel.slider_fill {
        sty.visuals.slider_trailing_fill = true;
    }
    sty.spacing.indent = feel.indent;
    sty.spacing.icon_width = feel.checkbox_size;
    // egui's inner mark is 8 of 14 px.
    sty.spacing.icon_width_inner = feel.checkbox_size * 8.0 / 14.0;
    sty.scroll_animation = if feel.smooth_scrolling {
        egui::style::ScrollAnimation::default()
    } else {
        egui::style::ScrollAnimation::none()
    };
    sty.interaction.resize_grab_radius_side = feel.splitter_grab;
    sty.visuals.widgets.hovered.expansion = feel.hover_grow;
    sty.visuals.widgets.active.expansion = feel.hover_grow;
}

/// The user's accent and colour overrides on egui's own visuals.
fn customize_visuals(v: &mut egui::Visuals, prefs: &crate::ui_prefs::UiPrefs) {
    let colors = &prefs.colors;
    if let Some(bg) = colors.background {
        // Widget fills follow the chosen background, a step towards the
        // text colour each, so buttons, fields and check boxes stay visible
        // on any background and with any palette underneath.
        let bg = bg.color();
        let ink = colors.text.map_or_else(|| contrast_ink(bg), |t| t.color());
        v.dark_mode = luminance(bg) < 0.5;
        v.panel_fill = bg;
        v.window_fill = bg;
        v.extreme_bg_color = mix(bg, ink, 0.03);
        v.faint_bg_color = mix(bg, ink, 0.05);
        v.widgets.noninteractive.bg_fill = mix(bg, ink, 0.05);
        v.widgets.inactive.bg_fill = mix(bg, ink, 0.12);
        v.widgets.inactive.weak_bg_fill = mix(bg, ink, 0.12);
        v.widgets.hovered.bg_fill = mix(bg, ink, 0.2);
        v.widgets.hovered.weak_bg_fill = mix(bg, ink, 0.2);
        v.widgets.open.bg_fill = mix(bg, ink, 0.16);
        v.widgets.open.weak_bg_fill = mix(bg, ink, 0.16);
        if colors.text.is_none() {
            v.override_text_color = Some(ink);
            v.widgets.noninteractive.fg_stroke.color = ink;
            v.widgets.inactive.fg_stroke.color = ink;
            v.widgets.hovered.fg_stroke.color = ink;
        }
    }
    if let Some(text) = colors.text {
        v.override_text_color = Some(text.color());
        v.widgets.noninteractive.fg_stroke.color = text.color();
        v.widgets.inactive.fg_stroke.color = text.color();
    }
    if let Some(border) = colors.border {
        v.window_stroke.color = border.color();
        v.widgets.noninteractive.bg_stroke.color = border.color();
        v.widgets.inactive.bg_stroke.color = border.color();
    }
    if let Some(sel) = colors.selection {
        v.selection.bg_fill = sel.color();
    }
    if let Some(accent) = prefs.accent {
        v.widgets.active.bg_fill = accent.color();
        v.hyperlink_color = accent.color();
    }
    if let Some(link) = colors.link {
        v.hyperlink_color = link.color();
    }
    if let Some(t) = colors.selected_text {
        v.selection.stroke.color = t.color();
    }
    if let Some(z) = colors.zebra {
        v.faint_bg_color = z.color();
    }
    if let Some(e) = colors.editor_background {
        v.extreme_bg_color = e.color();
    }
    if let Some(w) = colors.window_background {
        v.window_fill = w.color();
    }
    if let Some(t) = colors.text_cursor {
        v.text_cursor.stroke.color = t.color();
    }
    if let Some(w) = colors.warning {
        v.warn_fg_color = w.color();
    }
    if let Some(e) = colors.error {
        v.error_fg_color = e.color();
    }
}

fn base_text_styles() -> std::collections::BTreeMap<egui::TextStyle, egui::FontId> {
    // The user's per-style sizes (Settings > Appearance), 1x by default.
    let f = crate::ui_prefs::with(|p| p.fonts.clone());
    [
        (
            egui::TextStyle::Heading,
            egui::FontId::proportional(FONT_H1 * f.heading_scale),
        ),
        (egui::TextStyle::Body, egui::FontId::proportional(FONT_BODY)),
        (
            egui::TextStyle::Button,
            egui::FontId::proportional(FONT_BODY * f.button_scale),
        ),
        (
            egui::TextStyle::Small,
            egui::FontId::proportional(FONT_SMALL * f.small_scale),
        ),
        (
            egui::TextStyle::Monospace,
            egui::FontId::monospace(mono_size()),
        ),
    ]
    .into()
}

// ---------- live appearance state (M-05) ----------

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32};

// Burp default: user_options.display.user_interface.look_and_feel = Light (UserDefaults.json).
static PALETTE: AtomicU8 = AtomicU8::new(1); // 0 dark, 1 light, 2 high contrast
/// Use the desktop's light or dark mode, and [`PALETTE`] only where that is
/// not known (#2103). Burp's default since 2026.12.4.
static FOLLOW_SYSTEM: AtomicBool = AtomicBool::new(true);
// Burp's Swing UI is compact: ~20 px rows and menu items.
static DENSITY: AtomicU8 = AtomicU8::new(0); // 0 compact, 1 comfortable
static FONT_SCALE_BITS: AtomicU32 = AtomicU32::new(1.0f32.to_bits());

/// The palette the user chose, whatever the desktop's mode is.
pub fn chosen_palette() -> Palette {
    match PALETTE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Palette::Light,
        2 => Palette::HighContrast,
        _ => Palette::Dark,
    }
}

pub fn follows_system() -> bool {
    FOLLOW_SYSTEM.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_follow_system(follow: bool) {
    FOLLOW_SYSTEM.store(follow, std::sync::atomic::Ordering::Relaxed);
}

fn palette_in_use(chosen: Palette, follow: bool, system: Option<Palette>) -> Palette {
    system.filter(|_| follow).unwrap_or(chosen)
}

/// The appearance in use: the palette is the desktop's while that is
/// followed.
pub fn appearance() -> (Palette, Density, f32) {
    let palette = palette_in_use(
        chosen_palette(),
        follows_system(),
        crate::system_theme::is_dark().map(|dark| match dark {
            true => Palette::Dark,
            false => Palette::Light,
        }),
    );
    let density = match DENSITY.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Density::Compact,
        _ => Density::Comfortable,
    };
    let scale =
        f32::from_bits(FONT_SCALE_BITS.load(std::sync::atomic::Ordering::Relaxed)).clamp(0.7, 2.0);
    (palette, density, scale)
}

pub fn set_appearance(palette: Palette, density: Density, font_scale: f32) {
    PALETTE.store(
        match palette {
            Palette::Dark => 0,
            Palette::Light => 1,
            Palette::HighContrast => 2,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
    DENSITY.store(
        match density {
            Density::Compact => 0,
            Density::Comfortable => 1,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
    FONT_SCALE_BITS.store(
        font_scale.clamp(0.7, 2.0).to_bits(),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Apply the live appearance (call once per frame; cheap).
pub fn apply_current(ctx: &egui::Context) {
    crate::system_theme::from_window(ctx);
    let (palette, density, scale) = appearance();
    // Called every frame. Rebuilding the style clones it, rebuilds every
    // colour and text style and makes egui recompute what depends on it, so
    // it only runs when an input changed, or when something else replaced
    // the style since this last set it.
    let key = (palette as u8, density as u8, scale.to_bits());
    let style_ptr = std::sync::Arc::as_ptr(&ctx.global_style()) as usize;
    {
        let last = LAST_APPLIED.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((k, p, ptr)) = last.as_ref()
            && *k == key
            && *ptr == style_ptr
            // Compared where they are: a copy of them here was made and
            // dropped every frame (#1684).
            && crate::ui_prefs::with(|now| p == now)
        {
            return;
        }
    }
    let prefs = crate::ui_prefs::get();
    if *CODE_FONT.lock().unwrap_or_else(|p| p.into_inner()) != prefs.editor_font {
        use_fonts(ctx, prefs.editor_font.clone());
    }
    apply_as(ctx, palette, density, scale);
    webprobe_core::ext_calls::set_dark_theme(ctx.global_style().visuals.dark_mode);
    let style_ptr = std::sync::Arc::as_ptr(&ctx.global_style()) as usize;
    *LAST_APPLIED.lock().unwrap_or_else(|p| p.into_inner()) = Some((key, prefs, style_ptr));
}

/// What [`apply_current`] last applied: the appearance, the UI preferences
/// and the style it set (by address).
type Applied = ((u8, u8, u32), crate::ui_prefs::UiPrefs, usize);
static LAST_APPLIED: std::sync::Mutex<Option<Applied>> = std::sync::Mutex::new(None);

/// Where a floating window opens when it has no better place: below the menu
/// and tab rows and a little in from the left. Without a position egui 0.37
/// puts new windows in the top-left corner, over the menu bar.
pub fn window_pos(ctx: &egui::Context) -> egui::Pos2 {
    let r = ctx.content_rect();
    egui::pos2(r.left() + 60.0, r.top() + 96.0)
}

/// The names of the row highlights, in Burp's menu order.
pub const HIGHLIGHT_NAMES: [&str; 9] = [
    "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Pink", "Magenta", "Gray",
];

/// The background and text colour of highlight `k`, in Burp's menu order
/// (ui.highlight.0..8, LightTheme.json).
pub fn highlight_colours(k: u8) -> (egui::Color32, egui::Color32) {
    let (bg, fg) = match k {
        0 => (0xFF6464, 0xFFFFFF),
        1 => (0xFFC864, 0x000000),
        2 => (0xFFFF64, 0x000000),
        3 => (0x64FF64, 0x000000),
        4 => (0x64FFFF, 0x000000),
        5 => (0x6464FF, 0xFFFFFF),
        6 => (0xFFC8C8, 0x000000),
        7 => (0xFF64FF, 0x000000),
        _ => (0xB4B4B4, 0x000000),
    };
    (c(bg), c(fg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_editor_has_its_own_palette_only_where_that_differs_from_the_window() {
        use crate::ui_prefs::EditorTheme;
        let own = |theme, window, plain| editor_palette(theme, window, plain);
        assert_eq!(own(EditorTheme::Window, Palette::Dark, true), None);
        assert_eq!(own(EditorTheme::Window, Palette::Light, false), None);
        assert_eq!(own(EditorTheme::Light, Palette::Light, true), None);
        assert_eq!(
            own(EditorTheme::Light, Palette::Dark, true),
            Some(Palette::Light)
        );
        assert_eq!(
            own(EditorTheme::Dark, Palette::HighContrast, true),
            Some(Palette::Dark)
        );
        // A light window the user gave another background says nothing about
        // what a light editor looks like.
        assert_eq!(
            own(EditorTheme::Light, Palette::Light, false),
            Some(Palette::Light)
        );
    }

    /// Run `frames` frames that apply the appearance with this font scale.
    fn frames_at(ctx: &egui::Context, font_scale: f32, frames: usize) {
        for _ in 0..frames {
            ctx.run_ui(egui::RawInput::default(), |ui| {
                apply_as(ui.ctx(), Palette::Light, Density::Compact, font_scale);
            })
            .drop_without_applying_deltas();
        }
    }

    fn body_size(ctx: &egui::Context) -> f32 {
        ctx.global_style().text_styles[&egui::TextStyle::Body].size
    }

    #[test]
    fn the_default_font_scale_leaves_the_zoom_at_one() {
        let ctx = egui::Context::default();
        frames_at(&ctx, 1.0, 3);
        assert_eq!(ctx.zoom_factor(), 1.0);
        assert_eq!(ctx.pixels_per_point(), 1.0);
    }

    #[test]
    fn a_larger_font_scale_sets_the_zoom_and_not_the_text_styles() {
        let ctx = egui::Context::default();
        frames_at(&ctx, 1.0, 2);
        let body = body_size(&ctx);
        let heading = ctx.global_style().text_styles[&egui::TextStyle::Heading].size;
        frames_at(&ctx, 1.3, 3);
        assert!((ctx.zoom_factor() - 1.3).abs() < 1e-6);
        // Styled text is scaled by the zoom alone, not a second time.
        assert_eq!(body_size(&ctx), body);
        assert_eq!(
            ctx.global_style().text_styles[&egui::TextStyle::Heading].size,
            heading
        );
        // Back to the default: the zoom returns to exactly 1.
        frames_at(&ctx, 1.0, 3);
        assert!((ctx.zoom_factor() - 1.0).abs() < 1e-6);
    }

    #[test]
    fn the_font_scale_multiplies_the_users_own_zoom() {
        let ctx = egui::Context::default();
        frames_at(&ctx, 1.0, 2);
        // The user zooms with the keyboard (egui sets the factor itself).
        ctx.set_zoom_factor(1.5);
        frames_at(&ctx, 1.0, 2);
        assert!((ctx.zoom_factor() - 1.5).abs() < 1e-6);
        frames_at(&ctx, 1.2, 3);
        assert!((ctx.zoom_factor() - 1.8).abs() < 1e-5);
        // An unchanged scale never touches the zoom again.
        ctx.set_zoom_factor(2.0);
        frames_at(&ctx, 1.2, 3);
        assert!((ctx.zoom_factor() - 2.0).abs() < 1e-6);
    }

    #[test]
    fn ctrl_zero_returns_to_the_font_scale() {
        let ctx = egui::Context::default();
        frames_at(&ctx, 1.25, 3);
        ctx.set_zoom_factor(1.6);
        frames_at(&ctx, 1.25, 2);
        let raw = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Num0,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::COMMAND,
            }],
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| {
            apply_as(ui.ctx(), Palette::Light, Density::Compact, 1.25);
        })
        .drop_without_applying_deltas();
        frames_at(&ctx, 1.25, 3);
        assert!((ctx.zoom_factor() - 1.25).abs() < 1e-6);
    }

    /// Every non-ASCII character the UI prints. Add one here when you print a new one.
    const UI_GLYPHS: &[char] = &[
        '\u{2192}', // right arrow
        '\u{2014}', // em dash
        '\u{2026}', // ellipsis
        '\u{00B7}', // middle dot
        '\u{00D7}', // multiplication sign
        '\u{2191}', // up arrow
        '\u{2193}', // down arrow
        '\u{25BE}', // small down triangle
        '\u{2195}', // up-down arrow (table sort hint)
        '\u{25BC}', // down triangle (table sort arrow)
        '\u{2699}', // gear (Proxy settings tab, search options)
        '\u{25BD}', // filter funnel stand-in
        '\u{25B4}', // small up triangle (Inspector collapse)
        '\u{203A}', // single right angle quote (Inspector row)
        '\u{2190}', // left arrow
    ];

    fn missing(ctx: &egui::Context) -> Vec<char> {
        // Fonts are (re)built at the start of a pass.
        ctx.run_ui(egui::RawInput::default(), |_| {})
            .drop_without_applying_deltas();
        let font = egui::FontId::proportional(13.0);
        ctx.fonts_mut(|f| {
            UI_GLYPHS
                .iter()
                .copied()
                .filter(|&c| !f.has_glyph(&font, c))
                .collect()
        })
    }

    #[test]
    fn every_glyph_the_ui_prints_can_be_drawn() {
        let stock = egui::Context::default();
        eprintln!("missing with egui's stock fonts: {:?}", missing(&stock));
        let ctx = egui::Context::default();
        install_fonts(&ctx, None);
        let missing = missing(&ctx);
        assert!(missing.is_empty(), "these would draw as boxes: {missing:?}");
    }

    /// Table numbers line up and their columns fit a known count of digits;
    /// the message views place characters on a fixed grid.
    #[test]
    fn digits_share_a_width_and_code_is_monospaced() {
        let ctx = egui::Context::default();
        install_fonts(&ctx, None);
        ctx.run_ui(egui::RawInput::default(), |_| {})
            .drop_without_applying_deltas();
        ctx.fonts_mut(|f| {
            for (font, chars) in [
                (egui::FontId::proportional(13.0), '0'..='9'),
                (egui::FontId::monospace(13.0), ' '..='~'),
            ] {
                let first = f.glyph_width(&font, *chars.start());
                assert!(first > 0.0);
                for ch in chars {
                    let w = f.glyph_width(&font, ch);
                    assert!((w - first).abs() < 0.01, "{font:?} {ch:?}: {w} vs {first}");
                }
            }
        });
    }

    #[test]
    fn only_a_monospaced_font_file_is_taken_for_messages() {
        let fonts = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/fonts/");
        let read = |name: &str| read_code_font(&format!("{fonts}{name}"));
        let code = read("SourceCodePro-Regular.ttf").unwrap();
        assert!(read("Roboto.ttf").unwrap_err().contains("monospaced"));
        assert!(read("README.md").unwrap_err().contains("not a TrueType"));
        assert!(read("").is_err() && read("none.ttf").is_err());
        // One that is taken draws the messages, and loses no character.
        let ctx = egui::Context::default();
        install_fonts(&ctx, Some(code));
        assert!(missing(&ctx).is_empty());
    }

    /// Text drawn before the bundled faces is still drawn.
    #[test]
    fn the_bundled_faces_drop_no_character_of_the_stock_fonts() {
        let stock = egui::Context::default();
        let ours = egui::Context::default();
        install_fonts(&ours, None);
        for ctx in [&stock, &ours] {
            ctx.run_ui(egui::RawInput::default(), |_| {})
                .drop_without_applying_deltas();
        }
        for font in [
            egui::FontId::proportional(13.0),
            egui::FontId::monospace(13.0),
        ] {
            let drawn = |ctx: &egui::Context, c| ctx.fonts_mut(|f| f.has_glyph(&font, c));
            let lost: Vec<char> = ('\u{21}'..='\u{ffff}')
                .filter(|&c| drawn(&stock, c) && !drawn(&ours, c))
                .collect();
            assert!(lost.is_empty(), "{font:?}: {lost:?}");
        }
    }

    /// Dark must stay pixel-identical to the constants the UI was built on.
    #[test]
    fn dark_tokens_equal_the_legacy_constants() {
        let t = Tokens::for_palette(Palette::Dark);
        assert_eq!(t.chrome, c(MONO1));
        assert_eq!(t.chrome_alt, c(MONO1X));
        assert_eq!(t.surface, c(MONO1X));
        assert_eq!(t.header_bg, c(MONO1X));
        assert_eq!(t.line, c(MONO2));
        assert_eq!(t.line_strong, c(MONO3));
        assert_eq!(t.zebra, c(ZEBRA));
        assert_eq!(t.row_hover_bg, c(0x46494B));
        assert_eq!(t.selection_bg, c(SEL_BG));
        assert_eq!(t.ink, c(MONO7));
        assert_eq!(t.ink_dim, c(EDITOR_TEXT));
        assert_eq!(t.ink_faint, c(MONO6));
        assert_eq!(t.ink_hint, c(MONO4));
        assert_eq!(t.header_ink, c(HEADER_BLUE));
        assert_eq!(t.editor_ink, c(EDITOR_TEXT));
    }

    #[test]
    fn light_tokens_differ_from_dark_where_the_ui_flips() {
        let dark = Tokens::for_palette(Palette::Dark);
        let light = Tokens::for_palette(Palette::Light);
        for (name, d, l) in [
            ("chrome", dark.chrome, light.chrome),
            ("surface", dark.surface, light.surface),
            ("ink", dark.ink, light.ink),
            ("ink_dim", dark.ink_dim, light.ink_dim),
            ("ink_faint", dark.ink_faint, light.ink_faint),
            ("line", dark.line, light.line),
            ("row_hover_bg", dark.row_hover_bg, light.row_hover_bg),
            ("header_ink", dark.header_ink, light.header_ink),
        ] {
            assert_ne!(d, l, "{name} must flip between palettes");
        }
    }

    #[test]
    fn row_hover_color_is_distinct_from_zebra_and_selection() {
        for palette in [Palette::Dark, Palette::Light, Palette::HighContrast] {
            let t = Tokens::for_palette(palette);
            assert_ne!(t.row_hover_bg, t.zebra, "{palette:?}");
            assert_ne!(t.row_hover_bg, t.selection_bg, "{palette:?}");
        }
    }

    /// Every colour of a message's text can be read on the editor's
    /// background: WCAG AA, and AAA in high contrast.
    #[test]
    fn message_colours_can_be_read_in_every_palette() {
        fn brightness(c: Color32) -> f32 {
            let part = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * part(c.r()) + 0.7152 * part(c.g()) + 0.0722 * part(c.b())
        }
        for (palette, least) in [
            (Palette::Light, 4.5),
            (Palette::Dark, 4.5),
            (Palette::HighContrast, 7.0),
        ] {
            let ec = palette_colours(palette == Palette::Light);
            let bg = brightness(palette.editor_bg());
            for (name, colour) in [
                ("param_name", ec.param_name),
                ("param_value", ec.param_value),
                ("literal_string", ec.literal_string),
                ("tag_name", ec.tag_name),
                ("keyword", ec.keyword),
                ("comment", ec.comment),
            ] {
                let fg = brightness(colour);
                let ratio = (fg.max(bg) + 0.05) / (fg.min(bg) + 0.05);
                assert!(ratio >= least, "{name} in {palette:?}: {ratio}");
            }
        }
    }

    /// #2103: the desktop's mode counts only while it is followed and known.
    #[test]
    fn the_systems_mode_is_used_while_it_is_followed() {
        use Palette::{Dark, HighContrast, Light};
        assert_eq!(palette_in_use(Light, true, Some(Dark)), Dark);
        assert_eq!(palette_in_use(Dark, true, Some(Light)), Light);
        assert_eq!(palette_in_use(HighContrast, true, None), HighContrast);
        assert_eq!(palette_in_use(Light, false, Some(Dark)), Light);
    }

    /// A project file keeps the palette by its label.
    #[test]
    fn a_palette_is_read_back_from_its_label() {
        for palette in [Palette::Dark, Palette::Light, Palette::HighContrast] {
            assert_eq!(Palette::parse(palette.label()), palette);
        }
        assert_eq!(Palette::parse("high_contrast"), Palette::HighContrast);
    }

    /// Light text has to be dark ink on light surfaces, or the palette is a
    /// half-migration again.
    /// #1669: the light palette's scroll thumbs are grey, not ink black, and
    /// still have their own gutter.
    #[test]
    fn light_scroll_bars_are_grey_and_keep_their_gutter() {
        let mut scroll = egui::style::ScrollStyle::solid();
        light_scroll_bars(&mut scroll);
        // Only a floating bar's thumb takes an opacity.
        assert!(scroll.floating);
        assert!(scroll.interact_handle_opacity < 1.0);
        assert!(scroll.active_handle_opacity <= 0.5);
        // The gutter holds the whole bar, so nothing overlays the content,
        // and the bar does not change width under the pointer.
        assert!(scroll.floating_allocated_width >= scroll.bar_width);
        assert_eq!(scroll.floating_width, scroll.bar_width);
    }

    #[test]
    fn light_text_is_dark_on_light_surfaces() {
        let t = Tokens::for_palette(Palette::Light);
        let luma =
            |c: Color32| 0.2126 * c.r() as f32 + 0.7152 * c.g() as f32 + 0.0722 * c.b() as f32;
        for (name, bg) in [
            ("chrome", t.chrome),
            ("surface", t.surface),
            ("header_bg", t.header_bg),
            ("zebra", t.zebra),
            ("row_hover_bg", t.row_hover_bg),
            ("selection_bg", t.selection_bg),
        ] {
            assert!(
                luma(bg) > 200.0,
                "{name} should be a light surface, got {bg:?}"
            );
        }
        for (name, fg) in [
            ("ink", t.ink),
            ("ink_dim", t.ink_dim),
            ("ink_faint", t.ink_faint),
            ("editor_ink", t.editor_ink),
            ("header_ink", t.header_ink),
        ] {
            assert!(luma(fg) < 120.0, "{name} should be dark ink, got {fg:?}");
        }
    }
}
