//! The window's chrome: toasts, shortcuts and the command palette, Settings and onboarding state.
//! Owned as one value of `App`.

use crate::*;

pub struct ShellState {
    /// Transient toasts (M-04).
    pub toasts: feedback::Toasts,
    /// User hotkey bindings (M-06). Burp stores these as user settings, so they
    /// live in `~/.config/webprobe/hotkeys.json`, not the project file.
    pub shortcuts: shortcuts::Shortcuts,
    /// Command palette state (Ctrl+Shift+K).
    pub palette: shortcuts::Palette,
    /// Quick search (Ctrl+K, #2097).
    pub quick_search: quick_search::QuickSearch,
    /// What was copied in this project (Ctrl+Shift+V, #2102).
    pub clipboard: clipboard_history::ClipboardHistory,
    /// Action index waiting for a key press in the hotkey settings table.
    pub hotkey_capture: Option<usize>,
    /// Last hotkey-settings message (conflict, save error).
    pub hotkey_notice: Option<String>,
    /// Burp's Settings window (appearance + hotkeys).
    pub settings_open: bool,
    pub settings_help: ui::SettingsPane,
    /// First-run setup panel dismissed for this session (M-07).
    pub onboarding_hidden: bool,
    /// The user's order of the top-level tool tabs (drag to reorder).
    pub tab_order: crate::tab_order::TabOrder,
    /// Tools that were sent something and not looked at since: their tabs
    /// are marked.
    pub arrivals: Vec<crate::nav::Tab>,
    /// The Event log window: open flag and its table.
    pub event_log_open: bool,
    pub event_log: crate::event_log_view::EventLogView,
    /// The proxy listener port as typed in Settings.
    pub port_txt: String,
    /// The session macro editor's name and request text (Settings >
    /// Sessions).
    pub macro_ed: sessions_ui::MacroEditor,
    /// The saved actions under the session rules (#2111).
    pub saved_actions: saved_items_ui::SavedItems,
    /// "Load settings": the file being read.
    pub settings_load: background_job::Job<settings_dialog::SettingsRead>,
    /// Menu > Restart was confirmed: the arguments `on_exit` starts the
    /// next instance with.
    pub restart: Option<Vec<std::ffi::OsString>>,
    /// Whether the target scope had an include entry when last looked at;
    /// None until then, so a loaded scope is not taken for a first entry.
    pub scope_had_entry: Option<bool>,
}

impl Default for ShellState {
    fn default() -> Self {
        ShellState {
            toasts: feedback::Toasts::new(),
            shortcuts: shortcuts::Shortcuts::load(),
            palette: shortcuts::Palette {
                open: false,
                query: String::new(),
                sel: 0,
            },
            quick_search: Default::default(),
            clipboard: Default::default(),
            hotkey_capture: None,
            hotkey_notice: None,
            settings_open: false,
            settings_help: ui::SettingsPane::Appearance,
            onboarding_hidden: false,
            tab_order: crate::tab_order::TabOrder::load(&ui::tab_names()),
            arrivals: Vec::new(),
            event_log_open: false,
            event_log: crate::event_log_view::EventLogView::default(),
            port_txt: String::new(),
            macro_ed: Default::default(),
            saved_actions: Default::default(),
            settings_load: Default::default(),
            restart: None,
            scope_had_entry: None,
        }
    }
}

impl App {
    /// Something was sent to the tool at `tab`. As in Burp its tab is marked
    /// and the user goes on where they are; a setting opens the tool instead.
    pub(crate) fn sent_to_tool(&mut self, tab: crate::nav::Tab) {
        if crate::ui_prefs::with(|p| p.open_tool_on_send) {
            self.tab = tab;
        } else if self.tab != tab && !self.shell.arrivals.contains(&tab) {
            self.shell.arrivals.push(tab);
        }
    }
}
