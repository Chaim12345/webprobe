//! Where the window is: the top-level tool tab and the Settings page.
//!
//! These live below `ui` so tool modules can name a tab or a settings page
//! without depending on the UI module that draws them (the module graph must
//! stay acyclic; see scripts/arch-gate.py).

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Tab {
    Dashboard,
    Target,
    Proxy,
    Scanner,
    Intruder,
    Repeater,
    Sequencer,
    Comparer,
    Logger,
    Organizer,
    Sessions,
    Decoder,
    Search,
    Collaborator,
    Extensions,
    BurpAi,
    Discover,
    /// The API client (docs/specs/API-CLIENT-plan.md).
    Api,
}

/// Which page of the Settings window is showing (Burp: Settings is its own
/// window, not a tab).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SettingsPane {
    Appearance,
    Hotkeys,
    Proxy,
    Sessions,
    Intruder,
    Repeater,
    Sequencer,
    Comparer,
    Browser,
    Scope,
    Collaborator,
    Tasks,
    Logging,
    Network,
    Dns,
    Tls,
    Http,
    MessageEditor,
    SidePanel,
    Suite,
    Startup,
    Shutdown,
    TempFiles,
    Performance,
    Backup,
    RestApi,
    Extensions,
    ConfigurationLibrary,
}
