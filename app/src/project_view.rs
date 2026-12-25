//! The open project: its path and status, the chooser, and autosave state.
//! Also the `--config-file` client certificates, which outlive a restore.
//! Owned as one value of `App`.

use crate::*;

pub struct ProjectView {
    /// The session's file: every save that is not told otherwise goes there.
    pub path: String,
    /// What the "Project file" box says while that is another path. Nothing
    /// is written to it until Save or Restore takes it (#1865).
    pub path_draft: Option<String>,
    pub status: String,
    /// The start window / Project menu chooser.
    pub chooser: project_start::Chooser,
    /// Project autosave: when it last ran and the (history, issues,
    /// repeaters) counts it saw, so it only writes after a change.
    pub autosave_at: std::time::Instant,
    pub autosave_sig: (usize, usize, usize, u64),
    /// When the last automatic backup was queued (`backup::tick`).
    pub backup_at: std::time::Instant,
    pub saved: bool,
    /// Client certificates from `--config-file`. They are not a project-file
    /// field: every desktop restore puts this list back in front of the
    /// project's certificates, where the first match wins.
    pub config_client_certs: Vec<webprobe_core::net::ClientCertRule>,
    /// `ssl.negotiation` from `--config-file`: put back in force after
    /// every project restore, like the client certificates above.
    pub config_tls_negotiation: Option<webprobe_core::tls::TlsNegotiation>,
    /// The `--config-file` trees, in order: their proxy message handling
    /// and their own upstream proxies are put back in force after every
    /// project restore.
    pub config_trees: Vec<serde_json::Value>,
    /// The file at `path` could not be loaded (a `--project-file` that does
    /// not parse, or a damaged restore). An automatic save must not replace
    /// it with the default session; a switch or a successful restore clears
    /// this.
    pub load_failed: bool,
    /// How many rows of the session its project file holds, until the
    /// recovery log starts after them (`project_io::keep_recovery_log`).
    pub restored: webprobe_core::project::recovery_log::Known,
    /// The project whose recovery log could not be started.
    pub log_refused: Option<std::path::PathBuf>,
    /// F-26 team-server attach: Some while connected (design section 9).
    /// The server holds the project then, so saving and autosave are off.
    pub team: Option<team_ui::TeamState>,
    /// The team project being fetched to connect to (`team_ui::connect`).
    pub team_connecting: background_job::Job<Result<Box<team_ui::Arrived>, String>>,
    /// A project being read on a worker thread: for Open, where the window
    /// stays usable until it is ready, or for the restore at start, where
    /// the window shows only that the project is being opened
    /// (`project_start::poll_opening`).
    pub opening: Option<project_start::Opening>,
    /// The offer to convert a large JSON project to a database.
    pub convert: crate::convert_offer::ConvertOffer,
    /// Ask before a project this computer did not save is opened
    /// (`project_trust`). Off in scripted runs, where nobody answers.
    pub ask_trust: bool,
    /// Settings of the project that are out of force until the user puts
    /// them back or deletes them (`held_back_ui`).
    pub held_back: Option<Box<webprobe_core::project::held_back::HeldBack>>,
    /// A `.burp` file the user asked to open: its import window opens on it.
    pub burp_offer: Option<String>,
    /// What the last Burp import or export did, until dismissed.
    pub import_summary: Option<Vec<String>>,
    /// An export to Burp being written on a worker thread: its report.
    pub burp_export: Option<std::sync::Arc<webprobe_core::sync::Mutex<Option<Vec<String>>>>>,
}

impl ProjectView {
    /// The project at `path` is still being read by the restore at start
    /// (`project_start::restore_at_start`): the session is not that project
    /// yet, so no save may write over the file and the tools are not shown.
    pub fn restoring_at_start(&self) -> bool {
        self.opening
            .as_ref()
            .is_some_and(project_start::Opening::at_start)
    }
}

impl Default for ProjectView {
    fn default() -> Self {
        ProjectView {
            path: "webprobe-project.json".to_string(),
            path_draft: None,
            status: String::new(),
            chooser: project_start::Chooser::default(),
            autosave_at: std::time::Instant::now(),
            autosave_sig: (0, 0, 0, 0),
            backup_at: std::time::Instant::now(),
            saved: false,
            config_client_certs: Vec::new(),
            config_tls_negotiation: None,
            config_trees: Vec::new(),
            load_failed: false,
            restored: Default::default(),
            log_refused: None,
            team: None,
            team_connecting: Default::default(),
            opening: None,
            convert: Default::default(),
            ask_trust: false,
            held_back: None,
            burp_offer: None,
            import_summary: None,
            burp_export: None,
        }
    }
}
