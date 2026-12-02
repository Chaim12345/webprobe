//! The open project: its path and status, the chooser, and autosave state.
//! Also the `--config-file` client certificates, which outlive a restore.
//! Owned as one value of `App`.

use crate::*;

pub struct ProjectView {
    pub path: String,
    pub status: String,
    /// The start window / Project menu chooser.
    pub chooser: project_start::Chooser,
    /// Project autosave: when it last ran and the (history, issues,
    /// repeaters) counts it saw, so it only writes after a change.
    pub autosave_at: std::time::Instant,
    pub autosave_sig: (usize, usize, usize),
    pub saved: bool,
    /// Client certificates from `--config-file`. They are not a project-file
    /// field: every desktop restore puts this list back in front of the
    /// project's certificates, where the first match wins.
    pub config_client_certs: Vec<webprobe_core::net::ClientCertRule>,
}

impl Default for ProjectView {
    fn default() -> Self {
        ProjectView {
            path: "webprobe-project.json".to_string(),
            status: String::new(),
            chooser: project_start::Chooser::default(),
            autosave_at: std::time::Instant::now(),
            autosave_sig: (0, 0, 0),
            saved: false,
            config_client_certs: Vec::new(),
        }
    }
}
