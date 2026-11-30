//! The open project: its path and status, the chooser, and autosave state.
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
        }
    }
}
