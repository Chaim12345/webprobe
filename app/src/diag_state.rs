//! QA and diagnostics state: frame counter, screenshot hooks and the memory readout.
//! Owned as one value of `App`.

use crate::*;

pub struct DiagState {
    pub frames: usize,
    pub shot_added: bool,
    pub selftest_done: bool,
    pub grab_done: Option<Arc<Mutex<bool>>>,
    pub screenshot: Option<PathBuf>,
    /// Status-bar memory gauge cache (process MB, machine MB).
    pub mem: (f64, f64),
    pub mem_at: Option<std::time::Instant>,
}

impl Default for DiagState {
    fn default() -> Self {
        DiagState {
            frames: 0,
            shot_added: false,
            selftest_done: false,
            grab_done: None,
            screenshot: None,
            mem: (0.0, 0.0),
            mem_at: None,
        }
    }
}
