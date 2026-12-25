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
    /// Proxied-message counter seen at the last frame: a change means live
    /// traffic, which keeps the periodic repaint at the busy cadence so the
    /// tail of a coalesced wake burst shows without waiting for the idle tick
    /// (was `App::last_messages`; F-15 #1309).
    pub last_messages: usize,
    /// Whether the engine's wake-up calls point at this window yet (was
    /// `App::waker_installed`).
    pub waker_installed: bool,
    /// UI automation hook (was `App::mcp`). Live only in a build with the
    /// opt-in `mcp` feature (QA/CI); a no-op in the default build, and idle
    /// during `cargo test`.
    pub mcp: mcp_hook::Mcp,
    /// Settings > Suite > Performance.
    pub perf_log: perf_log::PerfLog,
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
            last_messages: 0,
            waker_installed: false,
            mcp: mcp_hook::Mcp::for_app(),
            perf_log: perf_log::PerfLog::default(),
        }
    }
}
