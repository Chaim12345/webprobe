//! The passive checks, above webprobe-engine-base so that a change here does not
//! compile the engine again. A program that audits registers them at
//! start-up: [`register`].

// The names the moved files know the engine by.
use webprobe_engine_base::{js_recon, net, scan_config};
mod scan {
    pub use crate::passive::*;
    pub use webprobe_engine_base::scan::*;
}

mod passive;
pub use passive::*;
