//! Where a project was imported from when it came from a Burp project: saved
//! with the project and held in the session, so that an export back to Burp
//! knows what that file already has. A module of its own because both the
//! project format and the Burp code need it.

use serde::{Deserialize, Serialize};
use webprobe_support::sync::Mutex;

use crate::net::{Shared, tool_slot};

/// The Burp project a WebProbe project was imported from: what an export back
/// to Burp appends to, and which history rows that file already holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBurpOrigin {
    pub path: String,
    /// The file's length and next-free address at import: a change means
    /// Burp has written to it since.
    pub length: u64,
    pub next_free: u64,
    /// The last Proxy history item number in it.
    pub last_number: u32,
    /// The newest time (unix seconds) among the imported rows.
    pub newest_time: u64,
    /// History ids the import made, as inclusive ranges.
    pub imported: Vec<(u64, u64)>,
}

#[derive(Default)]
struct OriginState {
    origin: Mutex<Option<ProjectBurpOrigin>>,
}

tool_slot!(
    /// The Burp origin, as a tool-state slot of `Shared`.
    OriginSlot(OriginState)
);

fn slot(shared: &Shared) -> OriginSlot {
    shared.tool_state.get_or_insert()
}

/// The Burp file the session's project was imported from, if it was.
pub fn origin(shared: &Shared) -> Option<ProjectBurpOrigin> {
    slot(shared).origin.lock().clone()
}

/// Put a project's origin in force (a project being opened).
pub fn set_origin(shared: &Shared, origin: Option<ProjectBurpOrigin>) {
    *slot(shared).origin.lock() = origin;
}
