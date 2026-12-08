//! The Proxy intercept tab: held message, its editor and the forward/drop-all switches.
//! Owned as one value of `App`.

use crate::*;

pub struct InterceptView {
    /// Intercept split buttons (burp.Zub8 / Zubj): true = "Forward all" /
    /// "Drop all" mode, chosen from the button's dropdown.
    pub fwd_all: bool,
    pub drop_all: bool,
    pub edit: String,
    /// Intercept: the held item being edited and its text.
    pub cur: Option<u64>,
    pub text: String,
    pub pane: msgpane::PaneState,
    /// Edit target dialog for the held request.
    pub target_open: bool,
    pub target_id: Option<u64>,
    pub target_host: String,
    pub target_port: String,
}

impl Default for InterceptView {
    fn default() -> Self {
        InterceptView {
            fwd_all: false,
            drop_all: false,
            edit: String::new(),
            cur: None,
            text: String::new(),
            target_open: false,
            target_id: None,
            target_host: String::new(),
            target_port: String::new(),
            pane: msgpane::PaneState {
                view: 1,
                ..Default::default()
            },
        }
    }
}
