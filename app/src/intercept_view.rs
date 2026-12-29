//! The Proxy intercept tab: held message, its editor and the forward/drop-all switches.
//! Owned as one value of `App`.

use crate::*;

pub struct InterceptView {
    /// Intercept split buttons (burp.Zub8 / Zubj): true = "Forward all" /
    /// "Drop all" mode, chosen from the button's dropdown.
    pub fwd_all: bool,
    pub drop_all: bool,
    pub edit: String,
    /// Intercept: the held item being edited and its text. The bytes the text
    /// stands for are the pane's (`PaneState::raw`).
    pub cur: Option<u64>,
    pub text: String,
    pub pane: msgpane::PaneState,
    /// Edit target dialog for the held request.
    pub target_open: bool,
    pub target_id: Option<u64>,
    pub target_host: String,
    /// Write the new target into the Host header as well.
    pub target_in_header: bool,
    pub target_port: String,
}

impl InterceptView {
    /// Open a held message in the editor.
    pub fn open(&mut self, id: u64, bytes: Vec<u8>) {
        self.cur = Some(id);
        self.set_bytes(bytes);
    }

    /// The message in the editor becomes `bytes`.
    pub fn set_bytes(&mut self, bytes: Vec<u8>) {
        self.text = String::from_utf8_lossy(&bytes).into_owned();
        self.pane.raw = Some(bytes);
    }

    /// The message in the editor, with the edits made to it.
    pub fn bytes(&self) -> Vec<u8> {
        match &self.pane.raw {
            Some(raw) => webprobe_core::text_edit::apply(raw, &self.text),
            None => self.text.clone().into_bytes(),
        }
    }

    /// The message in the editor goes back into the queue with its edits.
    pub fn store(&self, shared: &net::Shared) {
        let mut queue = shared.intercept.queue.lock();
        if let Some(item) = (queue.iter_mut()).find(|i| Some(i.id) == self.cur) {
            item.set_bytes(self.bytes());
        }
    }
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
            target_in_header: false,
            target_port: String::new(),
            pane: msgpane::PaneState {
                view: 1,
                ..Default::default()
            },
        }
    }
}
