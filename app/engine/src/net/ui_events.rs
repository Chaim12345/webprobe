//! AR-07 (F11): what the engine has waiting for the desktop UI: the items an
//! extension sent to Intruder, Comparer or Decoder, whose state is the
//! desktop app's. The UI takes them once per frame.

use webprobe_support::ext::ToolSend;
use webprobe_support::sync::Mutex;

/// The queue. These are user actions, so none is ever dropped.
#[derive(Default)]
pub struct UiEvents(Mutex<Vec<ToolSend>>);

impl UiEvents {
    pub fn push(&self, send: ToolSend) {
        self.0.lock().push(send);
    }

    /// Take the waiting sends, oldest first.
    pub fn take_tool_sends(&self) -> Vec<ToolSend> {
        std::mem::take(&mut *self.0.lock())
    }

    /// The waiting sends, without taking them.
    pub fn tool_sends(&self) -> Vec<ToolSend> {
        self.0.lock().clone()
    }
}
