//! Whether the target still answers. An audit of a server that has stopped
//! only collects connection errors and then looks complete.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::net::{HistEntry, Shared};
use webprobe_support::diagnostics::Level;
use webprobe_support::sync::Mutex;

/// Seconds between the tries for a server that does not answer.
const WAITS: [u64; 6] = [1, 2, 4, 8, 15, 30];

type Origin = (bool, String, u16);

/// What a look at an item's server found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Answer {
    Up,
    /// It did not answer and then did: the item was audited against nothing.
    Back,
    Down,
}

#[derive(Default)]
pub(super) struct TargetHealth {
    /// Origins given up on. Held while one is waited for, so that the other
    /// workers wait with it instead of sending.
    down: Mutex<HashSet<Origin>>,
}

impl TargetHealth {
    pub(super) fn is_down(&self, e: &HistEntry) -> bool {
        self.down.lock().contains(&origin(e))
    }

    /// After an item with failed requests: ask its server for a page, and go
    /// on asking for about a minute if nothing comes back. A server that
    /// only drops payloads answers the first time.
    pub(super) fn check(&self, shared: &Shared, e: &HistEntry) -> Answer {
        let mut down = self.down.lock();
        if down.contains(&origin(e)) {
            return Answer::Down;
        }
        if crate::crawl_login::answers(shared, e) {
            return Answer::Up;
        }
        for seconds in WAITS {
            let run = shared.scan.run();
            // A stopped run ends by itself.
            if run.stop.sleep(Duration::from_secs(seconds)) || run.stop.load(Ordering::SeqCst) {
                return Answer::Up;
            }
            if crate::crawl_login::answers(shared, e) {
                shared.event(
                    Level::Info,
                    "scan.target.back",
                    "Scanner: the target answers again; the item is audited again later",
                    &[],
                );
                return Answer::Back;
            }
        }
        down.insert(origin(e));
        shared.event(
            Level::Error,
            "scan.target.down",
            "Scanner: the target stopped answering; its remaining items get passive checks only, so the scan is incomplete",
            &[],
        );
        shared.log(&format!(
            "Scanner: {}:{} stopped answering; the rest of its audit is skipped",
            e.host, e.port
        ));
        Answer::Down
    }
}

fn origin(e: &HistEntry) -> Origin {
    (e.https, e.host.clone(), e.port)
}
