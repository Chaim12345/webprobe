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

/// How many of them a server gets that has not answered this scan once. It
/// is more likely a wrong address than a restart, and a script that scans it
/// wants to hear so.
const WAITS_FOR_STRANGERS: usize = 2;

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
    /// Origins that have answered during this scan.
    answered: Mutex<HashSet<Origin>>,
}

impl TargetHealth {
    pub(super) fn is_down(&self, e: &HistEntry) -> bool {
        self.down.lock().contains(&origin(e))
    }

    /// The audit of an item ended with no failed request.
    pub(super) fn answered(&self, e: &HistEntry) {
        self.answered.lock().insert(origin(e));
    }

    /// After an item with failed requests: ask its server for a page, and go
    /// on asking if nothing comes back, for about a minute when it has
    /// answered before. A server that only drops payloads answers the first
    /// time.
    pub(super) fn check(&self, shared: &Shared, e: &HistEntry) -> Answer {
        let mut down = self.down.lock();
        if down.contains(&origin(e)) {
            return Answer::Down;
        }
        if crate::crawl_login::answers(shared, e) {
            self.answered(e);
            return Answer::Up;
        }
        let known = e.resp_raw.as_ref().is_some_and(|r| !r.is_empty())
            || self.answered.lock().contains(&origin(e));
        let tries = if known {
            WAITS.len()
        } else {
            WAITS_FOR_STRANGERS
        };
        for seconds in WAITS.into_iter().take(tries) {
            let run = shared.scan.run();
            // A stopped run ends by itself.
            if run.stop.sleep(Duration::from_secs(seconds)) || run.stop.load(Ordering::SeqCst) {
                return Answer::Up;
            }
            if crate::crawl_login::answers(shared, e) {
                self.answered(e);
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
            if known {
                "Scanner: the target stopped answering; its remaining items get passive checks only, so the scan is incomplete"
            } else {
                "Scanner: the target does not answer; it was not audited"
            },
            &[],
        );
        let what = if known {
            "stopped answering; the rest of its audit is skipped"
        } else {
            "does not answer; it was not audited"
        };
        shared.log(&format!("Scanner: {}:{} {what}", e.host, e.port));
        Answer::Down
    }
}

fn origin(e: &HistEntry) -> Origin {
    (e.https, e.host.clone(), e.port)
}
