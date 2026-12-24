// Notices raised by engine code (listener failures, scan results, ...).
//
// Engine modules must not depend on the UI, so they push into this
// process-wide queue; the UI (feedback.rs) drains it once per frame and shows
// the entries as toasts.

// A plain std Mutex, not the poison-reporting wrapper: that wrapper reports a recovered poisoned
// lock through this queue, so using sync here would make the two modules
// depend on each other (and a poisoned queue would toast into itself). A
// poisoned queue is recovered silently.
use std::sync::{Mutex, MutexGuard, PoisonError};

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Success,
    Warn,
    Error,
}

/// Notices kept while nothing drains the queue; older ones drop off.
const QUEUE_MAX: usize = 16;

static QUEUE: Mutex<Vec<(Level, String)>> = Mutex::new(Vec::new());

/// How a front end without a window shows a line to the user.
static CONSOLE: Mutex<Option<fn(&str)>> = Mutex::new(None);

/// Install the console of the headless program.
pub fn set_console(show: fn(&str)) {
    *locked(&CONSOLE) = Some(show);
}

/// A line for the user of a front end without a window; nothing elsewhere.
pub fn on_console(text: &str) {
    let console = *locked(&CONSOLE);
    if let Some(show) = console {
        show(text);
    }
}

type Waker = std::sync::Arc<dyn Fn() + Send + Sync>;

static WAKER: Mutex<Option<Waker>> = Mutex::new(None);

/// Install the front end's wake-up call: notices are then shown at once.
pub fn set_waker(f: Waker) {
    *locked(&WAKER) = Some(f);
}

/// Raise a notice from anywhere (network threads included).
pub fn toast(level: Level, text: impl Into<String>) {
    let mut q = locked(&QUEUE);
    q.push((level, text.into()));
    if q.len() > QUEUE_MAX {
        q.remove(0);
    }
    drop(q);
    let waker = locked(&WAKER).clone();
    if let Some(f) = waker {
        f();
    }
}

/// Take everything queued so far, oldest first.
pub fn take_queued() -> Vec<(Level, String)> {
    std::mem::take(&mut *locked(&QUEUE))
}
