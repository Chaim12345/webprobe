//! How far an analysis is, and the switch that stops it.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::Relaxed};

/// The parts of an analysis, in the order they run.
#[derive(Clone, Copy)]
pub(super) enum Step {
    Tokens,
    Characters,
    Fips,
    Spectral,
    Compression,
    Correlation,
}

/// [`Step`] as text, by its number.
const LABELS: [&str; 6] = [
    "reading the tokens",
    "character tests",
    "FIPS tests",
    "spectral test",
    "compression test",
    "correlation test",
];

/// Shared by the thread that runs an analysis and whoever waits for it.
#[derive(Debug, Default)]
pub struct Progress {
    stopped: AtomicBool,
    step: AtomicU8,
    done: AtomicUsize,
    of: AtomicUsize,
}

impl Progress {
    /// Ask the analysis to end; it does so at its next bit or position.
    pub fn stop(&self) {
        self.stopped.store(true, Relaxed);
    }

    pub fn stopped(&self) -> bool {
        self.stopped.load(Relaxed)
    }

    /// The part now running and how much of it is done, in percent.
    pub fn now(&self) -> (&'static str, u8) {
        let step = usize::from(self.step.load(Relaxed));
        let label = LABELS.get(step).copied().unwrap_or_default();
        let (done, of) = (self.done.load(Relaxed), self.of.load(Relaxed).max(1));
        (label, (done.min(of) as f64 / of as f64 * 100.0) as u8)
    }

    /// Enter `step`, which has `of` units of work. None: stopped.
    pub(super) fn begin(&self, step: Step, of: usize) -> Option<()> {
        self.done.store(0, Relaxed);
        self.of.store(of, Relaxed);
        self.step.store(step as u8, Relaxed);
        (!self.stopped()).then_some(())
    }

    /// `done` units of the step are finished. None: stopped.
    pub(super) fn reach(&self, done: usize) -> Option<()> {
        self.done.store(done, Relaxed);
        (!self.stopped()).then_some(())
    }
}
