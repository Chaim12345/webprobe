//! Something a button started that takes a while, such as a request to a slow
//! server: it runs on a worker, and the window goes on being drawn (#1875).

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};

use crate::net::Shared;

/// What has the window drawn.
pub trait Window: Clone + Send + 'static {
    fn draw(&self);
}

impl Window for Arc<Shared> {
    fn draw(&self) {
        self.wake();
    }
}

impl Window for eframe::egui::Context {
    fn draw(&self) {
        self.request_repaint();
    }
}

/// The one run in flight of an action, and what it came to.
pub struct Job<T>(Option<Receiver<T>>);

impl<T> Default for Job<T> {
    fn default() -> Self {
        Job(None)
    }
}

/// Has the window drawn when the run ends, also when it panics.
struct Wake<W: Window>(W);

impl<W: Window> Drop for Wake<W> {
    fn drop(&mut self) {
        self.0.draw();
    }
}

impl<T> Job<T> {
    /// Until [`Self::take`] has given the result.
    pub fn is_running(&self) -> bool {
        self.0.is_some()
    }

    /// The result, once. `None` while it runs, and when it failed, which was
    /// reported: it is not running any more then.
    pub fn take(&mut self) -> Option<T> {
        match self.0.as_ref()?.try_recv() {
            Ok(result) => {
                self.0 = None;
                Some(result)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.0 = None;
                None
            }
        }
    }
}

impl<T: Send + 'static> Job<T> {
    /// Run `work`. The result of a run before it is not wanted any more.
    pub fn start(
        &mut self,
        window: &impl Window,
        name: &'static str,
        work: impl FnOnce() -> T + Send + 'static,
    ) {
        let (send, result) = std::sync::mpsc::channel();
        let window = window.clone();
        webprobe_core::util::spawn_contained(name, move || {
            // Dropped last: the result, or that there is none, is seen when
            // the window is drawn.
            let _wake = Wake(window);
            let send = send;
            let _ = send.send(work());
        });
        self.0 = Some(result);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Wait until `done` gives something.
    pub(crate) fn wait_for<T>(mut done: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if let Some(result) = done() {
                return result;
            }
            std::thread::yield_now();
        }
        panic!("it never ended");
    }

    #[test]
    fn the_result_comes_once_and_a_failure_ends_the_run() {
        let shared = crate::net::Shared::in_memory();
        let mut job = Job::default();
        assert!(!job.is_running());
        let (go, gate) = std::sync::mpsc::channel::<()>();
        job.start(&shared, "test", move || {
            gate.recv().unwrap();
            7
        });
        assert!(job.is_running() && job.take().is_none());
        go.send(()).unwrap();
        assert_eq!(wait_for(|| job.take()), 7);
        assert!(!job.is_running() && job.take().is_none());

        job.start(&shared, "test", || panic!("no"));
        wait_for(|| {
            assert!(job.take().is_none());
            (!job.is_running()).then_some(())
        });
    }
}
