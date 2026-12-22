//! A long history's tables are built on a worker thread, so no frame waits
//! for them: the window shows the view it has until the new one is there.
//! A short one is built at once, in the frame that asks for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};

/// Up to this many rows are gone through within a frame: about 3 ms of the
/// 16.7 a frame has at 60 a second.
pub const FRAME_ROWS: usize = 2_000;

/// Set when a build is no longer wanted; a build looks at it now and then
/// and may return anything once it is set.
#[derive(Clone, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Free a view that is not shown any more. One of a long history holds a
/// handle to every row, which takes a frame's time to give back.
pub fn free<T: Send + 'static>(view: T, rows: usize) {
    if rows > FRAME_ROWS {
        webprobe_core::util::spawn_contained("free-view", move || drop(view));
    }
}

struct Running<T> {
    key: String,
    /// `None` once the build failed: it is not tried again for its key.
    result: Option<Receiver<T>>,
    stop: Stop,
}

/// The one build in flight of a view.
pub struct Build<T>(Option<Running<T>>);

impl<T> Default for Build<T> {
    fn default() -> Self {
        Build(None)
    }
}

impl<T> Drop for Build<T> {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl<T> Build<T> {
    pub fn is_running(&self) -> bool {
        self.0.is_some()
    }

    /// Give up the build in flight, if any.
    pub fn cancel(&mut self) {
        if let Some(running) = self.0.take() {
            running.stop.0.store(true, Ordering::Relaxed);
        }
    }
}

impl<T: Send + 'static> Build<T> {
    /// The view for `key`, made by `make` from about `rows` rows: at once
    /// when they are few, otherwise in a later frame, `None` until then.
    /// Ask on every frame while it is wanted; asking for another key gives
    /// up the build in flight.
    pub fn get(
        &mut self,
        ctx: &egui::Context,
        name: &'static str,
        key: &str,
        rows: usize,
        make: impl FnOnce(&Stop) -> T + Send + 'static,
    ) -> Option<T> {
        if rows <= FRAME_ROWS {
            self.cancel();
            return Some(make(&Stop::default()));
        }
        if let Some(running) = self.0.as_mut().filter(|r| r.key == key) {
            match running.result.as_ref()?.try_recv() {
                Ok(view) => {
                    self.0 = None;
                    return Some(view);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => running.result = None,
            }
            return None;
        }
        self.cancel();
        let stop = Stop::default();
        let (tx, rx) = std::sync::mpsc::channel();
        let (ctx, stopped) = (ctx.clone(), stop.clone());
        webprobe_core::util::spawn_contained(name, move || {
            let view = make(&stopped);
            if !stopped.is_set() && tx.send(view).is_ok() {
                ctx.request_repaint();
            }
        });
        self.0 = Some(Running {
            key: key.to_string(),
            result: Some(rx),
            stop,
        });
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const MANY: usize = FRAME_ROWS + 1;

    fn wait<T: Send + 'static>(build: &mut Build<T>, key: &str) -> T {
        let ctx = egui::Context::default();
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            let again = |_: &Stop| -> T { unreachable!("started twice") };
            if let Some(view) = build.get(&ctx, "test", key, MANY, again) {
                return view;
            }
            std::thread::yield_now();
        }
        panic!("the build never ended");
    }

    #[test]
    fn a_short_view_is_there_at_once_and_a_long_one_later() {
        let ctx = egui::Context::default();
        let mut build = Build::default();
        assert_eq!(build.get(&ctx, "test", "a", FRAME_ROWS, |_| 1), Some(1));
        assert!(!build.is_running());
        let (go, gate) = std::sync::mpsc::channel::<()>();
        let slow = move |_: &Stop| {
            gate.recv().unwrap();
            2
        };
        assert_eq!(build.get(&ctx, "test", "a", MANY, slow), None);
        assert!(build.is_running());
        go.send(()).unwrap();
        assert_eq!(wait(&mut build, "a"), 2);
        assert!(!build.is_running());
    }

    #[test]
    fn another_key_stops_the_build_in_flight() {
        let ctx = egui::Context::default();
        let mut build = Build::default();
        let (seen, stopped) = std::sync::mpsc::channel();
        let first = move |stop: &Stop| {
            while !stop.is_set() {
                std::thread::yield_now();
            }
            seen.send(()).unwrap();
            1
        };
        assert_eq!(build.get(&ctx, "test", "a", MANY, first), None);
        assert_eq!(build.get(&ctx, "test", "b", MANY, |_| 2), None);
        stopped.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(wait(&mut build, "b"), 2);
    }

    /// A build that panics is not started again on every frame.
    #[test]
    fn a_failed_build_is_not_repeated_for_its_key() {
        let ctx = egui::Context::default();
        let mut build = Build::<u8>::default();
        assert_eq!(build.get(&ctx, "test", "a", MANY, |_| panic!("no")), None);
        let end = Instant::now() + Duration::from_secs(20);
        while build.0.as_ref().unwrap().result.is_some() {
            assert!(Instant::now() < end);
            let again = |_: &Stop| -> u8 { unreachable!("started twice") };
            assert_eq!(build.get(&ctx, "test", "a", MANY, again), None);
        }
        assert_eq!(build.get(&ctx, "test", "a", 1, |_| 3), Some(3));
    }
}
