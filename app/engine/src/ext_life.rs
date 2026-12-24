//! The life of an extension's JVM, from loaded to stopped (#1847).
//!
//! A JVM that ends by itself, or is ended because a handler hangs, is told to
//! the user once. One that the user unloads is not, and neither is one that
//! does not load: whoever loads it says so.

use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

/// How long the unloading handlers may take.
pub const UNLOAD_TIME: Duration = Duration::from_secs(5);

/// Told why, once, when the extension stops without anybody having asked.
pub type OnStop = Box<dyn FnOnce(&str) + Send>;

pub struct Life {
    child: Mutex<Option<Child>>,
    /// Its hooks let everything through.
    dead: AtomicBool,
    /// Somebody asked for the end.
    asked: AtomicBool,
    /// Why it is being ended, while its unloading handlers run.
    ending: Mutex<Option<String>>,
    on_stop: Mutex<Option<OnStop>>,
}

impl Life {
    pub fn new(child: Option<Child>) -> Self {
        Life {
            child: Mutex::new(child),
            dead: AtomicBool::new(false),
            asked: AtomicBool::new(false),
            ending: Mutex::new(None),
            on_stop: Mutex::new(None),
        }
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// The extension has loaded: from now on a stop is told to `on_stop`.
    pub fn loaded(&self, on_stop: OnStop) {
        *self.on_stop.lock() = Some(on_stop);
        // It may have stopped just before.
        if self.is_dead() {
            self.tell("stdout closed");
        }
    }

    /// The end that comes is wanted.
    pub fn ask(&self) {
        self.asked.store(true, Ordering::Relaxed);
        self.on_stop.lock().take();
    }

    /// Whether somebody asked for the end: the user, or the extension itself.
    pub fn was_asked(&self) -> bool {
        self.asked.load(Ordering::Relaxed)
    }

    /// End a JVM in which a handler hangs. `shutdown` asks it to: its
    /// unloading handlers run, where an extension may save what it has, and
    /// what still runs after `time` is killed. The hooks let
    /// everything through at once, and nobody waits here for the end. True
    /// the first time.
    pub fn end(self: &Arc<Self>, why: &str, time: Duration, shutdown: impl FnOnce()) -> bool {
        {
            let mut ending = self.ending.lock();
            if self.dead.swap(true, Ordering::Relaxed) {
                return false;
            }
            *ending = Some(why.to_string());
        }
        shutdown();
        let life = Arc::clone(self);
        webprobe_support::util::spawn_contained("ext_end", move || {
            let until = Instant::now() + time;
            while !life.exited() && Instant::now() < until {
                std::thread::park_timeout(Duration::from_millis(50));
            }
            // What it wrote is read to the end, and then `ended` follows.
            life.kill();
        });
        true
    }

    /// Everything the JVM wrote has been read. As [`Life::stop`].
    pub fn ended(&self, why: &str) -> bool {
        let ending = self.ending.lock().take();
        let Some(ending) = ending else {
            return self.stop(why);
        };
        self.kill();
        self.tell(&ending);
        false
    }

    /// The JVM has ended, or has to. True the first time, unless it was asked
    /// to.
    pub fn stop(&self, why: &str) -> bool {
        if self.ending.lock().is_some() {
            return false;
        }
        let first = !self.dead.swap(true, Ordering::Relaxed);
        self.kill();
        if first {
            self.tell(why);
        }
        first && !self.was_asked()
    }

    fn tell(&self, why: &str) {
        let on_stop = self.on_stop.lock().take();
        if let Some(on_stop) = on_stop {
            on_stop(why);
        }
    }

    /// Whether the JVM has ended.
    pub fn exited(&self) -> bool {
        let mut child = self.child.lock();
        child
            .as_mut()
            .is_none_or(|c| c.try_wait().map(|s| s.is_some()).unwrap_or(true))
    }

    pub fn kill(&self) {
        let child = self.child.lock().take();
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// End the JVM as if by itself.
    #[cfg(test)]
    pub fn crash(&self) {
        if let Some(child) = self.child.lock().as_mut() {
            child.kill().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn told() -> (OnStop, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel();
        let on_stop = Box::new(move |why: &str| tx.send(why.to_string()).unwrap());
        (on_stop, rx)
    }

    #[test]
    fn a_stop_is_told_once_with_the_first_reason() {
        let life = Life::new(None);
        let (on_stop, rx) = told();
        life.loaded(on_stop);
        assert!(!life.is_dead());
        assert!(life.stop("it hangs"));
        assert!(!life.stop("stdout closed"));
        assert!(life.is_dead());
        assert_eq!(rx.iter().collect::<Vec<_>>(), ["it hangs"]);
    }

    #[test]
    fn an_end_that_was_asked_for_is_not_told() {
        let life = Life::new(None);
        let (on_stop, rx) = told();
        life.loaded(on_stop);
        life.ask();
        assert!(!life.stop("stdout closed"));
        assert_eq!(rx.iter().count(), 0);
    }

    #[test]
    fn an_end_with_unloading_handlers_is_told_when_all_is_read() {
        let life = Arc::new(Life::new(None));
        let (on_stop, rx) = told();
        life.loaded(on_stop);
        let mut asked = 0;
        assert!(life.end("it hangs", UNLOAD_TIME, || asked += 1));
        assert!(!life.end("again", UNLOAD_TIME, || asked += 1));
        assert_eq!(asked, 1);
        assert!(life.is_dead(), "at once");
        // A caller that finds the pipe closed does not cut it short.
        assert!(!life.stop("stdin closed"));
        assert!(rx.try_recv().is_err());
        assert!(!life.ended("stdout closed"));
        assert_eq!(rx.iter().collect::<Vec<_>>(), ["it hangs"]);
        assert!(!life.was_asked());
    }

    #[test]
    fn a_stop_right_after_loading_is_told_too() {
        let life = Life::new(None);
        assert!(life.stop("stdout closed"), "for the error of the load");
        let (on_stop, rx) = told();
        life.loaded(on_stop);
        assert_eq!(rx.iter().count(), 1);
    }
}
