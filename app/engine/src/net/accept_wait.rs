//! Wait for listener readiness, not a fixed sleep after an empty accept queue.
//! The timeout bounds restart-flag latency while connections wake immediately.
use polling::{Event, Events, Poller};
use std::{
    io,
    net::TcpListener,
    time::{Duration, Instant},
};

/// How long an accept loop rests after an error that will not go away by
/// itself at once, such as no file descriptors left.
const REST: Duration = Duration::from_millis(100);
/// How often such an error is logged while it lasts.
const SAY_EVERY: Duration = Duration::from_secs(10);

/// The errors of one listener's accept loop.
#[derive(Default)]
pub(super) struct AcceptErrors {
    said: Option<Instant>,
}

impl AcceptErrors {
    /// Log `error` unless one was logged a moment ago, and rest: the next
    /// accept fails the same way, and asking at once again takes a whole
    /// processor core. Not for a client that left before it was accepted.
    pub(super) fn handle(&mut self, error: &io::Error, log: &dyn Fn(&str)) {
        use io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
        if matches!(
            error.kind(),
            ConnectionAborted | ConnectionReset | Interrupted
        ) {
            return;
        }
        if self.said.is_none_or(|at| at.elapsed() >= SAY_EVERY) {
            self.said = Some(Instant::now());
            log(&format!(
                "Proxy listener could not accept a connection and keeps trying: {error}"
            ));
        }
        webprobe_support::io_traits::fallback_pause(REST);
    }
}

pub(super) struct Readiness<'a> {
    poller: Poller,
    listener: &'a TcpListener,
    events: Events,
}

impl<'a> Readiness<'a> {
    pub(super) fn new(listener: &'a TcpListener) -> io::Result<Self> {
        let poller = Poller::new()?;
        // SAFETY: the borrow keeps the listener alive for this registration.
        // Drop unregisters it; the poller is also destroyed before the borrow
        // can end, including when delete reports an OS error.
        unsafe {
            poller.add(listener, Event::readable(0))?;
        }
        Ok(Self {
            poller,
            listener,
            events: Events::new(),
        })
    }

    pub(super) fn wait(&mut self, timeout: Duration) -> io::Result<usize> {
        // One-shot readiness must be rearmed after every delivered event.
        // Recheck readiness in the OS, avoiding a lost connection between
        // accept(WouldBlock) and this registration update.
        self.poller.modify(self.listener, Event::readable(0))?;
        self.events.clear();
        match self.poller.wait(&mut self.events, Some(timeout)) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(0),
            result => result,
        }
    }
}

impl Drop for Readiness<'_> {
    fn drop(&mut self) {
        let _ = self.poller.delete(self.listener);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    fn an_accept_error_that_stays_is_said_once_and_waited_out() {
        let said = std::cell::RefCell::new(Vec::new());
        let log = |line: &str| said.borrow_mut().push(line.to_string());
        let mut errors = AcceptErrors::default();
        // A client that is gone again costs the others no time.
        errors.handle(&io::ErrorKind::ConnectionAborted.into(), &log);
        assert!(said.borrow().is_empty());
        let begin = Instant::now();
        for _ in 0..3 {
            errors.handle(&io::Error::other("no file descriptors left"), &log);
        }
        assert!(begin.elapsed() >= 3 * REST);
        assert_eq!(said.borrow().len(), 1);
        assert!(said.borrow()[0].contains("no file descriptors left"));
    }

    #[test]
    fn idle_wait_times_out_and_can_rearm_for_later_clients() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut ready = Readiness::new(&listener).unwrap();
        assert_eq!(ready.wait(Duration::from_millis(2)).unwrap(), 0);
        for _ in 0..3 {
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            assert!(ready.wait(Duration::from_secs(2)).unwrap() > 0);
            let _accepted = listener.accept().unwrap();
            assert_eq!(ready.wait(Duration::from_millis(2)).unwrap(), 0);
        }
    }

    #[test]
    fn drop_unregisters_without_closing_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        {
            let _ready = Readiness::new(&listener).unwrap();
        }
        let mut ready = Readiness::new(&listener).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(ready.wait(Duration::from_secs(2)).unwrap() > 0);
        listener.accept().unwrap();
    }
}
