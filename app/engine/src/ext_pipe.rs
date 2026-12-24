//! The host's end of an extension bridge's stdin (MX-5).
//!
//! A line is written by the thread that has it, which saves waking a writer
//! thread for every message. But a bridge that stops reading must never block
//! a proxy thread, so the pipe does not block: what it does not take at once
//! goes to a writer thread, and so does every line after that until it has
//! caught up, so lines keep their order.

use std::io::{ErrorKind, Write};
use std::process::ChildStdin;
use std::sync::{Arc, mpsc};

use webprobe_support::sync::Mutex;

/// What a bridge reads its lines from.
pub trait Sink: Send + Sync + 'static {
    /// One write: it may take only a part of `bytes`.
    fn write_some(&self, bytes: &[u8]) -> std::io::Result<usize>;
    /// An error means that it can only block (a pipe on Windows).
    fn set_nonblocking(&self, on: bool) -> std::io::Result<()>;
}

impl Sink for ChildStdin {
    fn write_some(&self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut pipe = self;
        pipe.write(bytes)
    }

    fn set_nonblocking(&self, on: bool) -> std::io::Result<()> {
        webprobe_support::io_traits::set_stdin_nonblocking(self, on)
    }
}

/// The bridge's stdin is closed.
#[derive(Debug, PartialEq, Eq)]
pub struct Closed;

struct Gate {
    /// The pipe does not block now, so a sender may write to it.
    direct: bool,
    /// Lines the writer thread has and has not finished. While there are any,
    /// nobody else writes.
    waiting: usize,
    closed: bool,
}

struct Pipe {
    sink: Box<dyn Sink>,
    gate: Mutex<Gate>,
}

/// A line and how much of it is written.
type Rest = (Vec<u8>, usize);

/// Lines to an extension's bridge. The pipe closes when the last clone is
/// gone and everything is written.
#[derive(Clone)]
pub struct BridgeLink {
    pipe: Arc<Pipe>,
    rest: mpsc::Sender<Rest>,
}

impl BridgeLink {
    pub fn new(sink: impl Sink) -> Self {
        let direct = sink.set_nonblocking(true).is_ok();
        let pipe = Arc::new(Pipe {
            sink: Box::new(sink),
            gate: Mutex::new(Gate {
                direct,
                waiting: 0,
                closed: false,
            }),
        });
        let (rest, queue) = mpsc::channel();
        let writer = Arc::clone(&pipe);
        webprobe_support::util::spawn_contained("ext_host", move || write_rest(&writer, &queue));
        BridgeLink { pipe, rest }
    }

    /// Send one line. Never waits for the bridge to read.
    pub fn send(&self, line: String) -> Result<(), Closed> {
        self.send_noting(line, || {})
    }

    /// [`send`](Self::send), with `note` called before the line is written, in
    /// the order in which lines of all senders are.
    pub fn send_noting(&self, line: String, note: impl FnOnce()) -> Result<(), Closed> {
        // With its newline in one write: in two, the bridge could wake for
        // the first and find no whole line.
        let mut frame = line.into_bytes();
        frame.push(b'\n');
        let mut gate = self.pipe.gate.lock();
        if gate.closed {
            return Err(Closed);
        }
        note();
        let mut done = 0;
        while gate.direct && gate.waiting == 0 && done < frame.len() {
            match self.pipe.sink.write_some(&frame[done..]) {
                Ok(n) if n > 0 => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                _ => {
                    gate.closed = true;
                    return Err(Closed);
                }
            }
        }
        if done == frame.len() {
            return Ok(());
        }
        gate.waiting += 1;
        self.rest.send((frame, done)).map_err(|_| Closed)
    }

    /// A link whose lines a test takes itself.
    #[cfg(test)]
    pub fn to_channel() -> (Self, mpsc::Receiver<String>) {
        struct Lines(Mutex<mpsc::Sender<String>>);
        impl Sink for Lines {
            fn write_some(&self, bytes: &[u8]) -> std::io::Result<usize> {
                let line = String::from_utf8(bytes[..bytes.len() - 1].to_vec()).unwrap();
                let sent = self.0.lock().send(line);
                sent.map_err(|_| std::io::Error::from(ErrorKind::BrokenPipe))?;
                Ok(bytes.len())
            }
            fn set_nonblocking(&self, _: bool) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (tx, lines) = mpsc::channel();
        (BridgeLink::new(Lines(Mutex::new(tx))), lines)
    }
}

/// The writer thread: finish what a full pipe did not take, then let senders
/// write again. It may block, since nobody waits for it.
fn write_rest(pipe: &Pipe, queue: &mpsc::Receiver<Rest>) {
    for (frame, done) in queue {
        let direct = pipe.gate.lock().direct;
        // Only this thread writes while its lines wait, so the pipe may block.
        let written = (!direct || pipe.sink.set_nonblocking(false).is_ok())
            && write_all(&*pipe.sink, &frame[done..]).is_ok();
        let mut gate = pipe.gate.lock();
        gate.waiting -= 1;
        if !written {
            gate.closed = true;
            return;
        }
        if gate.waiting == 0 && direct {
            // If it cannot be made so again, this thread writes from now on.
            gate.direct = pipe.sink.set_nonblocking(true).is_ok();
        }
    }
}

fn write_all(sink: &dyn Sink, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match sink.write_some(bytes) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Condvar;
    use std::thread::ThreadId;
    use std::time::{Duration, Instant};

    /// A pipe that holds `room` bytes until the test reads them.
    struct Small {
        room: usize,
        can_be_nonblocking: bool,
        state: Mutex<State>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct State {
        held: Vec<u8>,
        read: Vec<u8>,
        nonblocking: bool,
        broken: bool,
        writers: Vec<ThreadId>,
    }

    impl Small {
        fn new(room: usize, can_be_nonblocking: bool) -> Arc<Self> {
            Arc::new(Small {
                room,
                can_be_nonblocking,
                state: Mutex::new(State::default()),
                changed: Condvar::new(),
            })
        }

        /// Read until `n` bytes have come in all.
        fn read(&self, n: usize) -> String {
            let until = Instant::now() + Duration::from_secs(20);
            let mut s = self.state.lock();
            loop {
                let held = std::mem::take(&mut s.held);
                s.read.extend(held);
                self.changed.notify_all();
                if s.read.len() >= n {
                    return String::from_utf8(s.read.clone()).unwrap();
                }
                assert!(Instant::now() < until, "{} of {n} bytes", s.read.len());
                s = self
                    .changed
                    .wait_timeout(s, Duration::from_millis(20))
                    .unwrap()
                    .0;
            }
        }
    }

    impl Sink for Arc<Small> {
        fn write_some(&self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut s = self.state.lock();
            loop {
                if s.broken {
                    return Err(ErrorKind::BrokenPipe.into());
                }
                let n = bytes.len().min(self.room - s.held.len());
                if n > 0 {
                    s.held.extend_from_slice(&bytes[..n]);
                    s.writers.push(std::thread::current().id());
                    self.changed.notify_all();
                    return Ok(n);
                }
                if s.nonblocking {
                    return Err(ErrorKind::WouldBlock.into());
                }
                s = self.changed.wait(s).unwrap();
            }
        }

        fn set_nonblocking(&self, on: bool) -> std::io::Result<()> {
            if !self.can_be_nonblocking {
                return Err(ErrorKind::Unsupported.into());
            }
            self.state.lock().nonblocking = on;
            Ok(())
        }
    }

    #[test]
    fn a_line_and_its_newline_are_one_write_by_the_sender() {
        let pipe = Small::new(1000, true);
        let link = BridgeLink::new(pipe.clone());
        link.send("{}".into()).unwrap();
        link.send("x".repeat(500)).unwrap();
        let me = std::thread::current().id();
        assert_eq!(pipe.state.lock().writers, [me, me]);
        assert!(pipe.read(504).starts_with("{}\nxxx"));
    }

    /// Nobody reads: sending goes on, in order, and once the pipe is read the
    /// sender writes itself again.
    #[test]
    fn a_full_pipe_blocks_no_sender_and_keeps_the_order() {
        let pipe = Small::new(10, true);
        let link = BridgeLink::new(pipe.clone());
        let mut want = String::new();
        for i in 0..50 {
            let line = format!("line {i}{}", "-".repeat(i));
            want.push_str(&line);
            want.push('\n');
            link.send(line).unwrap();
        }
        assert_eq!(pipe.read(want.len()), want);
        let me = std::thread::current().id();
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            link.send("on".into()).unwrap();
            want.push_str("on\n");
            assert_eq!(pipe.read(want.len()), want);
            if pipe.state.lock().writers.last() == Some(&me) {
                break;
            }
            assert!(Instant::now() < until, "the sender never writes again");
        }
    }

    #[test]
    fn a_pipe_that_can_only_block_is_written_by_the_writer_thread() {
        let pipe = Small::new(4, false);
        let link = BridgeLink::new(pipe.clone());
        link.send("first".into()).unwrap();
        link.send("second".into()).unwrap();
        assert_eq!(pipe.read(13), "first\nsecond\n");
        let me = std::thread::current().id();
        assert!(!pipe.state.lock().writers.contains(&me));
    }

    #[test]
    fn a_closed_pipe_is_an_error_for_whoever_sends() {
        let pipe = Small::new(1000, true);
        let link = BridgeLink::new(pipe.clone());
        let other = link.clone();
        pipe.state.lock().broken = true;
        assert_eq!(link.send("a".into()), Err(Closed));
        assert_eq!(other.send("b".into()), Err(Closed));
    }

    /// Two threads that send at once never mix their lines.
    #[test]
    fn lines_of_several_senders_stay_whole() {
        let pipe = Small::new(64, true);
        let link = BridgeLink::new(pipe.clone());
        std::thread::scope(|s| {
            for who in ["a", "b", "c"] {
                let link = link.clone();
                s.spawn(move || {
                    for _ in 0..100 {
                        link.send(who.repeat(29)).unwrap();
                    }
                });
            }
        });
        let all = pipe.read(300 * 30);
        assert_eq!(all.lines().count(), 300);
        for line in all.lines() {
            let who = &line[..1];
            assert_eq!(line, who.repeat(29));
        }
    }
}
