//! The two per-message paths between WebProbe and an extension's sidecar
//! JVM (MX-5): lines to its stdin, and the threads that answer the engine
//! calls its handlers make.
//!
//! A line is written by the thread that has it whenever the pipe takes it
//! without blocking, which saves the hand-off to a writer thread (about
//! 23 µs on the machine of docs/specs/m0-dispatch-measurements-2026-12-09.md).
//! A bridge that stops reading must still never block a proxy thread, so
//! whatever the pipe does not take at once goes to a writer thread, and
//! every later line queues behind it until that backlog is written.

use std::io::{Error, ErrorKind};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;
use webprobe_support::sync::Mutex;

/// The bridge's stdin, as [`BridgeLink`] writes it.
pub(crate) trait Sink: Send + Sync + 'static {
    /// One write call: it may take only part of `buf`.
    fn write_some(&self, buf: &[u8]) -> std::io::Result<usize>;
    /// An error means the sink can only block, and then every line goes
    /// through the writer thread.
    fn set_nonblocking(&self, on: bool) -> std::io::Result<()>;
}

#[cfg(unix)]
impl Sink for std::os::unix::net::UnixStream {
    fn write_some(&self, buf: &[u8]) -> std::io::Result<usize> {
        let mut stream = self;
        std::io::Write::write(&mut stream, buf)
    }

    fn set_nonblocking(&self, on: bool) -> std::io::Result<()> {
        std::os::unix::net::UnixStream::set_nonblocking(self, on)
    }
}

/// What the sidecar gets as stdin, and how to get our end of it once the
/// process runs.
pub(crate) type BridgeStdin = (Stdio, Box<dyn FnOnce(&mut Child) -> Option<Box<dyn Sink>>>);

/// A socket pair, not a pipe: std can make our end non-blocking without
/// touching the end the JVM reads.
#[cfg(unix)]
pub(crate) fn bridge_stdin() -> std::io::Result<BridgeStdin> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    Ok((
        Stdio::from(std::os::fd::OwnedFd::from(theirs)),
        Box::new(move |_: &mut Child| Some(Box::new(ours) as Box<dyn Sink>)),
    ))
}

/// std cannot make a pipe non-blocking here, so the writer thread stays.
#[cfg(not(unix))]
pub(crate) fn bridge_stdin() -> std::io::Result<BridgeStdin> {
    struct Piped(Mutex<std::process::ChildStdin>);
    impl Sink for Piped {
        fn write_some(&self, buf: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(&mut *self.0.lock(), buf)
        }

        fn set_nonblocking(&self, _on: bool) -> std::io::Result<()> {
            Err(Error::from(ErrorKind::Unsupported))
        }
    }
    Ok((
        Stdio::piped(),
        Box::new(|child: &mut Child| {
            let stdin = child.stdin.take()?;
            Some(Box::new(Piped(Mutex::new(stdin))) as Box<dyn Sink>)
        }),
    ))
}

#[derive(Default)]
struct Gate {
    /// Lines handed to the writer thread and not yet written. While it is
    /// not zero nobody writes directly, so lines keep their order.
    backlog: usize,
    broken: bool,
}

struct Pipe {
    sink: Box<dyn Sink>,
    /// The sink took the non-blocking mode.
    direct: bool,
    gate: Mutex<Gate>,
}

/// A line for the writer thread, and how much of it is already written.
type Rest = (Vec<u8>, usize);

/// The sending side of the bridge's stdin. The pipe closes when the last
/// clone is gone and the backlog is written.
#[derive(Clone)]
pub(crate) struct BridgeLink {
    pipe: Arc<Pipe>,
    queue: mpsc::Sender<Rest>,
}

impl BridgeLink {
    /// None when the writer thread cannot be started.
    pub(crate) fn new(sink: Box<dyn Sink>) -> Option<BridgeLink> {
        let direct = sink.set_nonblocking(true).is_ok();
        let pipe = Arc::new(Pipe {
            sink,
            direct,
            gate: Mutex::new(Gate::default()),
        });
        let (queue, rest) = mpsc::channel();
        let writer = Arc::clone(&pipe);
        webprobe_support::util::try_spawn_named("ext_host", move || write_backlog(&writer, rest))
            .ok()?;
        Some(BridgeLink { pipe, queue })
    }

    /// Send one message as one line. False when the bridge's stdin is gone.
    /// Never blocks on a bridge that does not read.
    pub(crate) fn send(&self, msg: &serde_json::Value) -> bool {
        let frame = frame(msg);
        let mut gate = self.pipe.gate.lock();
        if gate.broken {
            return false;
        }
        let mut at = 0;
        if self.pipe.direct && gate.backlog == 0 {
            while at < frame.len() {
                match self.pipe.sink.write_some(&frame[at..]) {
                    Ok(n) if n > 0 => at += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    _ => {
                        gate.broken = true;
                        return false;
                    }
                }
            }
            if at == frame.len() {
                return true;
            }
        }
        gate.backlog += 1;
        self.queue.send((frame, at)).is_ok()
    }

    /// A link whose lines the test reads itself.
    #[cfg(test)]
    pub(crate) fn capture() -> (BridgeLink, mpsc::Receiver<(Vec<u8>, usize)>) {
        struct Nowhere;
        impl Sink for Nowhere {
            fn write_some(&self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn set_nonblocking(&self, _on: bool) -> std::io::Result<()> {
                Err(Error::from(ErrorKind::Unsupported))
            }
        }
        let (queue, rest) = mpsc::channel();
        let pipe = Arc::new(Pipe {
            sink: Box::new(Nowhere),
            direct: false,
            gate: Mutex::new(Gate::default()),
        });
        (BridgeLink { pipe, queue }, rest)
    }
}

/// `msg` and its newline in one buffer, sized up front: a large body is
/// written out once, without the buffer growing step by step, and leaves in
/// one write call instead of one for the line and one for the newline.
fn frame(msg: &serde_json::Value) -> Vec<u8> {
    let size = msg.as_object().map_or(64, |m| {
        m.iter()
            .map(|(k, v)| k.len() + v.as_str().map_or(16, str::len) + 6)
            .sum::<usize>()
    });
    let mut out = Vec::with_capacity(size + 16);
    // Writing a Value into memory cannot fail.
    let _ = serde_json::to_writer(&mut out, msg);
    out.push(b'\n');
    out
}

/// The writer thread: blocking writes of what the pipe did not take.
fn write_backlog(pipe: &Pipe, rest: mpsc::Receiver<Rest>) {
    for (frame, at) in rest {
        // The backlog is not zero, so no direct writer is in the pipe.
        let written = (!pipe.direct || pipe.sink.set_nonblocking(false).is_ok())
            && write_all(&*pipe.sink, &frame[at..]).is_ok();
        let mut gate = pipe.gate.lock();
        gate.backlog -= 1;
        let restored = !pipe.direct || gate.backlog > 0 || pipe.sink.set_nonblocking(true).is_ok();
        if !written || !restored {
            gate.broken = true;
            return;
        }
    }
}

fn write_all(sink: &dyn Sink, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match sink.write_some(buf) {
            Ok(0) => return Err(Error::from(ErrorKind::WriteZero)),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// How long an idle call thread stays.
const KEEP: Duration = Duration::from_secs(30);
/// Idle call threads kept per extension.
const IDLE_MAX: usize = 8;

type Call = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct Idle {
    /// Threads waiting for a call, the most recently used last.
    workers: Vec<(u64, mpsc::Sender<Call>)>,
    next: u64,
    closed: bool,
}

/// Threads that answer an extension's engine calls, reused so a re-entrant
/// call does not pay for starting a thread.
///
/// A call never waits for a busy thread: it goes to an idle one or to a new
/// one. So a call that itself waits on the bridge (and so on a further
/// call) cannot deadlock here, and no call runs on the reader thread or on a
/// thread that waits for the handler which made it.
#[derive(Clone, Default)]
pub(crate) struct CallPool(Arc<Mutex<Idle>>);

impl CallPool {
    /// False when no thread could be started: `job` will not run.
    pub(crate) fn run(&self, job: impl FnOnce() + Send + 'static) -> bool {
        let mut job: Call = Box::new(job);
        loop {
            let idle = self.0.lock().workers.pop();
            let Some((_, worker)) = idle else { break };
            match worker.send(job) {
                Ok(()) => return true,
                Err(gone) => job = gone.0,
            }
        }
        let pool = Arc::clone(&self.0);
        webprobe_support::util::try_spawn_named("ext_call", move || answer(&pool, job)).is_ok()
    }

    /// Let the idle threads end; busy ones end after their call.
    pub(crate) fn close(&self) {
        let mut idle = self.0.lock();
        idle.closed = true;
        idle.workers.clear();
    }
}

fn answer(pool: &Mutex<Idle>, mut job: Call) {
    let id = {
        let mut idle = pool.lock();
        idle.next += 1;
        idle.next
    };
    loop {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).is_err() {
            webprobe_support::notice::toast(
                webprobe_support::notice::Level::Warn,
                "worker thread 'ext_call' panicked in an extension call; the session continues"
                    .to_string(),
            );
        }
        // The list holds the only sender, so closing the pool ends the wait.
        let (next, wait) = mpsc::channel::<Call>();
        {
            let mut idle = pool.lock();
            if idle.closed || idle.workers.len() >= IDLE_MAX {
                return;
            }
            idle.workers.push((id, next));
        }
        job = match wait.recv_timeout(KEEP) {
            Ok(job) => job,
            Err(_) => {
                let still_listed = {
                    let mut idle = pool.lock();
                    let before = idle.workers.len();
                    idle.workers.retain(|w| w.0 != id);
                    idle.workers.len() != before
                };
                if still_listed {
                    return;
                }
                // `run` took this thread as the wait ran out: its call is
                // on the way (or the pool closed and there is none).
                let Ok(job) = wait.recv() else { return };
                job
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    #[cfg(unix)]
    #[test]
    fn a_bridge_that_does_not_read_never_blocks_a_sender_and_lines_keep_their_order() {
        use std::io::BufRead;
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let link = BridgeLink::new(Box::new(ours)).unwrap();
        // Far more than the socket holds, with nobody reading: a sender that
        // blocked would hang the test here.
        let body = "x".repeat(64 * 1024);
        for n in 0..100 {
            assert!(link.send(&serde_json::json!({"n": n, "raw": body})));
        }
        let mut lines = std::io::BufReader::new(theirs).lines();
        for n in 0..100 {
            let line = lines.next().unwrap().unwrap();
            let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(msg["n"], n);
            assert_eq!(msg["raw"].as_str().unwrap().len(), body.len());
        }
        // The backlog is written: the next line goes out directly again.
        assert!(link.send(&serde_json::json!({"n": 100})));
        assert_eq!(lines.next().unwrap().unwrap(), r#"{"n":100}"#);
        drop(link);
        assert!(lines.next().is_none(), "dropping the link closes the pipe");
    }

    #[cfg(unix)]
    #[test]
    fn sending_to_a_closed_bridge_reports_failure() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let link = BridgeLink::new(Box::new(ours)).unwrap();
        drop(theirs);
        assert!(!link.send(&serde_json::json!({"type": "ping"})));
    }

    #[test]
    fn a_call_waiting_for_another_call_does_not_block_it() {
        let pool = CallPool::default();
        let (release, held) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel::<&str>();
        let outer = done.clone();
        assert!(pool.run(move || {
            held.recv_timeout(WAIT).unwrap();
            outer.send("outer").unwrap();
        }));
        assert!(pool.run(move || {
            done.send("inner").unwrap();
            release.send(()).unwrap();
        }));
        assert_eq!(finished.recv_timeout(WAIT).unwrap(), "inner");
        assert_eq!(finished.recv_timeout(WAIT).unwrap(), "outer");
        pool.close();
    }

    #[test]
    fn an_idle_call_thread_takes_the_next_call() {
        let pool = CallPool::default();
        let (done, finished) = mpsc::channel();
        let first = done.clone();
        assert!(pool.run(move || first.send(std::thread::current().id()).unwrap()));
        let one = finished.recv_timeout(WAIT).unwrap();
        // The thread lists itself as idle just after its call returns.
        let started = std::time::Instant::now();
        while pool.0.lock().workers.is_empty() {
            assert!(started.elapsed() < WAIT, "the thread never became idle");
            std::thread::yield_now();
        }
        assert!(pool.run(move || done.send(std::thread::current().id()).unwrap()));
        assert_eq!(finished.recv_timeout(WAIT).unwrap(), one);
        pool.close();
    }
}
