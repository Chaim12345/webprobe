// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

/// A body without length information is bounded by the open-ended
/// timeout (ProjectDefaults.json connections.timeouts). (Moved from
/// net/types.rs with the traits that use it, L8 #38.)
pub const OPEN_ENDED_RESPONSE_TIMEOUT_MS: u64 = 10000;

pub trait ResponseRead: Read {
    /// The read timeout from now on (idle time allowed between reads).
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()>;
    /// A body without length information is bounded by the open-ended
    /// timeout (ProjectDefaults.json connections.timeouts).
    fn set_open_ended_timeout(&self) -> std::io::Result<()> {
        self.set_read_timeout_ms(crate::dns::open_ended_timeout_ms())
    }
    /// The caller's own limit on each wait for response data, when this one
    /// exchange carries one (an extension's `withResponseTimeout`). A reader
    /// that has one keeps it for a body without length information and
    /// reports a wait that ran out as an error, not as the end of the body.
    fn send_timeout_ms(&self) -> Option<u64> {
        None
    }
    /// Ask the kernel to acknowledge what arrives next at once, where it
    /// can ([`quick_ack`]). Nothing by default.
    fn quick_ack(&self) {}
    /// The number of the connection ([`crate::connections`]); 0 when it has
    /// none.
    fn connection(&self) -> u32 {
        0
    }
}

/// Acknowledge incoming segments immediately for now (Linux `TCP_QUICKACK`;
/// nothing elsewhere). A server that writes a response head and body as two
/// small segments holds the second until the first is acknowledged, and a
/// connection past its first exchanges delays that acknowledgement by about
/// 40 ms. Asked for before each response is read, since the kernel drops
/// the mode again by itself.
pub fn quick_ack(socket: &TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = rustix::net::sockopt::set_tcp_quickack(socket, true);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
    }
}

/// How long a tunnel is silent before the kernel asks whether the peer is
/// still there.
const KEEP_ALIVE_AFTER: Duration = Duration::from_secs(60);

/// Turn on TCP keep-alive: a peer that disappeared without closing (a laptop
/// put to sleep, a dropped network) then ends the connection with an error
/// instead of leaving it open for good. For connections that may be silent
/// for long and are not bounded by a read timeout. Best effort.
pub fn keep_alive(socket: &TcpStream) {
    let _ = socket2::SockRef::from(socket)
        .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(KEEP_ALIVE_AFTER));
}

/// A loopback port where nothing answers, and that no other program gets
/// while this is kept. It is bound and not listened on, so that a connection
/// is refused. macOS lets such a connection time out: there the port listens
/// and closes each one at once. Not so elsewhere: with it a page of the DOM
/// check now and then hung or was missed on a busy machine.
pub struct DeadPort {
    port: u16,
    #[cfg(not(target_os = "macos"))]
    _socket: socket2::Socket,
    /// Its thread ends when this is gone.
    #[cfg(target_os = "macos")]
    kept: Option<std::sync::mpsc::Sender<()>>,
}

impl DeadPort {
    #[cfg(not(target_os = "macos"))]
    pub fn reserve() -> std::io::Result<Self> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
        let any = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        socket.bind(&any.into())?;
        let bound = socket.local_addr()?.as_socket().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no loopback port")
        })?;
        Ok(DeadPort {
            port: bound.port(),
            _socket: socket,
        })
    }

    #[cfg(target_os = "macos")]
    pub fn reserve() -> std::io::Result<Self> {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let (kept, end) = channel::<()>();
        crate::util::spawn_contained("dead_port", move || {
            for connection in listener.incoming() {
                // Out of file handles, say: not a busy loop.
                let pause = Duration::from_millis(if connection.is_ok() { 0 } else { 50 });
                drop(connection);
                if end.recv_timeout(pause) == Err(RecvTimeoutError::Disconnected) {
                    break;
                }
            }
        });
        Ok(DeadPort {
            port,
            kept: Some(kept),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

#[cfg(target_os = "macos")]
impl Drop for DeadPort {
    fn drop(&mut self) {
        self.kept = None;
        // Wakes the thread, which then lets go of the port.
        let at = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, self.port));
        let _ = TcpStream::connect_timeout(&at, Duration::from_secs(1));
    }
}

impl ResponseRead for TcpStream {
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()> {
        self.set_read_timeout(crate::dns::socket_timeout(ms))
    }
    fn quick_ack(&self) {
        quick_ack(self)
    }
    fn connection(&self) -> u32 {
        crate::connections::number_of(self)
    }
}

impl ResponseRead for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()> {
        self.get_ref()
            .set_read_timeout(crate::dns::socket_timeout(ms))
    }
    fn quick_ack(&self) {
        quick_ack(self.get_ref())
    }
    fn connection(&self) -> u32 {
        self.get_ref().connection()
    }
}

pub trait ProxyIo: Read + Write {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()>;
    /// The peer closed the connection (checked without consuming data).
    fn peer_closed(&self) -> bool {
        false
    }
    /// The socket underneath, when there is one to wait on (an HTTP/2
    /// stream has none).
    fn socket(&self) -> Option<&TcpStream> {
        None
    }
    /// The client connection's (local, peer) addresses: the socket's, or
    /// for a stream with no socket of its own (an HTTP/2 stream) the
    /// connection it runs on, when the stream carries them (#885, #897).
    fn conn_addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        let s = self.socket()?;
        Some((s.local_addr().ok()?, s.peer_addr().ok()?))
    }
}

/// Block until one of `sockets` has something to read (data, EOF or an
/// error) or `timeout` passes. A relay that found nothing to do waits here
/// instead of waking every few milliseconds (AR-06).
///
/// Where the kernel cannot be asked (no socket, or the poll failed) this is
/// a short sleep.
pub fn wait_readable(sockets: &[&TcpStream], timeout: Duration) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = PollFlags::IN | PollFlags::RDHUP;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = PollFlags::IN;
    let mut fds: Vec<PollFd> = sockets.iter().map(|s| PollFd::new(*s, flags)).collect();
    if !wait_for(&mut fds, timeout) {
        fallback_pause(timeout.min(SOCKET_WAIT_PAUSE));
    }
}

/// Wait for one of `fds`: poll(2), and WSAPoll on Windows. False when the
/// kernel could not be asked, so that the caller does not spin.
fn wait_for(fds: &mut [PollFd], timeout: Duration) -> bool {
    let wait = Timespec {
        tv_sec: timeout.as_secs() as _,
        tv_nsec: timeout.subsec_nanos() as _,
    };
    !fds.is_empty() && matches!(poll(fds, Some(&wait)), Ok(_) | Err(rustix::io::Errno::INTR))
}

/// Make our end of a child's stdin non-blocking, or blocking again. The
/// child's end is another open file and stays as it is. An error where std and
/// the system calls we have cannot do it (not Unix).
pub fn set_stdin_nonblocking(stdin: &std::process::ChildStdin, on: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        rustix::io::ioctl_fionbio(stdin, on).map_err(Into::into)
    }
    #[cfg(not(unix))]
    {
        let _ = (stdin, on);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Let the pipe to a child's stdin hold up to `bytes`, where the system lets us
/// (Linux, within the user's limits); it stays as it is elsewhere.
pub fn enlarge_stdin(stdin: &std::process::ChildStdin, bytes: usize) {
    #[cfg(target_os = "linux")]
    let _ = rustix::pipe::fcntl_setpipe_size(stdin, bytes);
    #[cfg(not(target_os = "linux"))]
    let _ = (stdin, bytes);
}

/// Block until `socket` can take more bytes (or has an error) or `timeout`
/// passes. A writer whose peer's window is full waits here instead of
/// sleeping and retrying (AR-06).
///
/// Where the poll failed this is a short sleep.
pub fn wait_writable(socket: &TcpStream, timeout: Duration) {
    if !wait_for(&mut [PollFd::new(socket, PollFlags::OUT)], timeout) {
        fallback_pause(timeout.min(Duration::from_millis(2)));
    }
}

/// What a readiness wait does where the kernel cannot be asked: a plain
/// pause, as the loops did before they waited on sockets. The one place a
/// socket loop sleeps (AR-06).
pub fn fallback_pause(at_most: Duration) {
    std::thread::sleep(at_most);
}

/// The longest a socket wait sleeps where the kernel cannot be asked: data
/// that arrives meanwhile waits at most this long.
const SOCKET_WAIT_PAUSE: Duration = Duration::from_millis(10);

/// The peer closed or reset the connection, seen without consuming data.
///
/// On Linux this asks the kernel directly (POLLRDHUP), so a FIN is seen
/// even when unread bytes sit in front of it: a clean TLS close leaves its
/// close_notify record unread, and a peek would report data, not EOF.
/// Elsewhere it falls back to the peek.
pub fn tcp_closed(s: &TcpStream) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let gone = PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR;
        let mut fds = [PollFd::new(s, PollFlags::RDHUP)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if poll(&mut fds, Some(&zero)).is_ok() {
            return fds[0].revents().intersects(gone);
        }
    }
    tcp_closed_by_peek(s)
}

/// EOF or a hard error on a (non-blocking) socket, seen with a peek that
/// consumes nothing.
fn tcp_closed_by_peek(s: &TcpStream) -> bool {
    let mut b = [0u8; 1];
    match s.peek(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::TimedOut
        ),
    }
}

impl ProxyIo for TcpStream {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.set_nonblocking(nonblocking)
    }
    fn peer_closed(&self) -> bool {
        tcp_closed(self)
    }
    fn socket(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl<S: ProxyIo> ProxyIo for rustls::StreamOwned<rustls::ServerConnection, S> {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.get_ref().set_nonblocking_io(nonblocking)
    }
    fn peer_closed(&self) -> bool {
        self.get_ref().peer_closed()
    }
    fn socket(&self) -> Option<&TcpStream> {
        self.get_ref().socket()
    }
}

impl ProxyIo for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.get_ref().set_nonblocking(nonblocking)
    }
    fn peer_closed(&self) -> bool {
        tcp_closed(self.get_ref())
    }
    fn socket(&self) -> Option<&TcpStream> {
        Some(self.get_ref())
    }
}

/// Bytes read past the end of one exchange belong to the next one on the
/// connection. `Preloaded` replays them before touching the inner stream, so
/// a coalesced write (a request plus the next pipelined request, or CONNECT
/// plus the TLS ClientHello) is never dropped or forwarded unmanaged.
pub struct Preloaded<S> {
    pending: std::collections::VecDeque<u8>,
    inner: S,
}

impl<S> Preloaded<S> {
    pub fn new(pending: Vec<u8>, inner: S) -> Self {
        Self {
            pending: pending.into(),
            inner,
        }
    }

    /// The wrapped stream once every preloaded byte has been read.
    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: Read> Read for Preloaded<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.pending.is_empty() {
            let n = buf.len().min(self.pending.len());
            let (a, b) = self.pending.as_slices();
            let from_a = n.min(a.len());
            buf[..from_a].copy_from_slice(&a[..from_a]);
            if n > from_a {
                buf[from_a..n].copy_from_slice(&b[..n - from_a]);
            }
            self.pending.drain(..n);
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for Preloaded<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<S: ProxyIo> ProxyIo for Preloaded<S> {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.inner.set_nonblocking_io(nonblocking)
    }
    fn peer_closed(&self) -> bool {
        self.pending.is_empty() && self.inner.peer_closed()
    }
    fn socket(&self) -> Option<&TcpStream> {
        self.inner.socket()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener};

    #[test]
    fn a_dead_port_answers_nothing_and_stays_taken() {
        let dead = DeadPort::reserve().expect("a port");
        let at = ("127.0.0.1", dead.port());
        for _ in 0..3 {
            // Where the close is quicker than the call, connecting fails.
            if let Ok(mut connection) = TcpStream::connect(at) {
                let limit = Duration::from_secs(10);
                connection.set_read_timeout(Some(limit)).unwrap();
                let start = std::time::Instant::now();
                assert!(!matches!(connection.read(&mut [0; 8]), Ok(1..)));
                assert!(start.elapsed() < limit, "it was not closed");
            }
        }
        assert!(TcpListener::bind(at).is_err(), "another program got it");
    }

    /// A child that reads nothing: what its stdin takes is what the pipe holds.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_enlarged_pipe_takes_a_large_message_at_once() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        enlarge_stdin(&stdin, 1 << 20);
        set_stdin_nonblocking(&stdin, true).unwrap();
        let holds = rustix::pipe::fcntl_getpipe_size(&stdin).unwrap();
        let taken = stdin.write(&vec![b'x'; 200_000]).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        // Where the user's limit refused it the pipe is as it was.
        assert_eq!(taken, holds.min(200_000));
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        (server, client)
    }

    /// Look for up to two seconds: the FIN travels through the kernel.
    fn eventually(mut check: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if check() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        check()
    }

    /// AR-06: an idle wait lasts its timeout; data or a close ends it early.
    #[test]
    fn wait_readable_returns_on_data_or_close_and_otherwise_waits() {
        let (server, mut client) = pair();
        let long = Duration::from_secs(5);
        let t = std::time::Instant::now();
        wait_readable(&[&server], Duration::from_millis(80));
        assert!(t.elapsed() >= Duration::from_millis(60), "idle: waited");
        client.write_all(b"x").unwrap();
        let t = std::time::Instant::now();
        wait_readable(&[&server], long);
        assert!(t.elapsed() < Duration::from_secs(2), "data wakes the wait");
        let mut b = [0u8; 1];
        assert_eq!((&server).read(&mut b).unwrap(), 1);
        client.shutdown(Shutdown::Write).unwrap();
        let t = std::time::Instant::now();
        wait_readable(&[&server], long);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "a close wakes the wait"
        );
    }

    /// A full send buffer lasts the wait out; a peer that reads ends it.
    #[test]
    fn wait_writable_returns_when_the_peer_reads_and_otherwise_waits() {
        let (mut server, mut client) = pair();
        // Full only when it stays full: the kernel moves bytes on by itself.
        let mut full = false;
        while !full {
            while server.write(&[b'x'; 65536]).is_ok() {}
            wait_writable(&server, Duration::from_millis(100));
            full = server.write(b"x").is_err();
        }
        let t = std::time::Instant::now();
        wait_writable(&server, Duration::from_millis(80));
        assert!(t.elapsed() >= Duration::from_millis(60), "full: waited");
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            client.set_read_timeout(Some(Duration::from_millis(300)))?;
            std::io::copy(&mut client, &mut std::io::sink())
        });
        let t = std::time::Instant::now();
        wait_writable(&server, Duration::from_secs(10));
        assert!(t.elapsed() < Duration::from_secs(5), "room wakes the wait");
        // It ends with the read timeout, once nothing more comes.
        let _ = reader.join().unwrap();
    }

    /// No socket to ask about: a short pause, not a busy loop or a long one.
    #[test]
    fn a_wait_without_sockets_is_short() {
        let t = std::time::Instant::now();
        wait_readable(&[], Duration::from_secs(5));
        assert!(t.elapsed() >= SOCKET_WAIT_PAUSE);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn an_open_connection_is_not_closed_with_or_without_unread_data() {
        let (server, mut client) = pair();
        assert!(!tcp_closed(&server));
        client.write_all(b"unread").unwrap();
        assert!(!eventually(|| tcp_closed(&server)));
    }

    /// F9 (#241): a clean TLS close arrives as a close_notify record followed
    /// by FIN, so unread bytes sit in front of the FIN. A peek reports data;
    /// the Linux path must still see the close.
    #[test]
    fn a_fin_behind_unread_data_is_seen_where_the_kernel_reports_it() {
        let (server, mut client) = pair();
        client.write_all(b"close_notify stand-in").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let seen = eventually(|| tcp_closed(&server));
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert!(seen, "POLLRDHUP reports the FIN behind unread data");
        } else {
            // The peek fallback sees the unread bytes, not the FIN: the
            // documented gap on other platforms.
            assert!(!seen);
        }
        // The bytes were not consumed by looking.
        let mut b = [0u8; 5];
        assert_eq!(server.peek(&mut b).unwrap(), 5);
    }

    #[test]
    fn a_fin_with_nothing_unread_is_seen_everywhere() {
        let (server, client) = pair();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(eventually(|| tcp_closed(&server)));
    }
}
