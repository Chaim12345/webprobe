//! Scanner sends a stop can cut short (AR-06).
//!
//! A scanner request blocked on a slow server holds its thread until the
//! read timeout, so a stopped scan, or a project switch that waits for it,
//! could outlive the stop by that long. Each scanner send registers its
//! socket here while it is in flight; [`abort_scanner_sends`] shuts those
//! sockets down and, on Windows, cancels the calls already blocked on them,
//! so a blocked read returns at once. Sends of other tools are not
//! registered.

use std::collections::BTreeMap;
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;

use webprobe_support::sync::Mutex;

use super::{SendContext, Shared, UpstreamConn};

crate::net::tool_slot!(
    /// The scanner sends in flight, by send number (the first field counts
    /// sends), each with what cuts it short.
    InFlight(Mutex<(u64, BTreeMap<u64, Cut>)>)
);

/// How a send in flight is cut short.
pub(crate) enum Cut {
    /// It has the connection to itself: the socket is shut down.
    Socket(TcpStream),
    /// It is one stream of an HTTP/2 connection that others use too
    /// (#1803): the stream is told to stop, and the connection goes on.
    Stream(Arc<dyn Fn() + Send + Sync>),
}

/// Removes a send's socket from the registry when the send ends.
pub(crate) struct InFlightSend {
    slot: InFlight,
    id: u64,
}

impl Drop for InFlightSend {
    fn drop(&mut self) {
        self.slot.lock().1.remove(&self.id);
    }
}

/// Register the socket of a scanner send for the length of the send.
pub(crate) fn register(
    shared: &Shared,
    ctx: &SendContext,
    conn: &UpstreamConn,
) -> Option<InFlightSend> {
    if ctx.tool != Some("Scanner") {
        return None;
    }
    let tcp = conn.tcp().try_clone().ok()?;
    Some(put(shared, Cut::Socket(tcp)))
}

/// Register a scanner send that is one stream of a shared HTTP/2
/// connection: `stop` ends that stream alone.
pub(crate) fn register_stream(
    shared: &Shared,
    ctx: &SendContext,
    stop: impl Fn() + Send + Sync + 'static,
) -> Option<InFlightSend> {
    (ctx.tool == Some("Scanner")).then(|| put(shared, Cut::Stream(Arc::new(stop))))
}

fn put(shared: &Shared, cut: Cut) -> InFlightSend {
    let slot: InFlight = shared.tool_state.get_or_insert();
    let id = {
        let mut guard = slot.lock();
        guard.0 += 1;
        let id = guard.0;
        guard.1.insert(id, cut);
        id
    };
    InFlightSend { slot, id }
}

/// Shut down the socket of every scanner send in flight; returns how many.
/// A send cut this way ends with an error, as a reset connection does.
pub fn abort_scanner_sends(shared: &Shared) -> usize {
    let slot: InFlight = shared.tool_state.get_or_insert();
    let guard = slot.lock();
    for cut in guard.1.values() {
        match cut {
            Cut::Socket(socket) => {
                let _ = socket.shutdown(Shutdown::Both);
                // After the shutdown: a read that starts later is refused.
                #[cfg(windows)]
                cancel_blocked_io(socket);
            }
            Cut::Stream(stop) => stop(),
        }
    }
    guard.1.len()
}

/// End the calls blocked on `socket` in any thread. On Windows a shutdown
/// refuses later reads but leaves one that is already waiting to its read
/// timeout.
#[cfg(windows)]
fn cancel_blocked_io(socket: &TcpStream) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(file: *mut c_void, overlapped: *mut c_void) -> i32;
    }
    // SAFETY: the borrow keeps the socket's handle open for the call, and a
    // null `overlapped` asks for all of its pending calls. A failure means
    // nothing was pending.
    unsafe {
        CancelIoEx(
            socket.as_raw_socket() as usize as *mut c_void,
            std::ptr::null_mut(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A scanner send blocked on a server that never answers ends as soon
    /// as the scanner's sends are aborted, not at the read timeout.
    #[test]
    fn an_abort_cuts_a_blocked_scanner_send_short() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = listener.accept() {
                // The request has arrived, so the send is on its way into
                // the blocking read this test is about.
                let mut request = [0u8; 1024];
                let _ = std::io::Read::read(&mut socket, &mut request);
                let _ = tx.send(socket);
            }
        });
        let shared = Shared::in_memory();
        let t0 = Instant::now();
        let send = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let _tool = crate::net::tool_scope("Scanner");
                crate::net::send_raw(
                    &shared,
                    "127.0.0.1",
                    port,
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
            })
        };
        // The server holds the connection open and never answers.
        let _held = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while abort_scanner_sends(&shared) == 0 {
            assert!(Instant::now() < until, "the send registered its socket");
            std::thread::sleep(Duration::from_millis(10));
        }
        send.join().unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "cut short, not left to the read timeout: {:?}",
            t0.elapsed()
        );
        assert_eq!(abort_scanner_sends(&shared), 0, "the send deregistered");
    }

    /// Other tools' sends are not registered.
    #[test]
    fn only_scanner_sends_register() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let shared = Shared::in_memory();
        let conn = UpstreamConn::Plain(
            std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap(),
        );
        let repeater = {
            let _tool = crate::net::tool_scope("Repeater");
            SendContext::capture()
        };
        assert!(register(&shared, &repeater, &conn).is_none());
        let scanner = {
            let _tool = crate::net::tool_scope("Scanner");
            SendContext::capture()
        };
        let guard = register(&shared, &scanner, &conn);
        assert!(guard.is_some());
        assert_eq!(abort_scanner_sends(&shared), 1);
        drop(guard);
        assert_eq!(abort_scanner_sends(&shared), 0);
    }
}
