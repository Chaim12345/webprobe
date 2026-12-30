// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// An upstream connection: plain TCP or TLS over it.
pub enum UpstreamConn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
    /// #1709: TLS through the legacy connector (see `legacy_tls`).
    #[cfg(feature = "legacy-tls")]
    Legacy(Box<openssl::ssl::SslStream<TcpStream>>),
}

impl Read for UpstreamConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            UpstreamConn::Plain(s) => s.read(buf),
            UpstreamConn::Tls(s) => s.read(buf),
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => s.read(buf),
        }
    }
}

impl Write for UpstreamConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            UpstreamConn::Plain(s) => s.write(buf),
            UpstreamConn::Tls(s) => s.write(buf),
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            UpstreamConn::Plain(s) => s.flush(),
            UpstreamConn::Tls(s) => s.flush(),
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => s.flush(),
        }
    }
}

impl ResponseRead for UpstreamConn {
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()> {
        match self {
            UpstreamConn::Plain(s) => s.set_read_timeout(webprobe_support::dns::socket_timeout(ms)),
            UpstreamConn::Tls(s) => s
                .get_ref()
                .set_read_timeout(webprobe_support::dns::socket_timeout(ms)),
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => s
                .get_ref()
                .set_read_timeout(webprobe_support::dns::socket_timeout(ms)),
        }
    }
    fn quick_ack(&self) {
        match self {
            UpstreamConn::Plain(s) => webprobe_support::io_traits::quick_ack(s),
            UpstreamConn::Tls(s) => webprobe_support::io_traits::quick_ack(s.get_ref()),
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => webprobe_support::io_traits::quick_ack(s.get_ref()),
        }
    }
    fn connection(&self) -> u32 {
        self.tcp().connection()
    }
}

impl webprobe_support::io_traits::ProxyIo for UpstreamConn {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.tcp().set_nonblocking(nonblocking)
    }
    fn socket(&self) -> Option<&TcpStream> {
        Some(self.tcp())
    }
}

impl UpstreamConn {
    /// Give a connection taken from a pool the timeouts a fresh one would
    /// get for the sender: its task's normal timeout for both
    /// reads and writes, or none when that is unlimited (#1472). What the
    /// last sender left on the socket does not carry over.
    pub fn apply_caller_timeouts(&self, task: webprobe_support::dns::TaskOverrides) {
        let normal =
            webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms_for(task));
        let tcp = self.tcp();
        let _ = tcp.set_read_timeout(normal);
        let _ = tcp.set_write_timeout(normal);
    }

    pub fn set_nonblocking(&self, on: bool) -> std::io::Result<()> {
        self.tcp().set_nonblocking(on)
    }

    /// Write all of `bytes` on a non-blocking connection (bounded wait).
    pub fn write_frame(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        super::write_nonblocking(self, bytes)
    }

    /// The TCP connection under this one.
    pub fn tcp(&self) -> &TcpStream {
        match self {
            UpstreamConn::Plain(s) => s,
            UpstreamConn::Tls(s) => &s.sock,
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(s) => s.get_ref(),
        }
    }

    pub fn writable(&mut self) -> bool {
        // A pooled connection is reusable only if the peer has neither closed
        // it nor sent anything unasked: bytes waiting now (a late or extra
        // response) would otherwise be read as the next request's response.
        let mut b = [0u8; 1];
        match self {
            UpstreamConn::Plain(s) => {
                let _ = s.set_nonblocking(true);
                let idle = matches!(s.peek(&mut b), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock);
                let _ = s.set_nonblocking(false);
                idle
            }
            UpstreamConn::Tls(tls) => {
                // TLS 1.3 servers send session tickets after the handshake:
                // records that carry no application data. Let rustls consume
                // whatever is waiting; only plaintext or a close is stale.
                let _ = tls.sock.set_nonblocking(true);
                let idle = matches!(tls.read(&mut b), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock);
                let _ = tls.sock.set_nonblocking(false);
                idle
            }
            #[cfg(feature = "legacy-tls")]
            UpstreamConn::Legacy(tls) => {
                let _ = tls.get_ref().set_nonblocking(true);
                let idle = matches!(tls.read(&mut b), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock);
                let _ = tls.get_ref().set_nonblocking(false);
                idle
            }
        }
    }
}

pub struct Upstream {
    pub resp: Option<Vec<u8>>,
    pub error: Option<String>,
    /// The protocol the exchange actually used: `"HTTP/1.1"`, `"HTTP/2"`
    /// (ALPN agreed) or [`HTTP2_WITHOUT_ALPN`]. Returned here instead of
    /// written to a thread-local (AR-04, F6), so a sender on another thread
    /// still reports its own protocol.
    pub protocol: &'static str,
    /// When the request went out and how long the response took, where the
    /// exchange measured it (HTTP/1 on the wire; Burp's `TimingData`).
    pub timing: Option<webprobe_support::hist::Timing>,
    /// For a tool send the extension HTTP handlers saw: the request they
    /// sent and the annotations they left.
    pub handled: Option<webprobe_support::ext::HandledExchange>,
    /// The exchange read a complete, self-delimited response with nothing
    /// left over (an h2 stream read to its end counts): the proxy may keep
    /// its client's connection open. False when unproven.
    pub reusable: bool,
    /// The heads of the interim (1xx) responses that came before `resp`,
    /// which is the final one. Empty for nearly every exchange.
    pub interim: Vec<u8>,
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream {
            resp: None,
            error: None,
            protocol: "HTTP/1.1",
            timing: None,
            handled: None,
            reusable: false,
            interim: Vec::new(),
        }
    }
}

/// One proxy listener: a bind address and port, and Burp's listener option
/// "Support HTTP/2" (request_listeners[].enable_http2, default on) and
/// "Running".
#[derive(Clone, Debug, PartialEq)]
pub struct ListenerSpec {
    pub bind: String,
    pub port: u16,
    pub http2: bool,
    /// Whether it should accept connections; off keeps the row.
    pub enabled: bool,
}

impl ListenerSpec {
    /// A listener with Burp's defaults (HTTP/2 supported).
    pub fn new(bind: &str, port: u16) -> Self {
        ListenerSpec {
            bind: bind.to_string(),
            port,
            http2: true,
            enabled: true,
        }
    }
}

/// Runtime state of one listener (for the status display).
pub struct ListenerState {
    pub spec: ListenerSpec,
    pub running: std::sync::atomic::AtomicBool,
    pub error: Mutex<Option<String>>,
    /// "Support HTTP/2", changeable without restarting the listener.
    pub http2: AtomicBool,
}

impl ListenerState {
    pub fn new(spec: ListenerSpec) -> Self {
        let http2 = AtomicBool::new(spec.http2);
        Self {
            spec,
            running: AtomicBool::new(false),
            error: Mutex::new(None),
            http2,
        }
    }
}
