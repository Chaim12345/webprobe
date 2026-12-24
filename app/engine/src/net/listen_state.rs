//! The proxy listeners: their specs, running and restart flags, and the default port.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct ListenState {
    /// Extra proxy listeners beyond the primary one (bind address + port).
    pub all: Mutex<Vec<Arc<ListenerState>>>,
    /// Bumped whenever the listener set changes; workers watch it.
    pub generation: AtomicU64,
    pub running: AtomicBool,
    pub restart: AtomicBool,
    /// The primary listener's "Support HTTP/2" (ProjectDefaults.json
    /// request_listeners[].enable_http2, default on): ALPN offers h2 to
    /// HTTPS clients. Extra listeners have their own (`ListenerState`).
    pub http2: AtomicBool,
    /// Burp's listener "Redirect to host / port": requests arriving on the
    /// listener with this port all go to the given host and port, whatever
    /// host they name.
    pub redirects: Mutex<std::collections::HashMap<u16, (String, u16)>>,
    pub proxy_port: std::sync::atomic::AtomicU16,
    /// The primary listener is switched off (Burp's "Running" box clear).
    /// Read, as `proxy_port` is, when the listener starts or restarts.
    pub off: AtomicBool,
    /// No listener is opened yet: the project that says how is still to come.
    pub held: AtomicBool,
    /// The primary listener takes connections on all interfaces, not only
    /// on loopback.
    pub all_interfaces: AtomicBool,
    /// The port the primary listener is bound to while it accepts, 0 when
    /// it is not. `proxy_port` is the requested port and changes before a
    /// restart binds it (#650 item 3); this one is only ever a live port.
    pub bound_port: std::sync::atomic::AtomicU16,
}

impl ListenState {
    /// The address the primary listener binds.
    pub fn primary_bind(&self) -> &'static str {
        if self.all_interfaces.load(Ordering::SeqCst) {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }
    }
}

impl Default for ListenState {
    fn default() -> Self {
        ListenState {
            all: Mutex::new(Vec::new()),
            generation: AtomicU64::new(0),
            running: AtomicBool::new(false),
            restart: AtomicBool::new(false),
            http2: AtomicBool::new(true),
            redirects: Mutex::new(std::collections::HashMap::new()),
            proxy_port: std::sync::atomic::AtomicU16::new(8080),
            off: AtomicBool::new(false),
            held: AtomicBool::new(false),
            all_interfaces: AtomicBool::new(false),
            bound_port: std::sync::atomic::AtomicU16::new(0),
        }
    }
}
