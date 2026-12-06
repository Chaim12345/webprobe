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
        }
    }
}
