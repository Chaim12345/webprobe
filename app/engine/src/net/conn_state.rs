//! Upstream connection behaviour and counters: keep-alive, h2c upgrade, open and pooled connections.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct ConnState {
    /// Attempt an h2c upgrade on direct cleartext connections. Off by default:
    /// Burp never does it and Node servers drop the socket (WEBPROBE_H2C=1).
    pub h2c_upgrade: AtomicBool,
    /// `http.http1.enable_keep_alive` (ProjectDefaults.json): off by default,
    /// matching the original's outgoing suite requests.
    pub keep_alive: AtomicBool,
    /// Client connections being handled right now (see `MAX_CONNECTIONS`).
    pub active: AtomicUsize,
    pub opened: AtomicUsize,
    pub pool_hits: AtomicUsize,
}

impl Default for ConnState {
    fn default() -> Self {
        ConnState {
            h2c_upgrade: AtomicBool::new(
                std::env::var("WEBPROBE_H2C")
                    .map(|v| v == "1")
                    .unwrap_or(false),
            ),
            keep_alive: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            opened: AtomicUsize::new(0),
            pool_hits: AtomicUsize::new(0),
        }
    }
}
