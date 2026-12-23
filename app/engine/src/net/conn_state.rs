//! Upstream connection behaviour and counters: h2c upgrade, open and pooled connections.
//! HTTP/1 keep-alive (`http.http1.enable_keep_alive`) is owned here, once:
//! `scan_config::{keep_alive, set_keep_alive, http_options}` read and write
//! this field, and the connection pool reads it directly (AR-03). The HTTP/2
//! switch is owned here too, for the same reason: the transport reads it,
//! and `scan_config` (which holds the other options) depends on `net`.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct ConnState {
    /// Attempt an h2c upgrade on direct cleartext connections. Off by default:
    /// Burp never does it and Node servers drop the socket (WEBPROBE_H2C=1).
    pub h2c_upgrade: AtomicBool,
    /// Client connections being handled right now (see `MAX_CONNECTIONS`).
    pub active: AtomicUsize,
    pub opened: AtomicUsize,
    pub pool_hits: AtomicUsize,
    /// Burp's `http.http1.enable_keep_alive` (default off): a send with no
    /// reuse choice of its own keeps its HTTP/1 connection open.
    pub keep_alive: AtomicBool,
    /// Burp's `http.http2.enable_http2` ("Default to HTTP/2 if the server
    /// supports it", default on): with it off a send that does not ask for
    /// HTTP/2 itself offers only HTTP/1.1.
    pub http2: AtomicBool,
    /// Burp's `http.status_100_responses.understand_100_continue_responses`
    /// (default on), as set for this suite. What the parsers go by is
    /// `util::understand_interim`; `scan_config::apply_http_options` sets
    /// both.
    pub understand_100_continue: AtomicBool,
    /// Burp's `http.status_100_responses.remove_100_continue_responses`
    /// (default off): interim heads are cut from what is stored and passed on.
    pub remove_100_continue: AtomicBool,
    /// Monotonic counter of proxied messages, for the status bar's activity
    /// read (was `Shared::messages`; #1309).
    pub messages: AtomicUsize,
    /// F-27 slice 3: send HTTPS requests over HTTP/3 to origins that
    /// advertised it in Alt-Svc. Off by default: Burp has no HTTP/3
    /// (WEBPROBE_H3=1 turns it on at start).
    pub http3: AtomicBool,
}

impl Default for ConnState {
    fn default() -> Self {
        ConnState {
            h2c_upgrade: AtomicBool::new(
                std::env::var("WEBPROBE_H2C")
                    .map(|v| v == "1")
                    .unwrap_or(false),
            ),
            active: AtomicUsize::new(0),
            opened: AtomicUsize::new(0),
            pool_hits: AtomicUsize::new(0),
            keep_alive: AtomicBool::new(false),
            http2: AtomicBool::new(true),
            understand_100_continue: AtomicBool::new(true),
            remove_100_continue: AtomicBool::new(false),
            messages: AtomicUsize::new(0),
            http3: AtomicBool::new(
                std::env::var("WEBPROBE_H3")
                    .map(|v| v == "1")
                    .unwrap_or(false),
            ),
        }
    }
}
