//! Sending one scan request, and resolving a link against the scanned
//! origin. Used by the scanner's checks and by the crawler, so it lives
//! outside both.

use crate::net::{self, Shared};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;

/// One request to the scan target, plain or TLS.
pub fn send_one(
    shared: &Arc<Shared>,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> Option<Vec<u8>> {
    exchange_one(shared, https, host, port, raw).resp
}

/// [`send_one`] without dropping the exchange metadata: checks that branch
/// on the protocol actually used read it from here (AR-04: the sender
/// returns it instead of writing a thread-local).
pub fn exchange_one(
    shared: &Arc<Shared>,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> net::Upstream {
    exchange_one_with(shared, &net::SendContext::capture(), https, host, port, raw)
}

/// [`exchange_one`] under an explicit send context (custom SNI, http2 choice).
pub fn exchange_one_with(
    shared: &Arc<Shared>,
    ctx: &net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> net::Upstream {
    exchange_one_inner(shared, ctx, https, host, port, raw, true).0
}

/// [`exchange_one_with`] for a caller that holds the host's timing gate:
/// it has waited out a pause before taking the gate, and must not wait for
/// one while holding it, or a paused task would keep every other task's
/// requests to this host waiting until it is resumed. A pause that lands
/// after the gate was taken lets this one request finish as in flight.
/// The time is what the exchange took once it had its place in the pool.
pub fn exchange_one_gated_with(
    shared: &Arc<Shared>,
    ctx: &net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> (net::Upstream, std::time::Duration) {
    exchange_one_inner(shared, ctx, https, host, port, raw, false)
}

fn exchange_one_inner(
    shared: &Arc<Shared>,
    ctx: &net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
    wait_for_pause: bool,
) -> (net::Upstream, std::time::Duration) {
    // An extension could not build the request for its insertion point
    // (`scan::inject`): nothing goes out, and there is no answer.
    if raw.is_empty() {
        let up = net::Upstream {
            error: Some("the extension built no request".into()),
            ..Default::default()
        };
        return (up, std::time::Duration::ZERO);
    }
    // The checks have a text of a request that an extension built of other
    // bytes; the bytes are what goes out.
    let exact = shared.scan.binary_builds.raw_of(raw);
    let raw = exact.as_deref().unwrap_or(raw);
    #[cfg(test)]
    if let Some(context) = crate::scan_lifecycle::captured() {
        // Check the inherited owner before entering legacy pause machinery.
        // Never allow a reset shared stop flag to revive a retired owner.
        loop {
            if context.validate(shared).is_err() {
                return Default::default();
            }
            let wait = match &context {
                crate::scan_lifecycle::ExecutionContext::Budgeted(p) => {
                    match p.ledger().remaining(std::time::Duration::from_millis(10)) {
                        Ok(wait) => wait,
                        Err(_) => return Default::default(),
                    }
                }
                crate::scan_lifecycle::ExecutionContext::Legacy(_) => {
                    std::time::Duration::from_millis(10)
                }
            };
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return Default::default();
            }
            if !wait_for_pause || !shared.scan.held() {
                break;
            }
            std::thread::sleep(wait);
        }
    } else if wait_for_pause {
        crate::tasks::wait_while_paused(shared);
    }
    #[cfg(not(test))]
    if wait_for_pause {
        crate::tasks::wait_while_paused(shared);
    }
    if !wait_for_pause
        && !ctx.restores
        && shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Default::default();
    }
    if wait_for_pause {
        // The others hold the host's timing gate and have waited before it.
        crate::resource_pool::wait_for_page(shared, ctx, host, port, raw);
    }
    // #2224: a form with a one-time token gets a fresh one for this send.
    let Some(form) = crate::form_tokens::kept(shared, https, host, port, raw) else {
        let turns = crate::form_tokens::turns_of_look(shared, https, host, port, raw);
        let _turn = turns.as_ref().map(|t| t.lock());
        return crate::resource_pool::pooled_timed(shared, ctx, https, host, port, raw);
    };
    let _turn = form.turns.lock();
    // Only a POST carries a token; a load of the form's page just takes turns.
    let fresh = raw.starts_with(b"POST ").then(|| form.freshen(shared, raw));
    let raw = fresh.as_deref().unwrap_or(raw);
    crate::resource_pool::pooled_timed(shared, ctx, https, host, port, raw)
}

pub use crate::resource_pool::{
    ScanPermit, ScanPermits, ScanPermitsSlot, pooled_exchange, scan_permits,
};

/// The origin-form path of `url` when it points at the scanned origin,
/// resolved against `base_path` as a browser does (query kept, fragment
/// dropped, `.` and `..` collapsed). Other origins, and links to no page,
/// give None (no traffic leaves the audited host).
pub fn same_origin_path(
    url: &str,
    https: bool,
    host_header: &str,
    base_path: &str,
) -> Option<String> {
    use webprobe_js_static::js_static::resolve;
    let url = url.trim();
    if url.is_empty() || url.starts_with('#') {
        return None;
    }
    let scheme = if https { "https" } else { "http" };
    let mut origin = format!("{scheme}://{host_header}");
    // A stand-in where the URL standard has no form for the host (none sent,
    // an IPv6 zone): only paths are read from it.
    if host_header.is_empty() || resolve(&origin, "/").is_none() {
        origin = format!("{scheme}://origin.invalid");
    }
    let page = if webprobe_support::util::is_absolute_url(base_path) {
        base_path.to_string()
    } else {
        format!(
            "{origin}/{}",
            base_path.strip_prefix('/').unwrap_or(base_path)
        )
    };
    let (link, origin) = (resolve(&page, url)?, resolve(&origin, "/")?);
    let (on, path) = split_origin(&link)?;
    (on == split_origin(&origin)?.0).then(|| path.to_string())
}

/// The scheme and host (without user information), and the path, of a URL
/// `js_static::resolve` gave: in its one spelling, default port dropped.
fn split_origin(url: &str) -> Option<((&str, &str), &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_at(rest.find('/')?);
    let host = authority.rsplit('@').next()?;
    Some(((scheme, host), path))
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The review's R-6: eight senders at once, from what would be eight
    /// scan tasks, never put more than the pool's limit on the wire; a
    /// slow server counts the connections it holds open at once.
    #[test]
    fn scan_sends_from_many_tasks_share_one_pool() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        {
            let (open, most) = (open.clone(), most.clone());
            std::thread::spawn(move || {
                for s in listener.incoming() {
                    let Ok(mut s) = s else { break };
                    let (open, most) = (open.clone(), most.clone());
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf);
                        let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        open.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    });
                }
            });
        }
        let shared = net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(2, Ordering::SeqCst);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (shared, req) = (&shared, &req);
                scope.spawn(move || {
                    let resp = send_one(shared, false, "127.0.0.1", port, req.as_bytes());
                    assert!(resp.is_some_and(|r| r.ends_with(b"ok")));
                });
            }
        });
        assert_eq!(
            most.load(Ordering::SeqCst),
            2,
            "the pool's limit, reached and kept"
        );
        assert_eq!(
            scan_permits(&shared).in_flight(),
            0,
            "every place given back"
        );
    }

    /// #1477: a request queued behind a full pool keeps to a back-off
    /// that began while it waited for its place.
    #[test]
    fn a_queued_request_keeps_to_a_back_off_set_while_it_waited() {
        let shared = Arc::new(net::Shared::in_memory());
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        let pool = scan_permits(&shared);
        let held = pool.acquire(&shared);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let (queued_pool, queued_shared) = (pool.clone(), shared.clone());
            scope.spawn(move || {
                let _permit = queued_pool.acquire(&queued_shared);
                let _ = tx.send(std::time::Instant::now());
            });
            // The second request is queued for the one place.
            assert!(
                rx.recv_timeout(std::time::Duration::from_millis(150))
                    .is_err()
            );
            crate::resource_pool::pool_state(&shared).observe(b"HTTP/1.1 429 Slow down\r\n\r\n");
            let backed_off = std::time::Instant::now();
            drop(held);
            let started = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            assert!(
                started.duration_since(backed_off)
                    >= crate::resource_pool::THROTTLE_DELAY - std::time::Duration::from_millis(50),
                "{:?}",
                started.duration_since(backed_off)
            );
        });
        assert_eq!(pool.in_flight(), 0);
    }

    /// A sender that asks for its next place the moment it gives one back
    /// does not get ahead of those already waiting.
    #[test]
    fn places_go_out_in_the_order_they_were_asked_for() {
        let shared = Arc::new(net::Shared::in_memory());
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        let pool = scan_permits(&shared);
        let order = std::sync::Mutex::new(Vec::new());
        let held = pool.acquire(&shared);
        std::thread::scope(|scope| {
            for i in 0..4 {
                let (queued, shared, order) = (pool.clone(), shared.clone(), &order);
                scope.spawn(move || {
                    let _place = queued.acquire(&shared);
                    order.lock().unwrap().push(i);
                });
                // Queued before the next one asks.
                let from = std::time::Instant::now();
                while pool.waiting() <= i {
                    assert!(from.elapsed() < std::time::Duration::from_secs(60));
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            drop(held);
            let _again = pool.acquire(&shared);
            order.lock().unwrap().push(9);
        });
        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 9]);
        assert_eq!(pool.in_flight(), 0);
    }

    /// A stopped scan's sends do not wait behind a full pool.
    #[test]
    fn a_stopped_scan_does_not_wait_for_a_place() {
        let shared = net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        let pool = scan_permits(&shared);
        let _held = pool.acquire(&shared);
        shared.scan.run().stop.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let _second = pool.acquire(&shared);
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(pool.in_flight(), 2);
    }

    /// A server that answers `first` to its first request and 200 after,
    /// recording when each request arrived.
    fn timed_server(first: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<std::time::Instant>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(mut s) = s else { break };
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let n = {
                    let mut l = log.lock().unwrap();
                    l.push(std::time::Instant::now());
                    l.len()
                };
                let status = if n == 1 { first } else { "200 OK" };
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                    .as_bytes(),
                );
            }
        });
        (port, seen)
    }

    fn send_n(shared: &Arc<Shared>, port: u16, n: usize) {
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        std::thread::scope(|scope| {
            for _ in 0..n {
                let (shared, req) = (shared, &req);
                scope.spawn(move || {
                    assert!(send_one(shared, false, "127.0.0.1", port, req.as_bytes()).is_some());
                });
            }
        });
    }

    /// Burp's "Delay between requests": four concurrent sends start at
    /// least the delay apart, though the pool would let them all go.
    #[test]
    fn the_pools_delay_spaces_the_requests() {
        let (port, seen) = timed_server("200 OK");
        let shared = net::Shared::in_memory();
        crate::resource_pool::pool_state(&shared).set_options(crate::resource_pool::PoolOptions {
            throttle_interval_enabled: true,
            throttle_interval_millis: 120,
            ..Default::default()
        });
        send_n(&shared, port, 4);
        let at = seen.lock().unwrap().clone();
        assert_eq!(at.len(), 4);
        for pair in at.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= std::time::Duration::from_millis(100), "{gap:?}");
        }
    }

    /// Automatic back-off: after a 429 the next request waits about a
    /// second; with back-off off it does not.
    #[test]
    fn a_429_holds_the_next_request_back() {
        for (backoff, slow) in [(true, true), (false, false)] {
            let (port, seen) = timed_server("429 Too Many Requests");
            let shared = net::Shared::in_memory();
            crate::resource_pool::pool_state(&shared).set_options(
                crate::resource_pool::PoolOptions {
                    auto_backoff: backoff,
                    ..Default::default()
                },
            );
            send_n(&shared, port, 1);
            send_n(&shared, port, 1);
            let at = seen.lock().unwrap().clone();
            let gap = at[1] - at[0];
            assert_eq!(
                gap >= std::time::Duration::from_millis(900),
                slow,
                "back-off {backoff}: {gap:?}"
            );
        }
    }

    /// "Maximum concurrent requests" switched off: no limit.
    #[test]
    fn a_pool_without_a_limit_lets_every_send_go() {
        let shared = net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        let pool = scan_permits(&shared);
        crate::resource_pool::pool_state(&shared).set_options(crate::resource_pool::PoolOptions {
            concurrent_request_limit_enabled: false,
            ..Default::default()
        });
        let _a = pool.acquire(&shared);
        let started = std::time::Instant::now();
        let _b = pool.acquire(&shared);
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
        assert_eq!(pool.in_flight(), 2);
    }
}

/// #2406: a scan does not request what is excluded, whatever part of it asks.
#[cfg(test)]
mod exclusion_tests {
    use super::*;
    use crate::net::{ScopeRule, ScopeRules};
    use std::io::{Read, Write};

    /// A server that answers 200, and the paths it was asked for.
    fn server() -> (u16, Arc<webprobe_support::sync::Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = line.split(' ').nth(1).unwrap_or_default().to_string();
                seen.lock().push(path);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        (port, asked)
    }

    fn request(port: u16, path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .into_bytes()
    }

    fn answered(shared: &Arc<Shared>, port: u16, path: &str) -> bool {
        send_one(shared, false, "127.0.0.1", port, &request(port, path)).is_some()
    }

    #[test]
    fn a_scan_does_not_request_what_is_excluded() {
        let (port, asked) = server();
        let shared = Shared::in_memory();
        let exclude = |url: String| ScopeRule {
            include: false,
            ..ScopeRule::include(url, false)
        };
        *shared.scope.lock() = ScopeRules::new(vec![
            exclude(format!("http://127.0.0.1:{port}/admin")),
            exclude(format!("http://127.0.0.1:{port}/logout")),
        ]);
        crate::scan_config::run_config(&shared).lock().crawl.exclude = vec!["/private".into()];
        let _run = crate::scan_config::enter_run(&shared);

        assert!(answered(&shared, port, "/a?next=/admin"));
        for path in [
            "/admin/x",
            "/a/../admin/x",
            "/%61dmin",
            "//admin",
            "/private/1",
        ] {
            assert!(!answered(&shared, port, path), "{path}");
        }
        let left_out = |text: &str| {
            let events = shared.events.lock();
            events.iter().filter(|line| line.contains(text)).count()
        };
        assert_eq!(left_out("scan.scope.left_out"), 1, "said once");

        // The user has an excluded page audited: its own rule does not count.
        {
            let _audit = net::audit_of(&request(port, "/admin/users"));
            assert!(answered(&shared, port, "/admin/users?id=1'"));
            assert!(!answered(&shared, port, "/logout"));
        }
        assert_eq!(
            *asked.lock(),
            ["/a?next=/admin", "/admin/users?id=1'"],
            "nothing else reached the server"
        );
    }

    #[test]
    fn content_discovery_does_not_request_what_is_excluded() {
        let (port, asked) = server();
        let shared = Shared::in_memory();
        crate::scan_config::run_config(&shared).lock().crawl.exclude = vec!["/admin".into()];
        let _run = crate::scan_config::enter_run(&shared);
        let config = crate::discovery::DiscoveryConfig {
            file_words: vec!["login".into()],
            dir_words: vec!["admin".into(), "static".into()],
            extensions: Vec::new(),
            test_variants: false,
            test_numbers: false,
            max_depth: 1,
            ..Default::default()
        };
        let origin = format!("http://127.0.0.1:{port}");
        let stop = std::sync::atomic::AtomicBool::new(false);
        crate::discovery::run_to_end(shared, &origin, config, &stop, |_| {}).unwrap();
        let asked = asked.lock();
        assert!(asked.iter().any(|path| path.starts_with("/static")));
        assert!(!asked.iter().any(|path| path.starts_with("/admin")));
    }
}
