//! R-12 "Send group in sequence (single connection)" over HTTP/2: one TLS
//! connection, one preface, then the group's requests on client streams
//! 1, 3, 5... in tab order (burp.Zx_o over the group's shared h2
//! connection). HTTP/1 groups and per-connection sending live in
//! `send_group`; only the h2 group transports are here.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::group_exchange::{self, GroupItem, GroupResult, SequenceEnd};
use crate::h2::{self, Conn};
use crate::net::{Shared, UpstreamConn};
use webprobe_support::hist::Timing;
use webprobe_support::io_traits::ResponseRead as _;

/// How long the server gets to take in the requests without their ends
/// before the ends go out: as in the fast sender.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(50);

/// Send every item over one h2 connection, in order. Opens the connection
/// on the first item's target (single-connection groups pass validation
/// only when every item shares it).
pub fn run_single_connection(
    shared: &Shared,
    items: &[GroupItem],
    cancel: &AtomicBool,
    mut on_result: impl FnMut(usize, GroupResult),
) -> SequenceEnd {
    let Some(first) = items.first() else {
        return SequenceEnd::Completed;
    };
    if cancel.load(Ordering::SeqCst) {
        return SequenceEnd::Cancelled(0);
    }
    let _tool = crate::net::tool_scope("Repeater");
    // Opened for the first request that is sent: a group with nothing to
    // send makes no connection.
    let mut conn: Option<Result<Conn<UpstreamConn>, H2GroupError>> = None;
    for (n, item) in items.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return SequenceEnd::Cancelled(n);
        }
        let t0 = std::time::Instant::now();
        let ready = match group_exchange::prepare(shared, item) {
            Ok(ready) => ready,
            Err(mut not_sent) => {
                not_sent.elapsed = t0.elapsed();
                on_result(n, *not_sent);
                continue;
            }
        };
        let conn = conn.get_or_insert_with(|| open(shared, first));
        let outcome = conn.as_mut().map_err(|e| e.to_string()).and_then(|conn| {
            h2::request_from_raw(ready.request(), "https")
                .ok_or_else(|| "h2: request without Host header".to_string())
                .and_then(|h2req| conn.exchange(&h2req, None).map_err(|e| e.message()))
                .map(|resp| {
                    let connection = conn.get_mut().connection();
                    let timing = conn.last_timing().unwrap_or_default();
                    (
                        resp,
                        Timing {
                            connection,
                            ..timing
                        },
                    )
                })
        });
        let unknown = outcome
            .as_ref()
            .err()
            .is_some_and(|e| group_exchange::unknown_host(e));
        let mut r = group_exchange::finish_item(shared, item, ready, outcome.map(|r| (r, None)));
        r.elapsed = t0.elapsed();
        on_result(n, r);
        if unknown {
            return SequenceEnd::UnknownHost(n);
        }
    }
    SequenceEnd::Completed
}

/// Why a group's connection, or one of its requests, got no response. The
/// text is what the tab shows.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
struct H2GroupError(String);

impl<E: Into<String>> From<E> for H2GroupError {
    fn from(why: E) -> Self {
        Self(why.into())
    }
}

/// The group's connection, to the target of its first item.
fn open(shared: &Shared, first: &GroupItem) -> Result<Conn<UpstreamConn>, H2GroupError> {
    let sni = first.sni.as_deref();
    match group_exchange::open_conn(shared, &first.host, first.port, first.https, true, sni)? {
        conn @ UpstreamConn::Tls(_) => Ok(Conn::new(conn)),
        // h2 without TLS (h2c) is not a Repeater group case.
        _ => Err("h2 group over cleartext is not supported".into()),
    }
}

/// R-12 "Send group in parallel" over HTTP/2 — Burp's single-packet
/// attack (burp.Zglm): one connection, one preface, every request but its
/// end, then the ends of all of them in a single packet, and the responses
/// pumped together. Requests written whole complete one after another when
/// they do not fit one packet. The arrival numbering follows the first
/// response frame per stream.
pub fn run_parallel_single_packet(
    shared: &Shared,
    items: &[GroupItem],
    cancel: &AtomicBool,
    mut on_result: impl FnMut(usize, GroupResult),
) -> SequenceEnd {
    let Some(first) = items.first() else {
        return SequenceEnd::Completed;
    };
    if cancel.load(Ordering::SeqCst) {
        return SequenceEnd::Cancelled(0);
    }
    let _tool = crate::net::tool_scope("Repeater");
    // Make every request ready first, so that the whole burst is there before
    // anything goes out. A tab that is not sent leaves the burst.
    let mut results: Vec<Option<GroupResult>> = Vec::with_capacity(items.len());
    let mut burst = Vec::with_capacity(items.len());
    for (n, item) in items.iter().enumerate() {
        match group_exchange::prepare(shared, item) {
            Ok(ready) => {
                burst.push((n, ready));
                results.push(None);
            }
            Err(not_sent) => results.push(Some(*not_sent)),
        }
    }
    let total = burst.len();
    let run = if burst.is_empty() {
        Ok(Burst::default())
    } else {
        // Validate the whole burst before connecting: it precedes any
        // WINDOW_UPDATE, so it must fit in the peer's initial connection
        // window, and every request must parse.
        (burst.iter())
            .map(|(_, ready)| {
                h2::request_from_raw(ready.request(), "https")
                    .ok_or_else(|| H2GroupError::from("h2: request without Host header"))
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|reqs| {
                h2::check_burst_window(reqs.iter().map(|r| r.body.len()))?;
                single_packet(shared, first, &reqs)
            })
    };
    let (arrival, timing, mut responses) = match run {
        Ok(burst) => {
            let responses = burst.responses.into_iter().map(Some).collect();
            (burst.arrival, burst.timing, responses)
        }
        Err(e) => (Vec::new(), Timing::default(), vec![Some(Err(e)); total]),
    };
    for (at, (n, ready)) in burst.into_iter().enumerate() {
        let sid = 2 * at as u32 + 1;
        let place = arrival
            .iter()
            .position(|s| *s == sid)
            .map(|p| (p + 1, total));
        let response = responses.get_mut(at).and_then(Option::take);
        let response = response.unwrap_or_else(|| Err("h2: no response".into()));
        let outcome = response.map(|r| ((r, timing), place)).map_err(|e| e.0);
        results[n] = Some(group_exchange::finish_item(
            shared, &items[n], ready, outcome,
        ));
    }
    for (n, result) in results.into_iter().enumerate() {
        if let Some(result) = result {
            on_result(n, result);
        }
    }
    SequenceEnd::Completed
}

#[derive(Default)]
struct Burst {
    /// The order the streams were first answered in.
    arrival: Vec<u32>,
    timing: Timing,
    /// Each request's response.
    responses: Vec<Result<Vec<u8>, H2GroupError>>,
}

/// Everything of `reqs` but their ends, then the ends in one write.
fn single_packet(
    shared: &Shared,
    first: &GroupItem,
    reqs: &[h2::H2Request],
) -> Result<Burst, H2GroupError> {
    use std::io::Write as _;
    let sni = first.sni.as_deref();
    let conn = group_exchange::open_conn(shared, &first.host, first.port, first.https, true, sni)?;
    let connection = conn.connection();
    let mut conn = Conn::new(conn);
    let burst = conn.gated_frames(reqs).map_err(|e| e.message())?;
    let mut write = |frames: &[u8]| {
        let io = conn.get_mut();
        io.write_all(frames)
            .and_then(|()| io.flush())
            .map_err(|e| format!("write: {e}"))
    };
    write(&burst.held)?;
    std::thread::park_timeout(SETTLE);
    // The single packet: what completes every request, in one write.
    write(&burst.release)?;
    let timing = Timing::not_measured(connection);
    let arrival = conn.pump_all().map_err(|e| e.message())?;
    let responses = (burst.ids.into_iter())
        .map(|sid| conn.finish_stream(sid).map_err(|e| e.message().into()))
        .collect();
    Ok(Burst {
        arrival,
        timing,
        responses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Barrier};

    /// R-12 over HTTP/2, the single-packet attack: the whole group goes
    /// out on ONE connection at once. The lab answers each request only
    /// once ALL of them have arrived (a barrier per request): a client
    /// that sent the group one request at a time, waiting for each
    /// response, would deadlock against the barrier and time out instead
    /// of passing.
    #[test]
    fn parallel_single_packet_one_connection_all_at_once() {
        // F-10 acceptance scale: a 20-request single-packet group.
        for n in [6usize, 10, 20] {
            single_packet_one_connection_all_at_once(n);
        }
    }

    /// Every tab of the group gets the error of a connection that was not made,
    /// not only the first (#1801).
    #[test]
    fn a_failed_connection_is_the_result_of_every_tab() {
        let shared = Shared::in_memory();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let items: Vec<GroupItem> = (0..3)
            .map(|n| GroupItem {
                tab: n,
                host: "127.0.0.1".into(),
                port,
                https: true,
                request: b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                http2: true,
                websocket: false,
                sni: None,
                update_content_length: true,
            })
            .collect();
        let mut failed = Vec::new();
        let end = run_single_connection(&shared, &items, &AtomicBool::new(false), |n, r| {
            failed.push((n, r.response.is_none()));
        });
        assert_eq!(end, SequenceEnd::Completed);
        assert_eq!(failed, [(0, true), (1, true), (2, true)]);
    }

    /// #1805: no request of a group is complete at the server before all of
    /// them are there but for their ends, however large they are.
    #[test]
    fn large_requests_of_a_group_complete_together() {
        use std::io::Read as _;
        const REQUESTS: usize = 5;
        let (shared, l, server_config) = lab();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            let conn = rustls::ServerConnection::new(server_config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            h2::write_frame(&mut tls, h2::FRAME_SETTINGS, 0, 0, &[]).unwrap();
            let mut got = Vec::new();
            // The kind of each frame of a request, and whether it ends it.
            let mut seen: Vec<(u8, bool)> = Vec::new();
            let mut chunk = [0u8; 4096];
            while seen.iter().filter(|f| f.1).count() < REQUESTS {
                let n = tls.read(&mut chunk).unwrap();
                assert!(n > 0, "closed after {seen:?}");
                got.extend_from_slice(&chunk[..n]);
                seen.clear();
                let mut rest = got.get(h2::PREFACE.len()..).unwrap_or_default();
                while let Some((f, used)) = h2::parse_frame(rest, 1 << 20).unwrap() {
                    if f.stream != 0 {
                        seen.push((f.ty, f.flags & h2::FLAG_END_STREAM != 0));
                    }
                    rest = &rest[used..];
                }
            }
            for n in 0..REQUESTS as u32 {
                // HPACK's own entry for ":status: 200".
                let flags = h2::FLAG_END_HEADERS | h2::FLAG_END_STREAM;
                h2::write_frame(&mut tls, h2::FRAME_HEADERS, flags, 2 * n + 1, &[0x88]).unwrap();
            }
            // Until the client is done.
            let _ = tls.read(&mut chunk);
            seen
        });
        let body = "x".repeat(3000);
        let items: Vec<GroupItem> = (0..REQUESTS)
            .map(|i| GroupItem {
                tab: i as u64,
                host: "localhost".into(),
                port,
                https: true,
                request: format!(
                    "POST /r{i} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3000\r\n\r\n{body}"
                )
                .into_bytes(),
                http2: true,
                websocket: false,
                sni: None,
                update_content_length: true,
            })
            .collect();
        let mut answered = 0;
        run_parallel_single_packet(&shared, &items, &AtomicBool::new(false), |n, r| {
            assert!(r.response.is_some(), "tab {n}: {:?}", r.error);
            answered += 1;
        });
        assert_eq!(answered, REQUESTS);
        let seen = server.join().unwrap();
        let first_end = seen.iter().position(|f| f.1).unwrap();
        let (before, ends) = seen.split_at(first_end);
        assert_eq!(
            before.iter().filter(|f| f.0 == h2::FRAME_HEADERS).count(),
            REQUESTS,
            "a request was complete before all had arrived: {seen:?}"
        );
        assert_eq!(ends, [(h2::FRAME_DATA, true); REQUESTS]);
    }

    /// A project that trusts the lab's CA, and the lab's listener and TLS
    /// settings for an HTTP/2 server.
    fn lab() -> (
        Arc<Shared>,
        std::net::TcpListener,
        Arc<rustls::ServerConfig>,
    ) {
        let mut shared = Shared::new();
        // Trust the lab's CA for the upstream side (the pattern of
        // net::tests::tls_alpn_h2_roundtrip).
        let mut roots = rustls::RootCertStore::empty();
        roots.add(shared.mitm.ca_der()).unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = Arc::new(cfg);
        let server_config = shared
            .mitm
            .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
            .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        (shared, l, server_config)
    }

    fn single_packet_one_connection_all_at_once(n: usize) {
        let (shared, l, server_config) = lab();
        let port = l.local_addr().unwrap().port();
        let gate = Arc::new(Barrier::new(n));
        let server = std::thread::spawn(move || {
            // ONE connection is all the lab serves; a second would hang.
            let (s, _) = l.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).ok();
            }
            assert_eq!(
                tls.conn.alpn_protocol(),
                Some(b"h2".as_slice()),
                "the group must negotiate h2"
            );
            // Nonblocking, as the proxy's own h2 serving runs (engine's
            // serve_h2_client sets nonblocking io): a blocking read here
            // stalls the response pump behind the read timeout once the
            // handlers fan out.
            tls.sock.set_nonblocking(true).ok();
            let handler: crate::h2_server::Handler = Arc::new(move |raw, mut out| {
                let path = String::from_utf8_lossy(&raw)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                // Answer only once every request is in.
                gate.wait();
                let _ = out.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
                        path.len()
                    )
                    .as_bytes(),
                );
            });
            crate::h2_server::serve(&mut tls, handler);
        });
        let items: Vec<GroupItem> = (0..n)
            .map(|i| GroupItem {
                tab: i as u64,
                host: "localhost".into(),
                port,
                https: true,
                request: format!("GET /r{i} HTTP/1.1\r\nHost: localhost\r\n\r\n").into_bytes(),
                http2: true,
                websocket: false,
                sni: None,
                update_content_length: true,
            })
            .collect();
        let cancel = AtomicBool::new(false);
        let got = Arc::new(crate::sync::Mutex::new(Vec::new()));
        let keep = got.clone();
        let end = run_parallel_single_packet(&shared, &items, &cancel, move |n, r| {
            keep.lock().push((n, r))
        });
        assert_eq!(end, SequenceEnd::Completed);
        server.join().unwrap();
        let got = got.lock();
        assert_eq!(got.len(), n);
        for (n, r) in got.iter() {
            let body = String::from_utf8_lossy(
                r.response
                    .as_deref()
                    .unwrap_or_else(|| panic!("tab {n}: {:?}", r.error)),
            )
            .rsplit("\r\n\r\n")
            .next()
            .unwrap_or("")
            .to_string();
            assert_eq!(body, format!("/r{n}"), "stream {n} got its own response");
        }
        let mut arrivals: Vec<usize> = got
            .iter()
            .map(|(_, r)| r.arrival.map(|(a, _)| a).unwrap_or(0))
            .collect();
        arrivals.sort_unstable();
        assert_eq!(
            arrivals,
            (1..=n).collect::<Vec<_>>(),
            "every stream has its arrival number"
        );
        assert!(
            got.iter()
                .all(|(_, r)| r.arrival.is_some_and(|(_, total)| total == n))
        );
    }
}
