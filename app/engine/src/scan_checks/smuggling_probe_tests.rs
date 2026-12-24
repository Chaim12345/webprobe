//! NX-13: H2.CL against loopback pairs (an HTTP/2 front end that writes
//! requests out as HTTP/1.1, and an HTTP/1.1 back end on its own port), and
//! the smuggling probe's rows, limits and switches.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::smuggling_probe::*;
use super::time_checks::FreshH2;
use crate::scan::timing::client_desync::Waits;
use crate::scan::timing::smuggling::{SmuggleOutcome, Variant, run_h2_cl};
use webprobe_support::util::spawn_contained;

/// The heads of the HTTP/1.1 requests a lab's servers read in full.
type Heads = Arc<Mutex<Vec<String>>>;

/// How the HTTP/1.1 side treats a request.
#[derive(Clone, Copy)]
struct Backend {
    /// Waited before every answer.
    delay: Duration,
    /// False for a server that answers from the head alone, so the body is
    /// read as the next request (CL.0).
    reads_bodies: bool,
}

const PROMPT: Backend = Backend {
    delay: Duration::ZERO,
    reads_bodies: true,
};

/// What the HTTP/2 front end does with a content-length that is not the
/// length of the DATA it got.
#[derive(Clone, Copy, PartialEq)]
enum Front {
    /// Writes it into the HTTP/1.1 request: vulnerable.
    Trusts,
    /// Resets the stream with PROTOCOL_ERROR, as RFC 9113 8.1.1 asks.
    Resets,
    /// Answers 400.
    Refuses,
    /// Writes the DATA's own length instead.
    Normalises,
}

/// The next request head on `s`, once its body is there too. `buf` keeps
/// what was read past it.
fn read_request<S: Read>(s: &mut S, buf: &mut Vec<u8>, reads_bodies: bool) -> Option<String> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..h]).into_owned();
            let length = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")?
                        .trim()
                        .parse::<usize>()
                        .ok()
                })
                .filter(|_| reads_bodies)
                .unwrap_or(0);
            if buf.len() >= h + 4 + length {
                buf.drain(..h + 4 + length);
                return Some(head);
            }
        }
        match s.read(&mut chunk) {
            Ok(n @ 1..) => buf.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

/// A server that keeps its connection open: 200 for `/item`, 404 for any
/// other path, 400 and closed for a request with any Transfer-Encoding.
fn serve_http1<S: Read + Write>(s: &mut S, how: Backend, heads: &Heads) {
    let mut buf = Vec::new();
    while let Some(head) = read_request(s, &mut buf, how.reads_bodies) {
        let refused = head.to_ascii_lowercase().contains("transfer-encoding");
        let path = head.split(' ').nth(1).unwrap_or("").to_string();
        heads.lock().unwrap().push(head);
        if !how.delay.is_zero() {
            std::thread::sleep(how.delay);
        }
        let status = if refused {
            "400 Bad Request"
        } else if path.split('?').next() == Some("/item") {
            "200 OK"
        } else {
            "404 Not Found"
        };
        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nok");
        if s.write_all(answer.as_bytes())
            .and_then(|()| s.flush())
            .is_err()
            || refused
        {
            return;
        }
    }
}

fn http1_server(how: Backend, heads: &Heads) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let heads = heads.clone();
    spawn_contained("smuggling-test-http1", move || {
        for mut s in l.incoming().flatten() {
            let heads = heads.clone();
            let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
            spawn_contained("smuggling-test-http1-conn", move || {
                serve_http1(&mut s, how, &heads);
            });
        }
    });
    port
}

/// The fields and DATA of the one request on an HTTP/2 connection.
type H2Message = (Vec<(String, String)>, Vec<u8>);

fn read_h2_request<S: Read + Write>(s: &mut S) -> Option<H2Message> {
    use webprobe_h2::h2::*;
    let mut preface = vec![0u8; PREFACE.len()];
    s.read_exact(&mut preface).ok()?;
    if preface != PREFACE {
        return None;
    }
    let mut out = Vec::new();
    write_frame(&mut out, FRAME_SETTINGS, 0, 0, &[]).ok()?;
    s.write_all(&out).and_then(|()| s.flush()).ok()?;
    let (mut buf, mut block, mut body) = (Vec::new(), Vec::new(), Vec::new());
    let mut chunk = [0u8; 8192];
    let mut ended = false;
    while !ended {
        let Some((f, used)) = parse_frame(&buf, 1 << 20).ok()? else {
            match s.read(&mut chunk) {
                Ok(n @ 1..) => buf.extend_from_slice(&chunk[..n]),
                _ => return None,
            }
            continue;
        };
        buf.drain(..used);
        match f.ty {
            FRAME_SETTINGS if f.flags & FLAG_ACK == 0 => {
                let mut ack = Vec::new();
                write_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]).ok()?;
                s.write_all(&ack).and_then(|()| s.flush()).ok()?;
            }
            FRAME_HEADERS => {
                block.extend_from_slice(header_fragment(f.flags, &f.payload).ok()?);
                ended = f.flags & FLAG_END_STREAM != 0;
            }
            FRAME_DATA => {
                body.extend_from_slice(data_payload(f.flags, &f.payload).ok()?);
                ended = f.flags & FLAG_END_STREAM != 0;
            }
            _ => {}
        }
    }
    let fields = hpack::Decoder::new()
        .decode(&block)
        .ok()?
        .into_iter()
        .map(|(k, v)| {
            (
                String::from_utf8_lossy(&k).into_owned(),
                String::from_utf8_lossy(&v).into_owned(),
            )
        })
        .collect();
    Some((fields, body))
}

/// Sends `request` to the back end on a connection of its own; the status
/// line's code, or None when it did not answer.
fn relay(backend: u16, request: &[u8]) -> Option<String> {
    let mut up = TcpStream::connect(("127.0.0.1", backend)).ok()?;
    up.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    up.write_all(request).ok()?;
    let mut got = Vec::new();
    let mut chunk = [0u8; 1024];
    while !got.ends_with(b"\r\n\r\nok") {
        match up.read(&mut chunk) {
            Ok(n @ 1..) => got.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
    String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .map(str::to_string)
}

fn serve_h2<S: Read + Write>(s: &mut S, front: Front, backend: u16) {
    use webprobe_h2::h2::*;
    let Some((fields, body)) = read_h2_request(s) else {
        return;
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let wrong_length = get("content-length").parse::<usize>().ok() != Some(body.len());
    // Every front end here is strict about the H2.TE shapes.
    let te = fields
        .iter()
        .any(|(k, v)| k == "transfer-encoding" || v.contains(['\r', '\n']));
    let mut out = Vec::new();
    let status = if te || (wrong_length && front == Front::Refuses) {
        Some("400".to_string())
    } else if wrong_length && front == Front::Resets {
        let _ = write_frame(&mut out, FRAME_RST_STREAM, 0, 1, &1u32.to_be_bytes());
        None
    } else {
        let length = if front == Front::Trusts {
            get("content-length")
        } else {
            body.len().to_string()
        };
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {length}\r\n\r\n",
            get(":method"),
            get(":path"),
            get(":authority")
        )
        .into_bytes();
        request.extend_from_slice(&body);
        relay(backend, &request)
    };
    if let Some(status) = &status {
        let fields: Vec<(&[u8], &[u8])> = vec![
            (b":status".as_slice(), status.as_bytes()),
            (b"content-length".as_slice(), b"0".as_slice()),
        ];
        let block = hpack::Encoder::new().encode(fields);
        let _ = write_frame(
            &mut out,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &block,
        );
    }
    let _ = s.write_all(&out).and_then(|()| s.flush());
    // Held until the client leaves: a front end whose back end is silent
    // says nothing either.
    let _ = s.read(&mut [0u8; 1024]);
}

/// The pair: TLS on the returned port, HTTP/2 through `front` to a back end
/// of its own, HTTP/1.1 served as the back end does.
fn pair(front: Front, how: Backend, heads: &Heads) -> u16 {
    let backend = http1_server(how, heads);
    let config = crate::net::Shared::in_memory()
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let heads = heads.clone();
    spawn_contained("smuggling-test-front", move || {
        for s in l.incoming().flatten() {
            let (config, heads) = (config.clone(), heads.clone());
            spawn_contained("smuggling-test-front-conn", move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
                if tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
                    serve_h2(&mut tls, front, backend);
                } else {
                    serve_http1(&mut tls, how, &heads);
                }
            });
        }
    });
    port
}

fn target(https: bool, port: u16) -> ProbeTarget {
    ProbeTarget::new(
        https,
        "127.0.0.1",
        port,
        format!("GET /item?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    )
}

/// Every technique, the second-request ones too (which a run leaves out
/// unless asked), with short waits.
fn quick() -> ProbeOptions {
    ProbeOptions {
        follow_ups: true,
        waits: ProbeWaits {
            attack: Duration::from_millis(500),
            cl0: Duration::from_secs(2),
            desync: Waits {
                normal: Duration::from_millis(300),
                pause: Duration::from_millis(500),
            },
        },
        ..ProbeOptions::default()
    }
}

fn probe(shared: &Arc<crate::net::Shared>, target: &ProbeTarget) -> ProbeReport {
    let mut shown = Vec::new();
    let report = run_on(
        shared,
        target,
        &quick(),
        &AtomicBool::new(false),
        &mut |row| shown.push(row.technique.clone()),
    )
    .unwrap();
    let rows: Vec<String> = report.rows.iter().map(|r| r.technique.clone()).collect();
    assert_eq!(shown, rows, "each row is handed over as it ends");
    report
}

fn row<'a>(report: &'a ProbeReport, start: &str) -> &'a ProbeRow {
    report
        .rows
        .iter()
        .find(|r| r.technique.starts_with(start))
        .unwrap_or_else(|| panic!("no {start} row"))
}

#[test]
fn h2_cl_is_found_on_a_front_end_that_trusts_the_clients_content_length() {
    let heads = Heads::default();
    let port = pair(Front::Trusts, PROMPT, &heads);
    let shared = crate::net::Shared::in_memory();
    let report = probe(&shared, &target(true, port));
    let found = row(&report, "H2.CL");
    assert_eq!(found.verdict, ProbeVerdict::Possible, "{}", found.note);
    let others: Vec<&str> = report
        .rows
        .iter()
        .filter(|r| r.verdict.is_finding() && !r.technique.starts_with("H2.CL"))
        .map(|r| r.technique.as_str())
        .collect();
    assert!(others.is_empty(), "{others:?}");
    // Eight requests and the differential, all kept, the attack first.
    assert_eq!(found.exchanges.len(), 9);
    assert_eq!(found.exchanges[0].role, Role::Attack);
    assert_eq!(found.exchanges[0].outcome, "no answer");
    assert!(found.exchanges[0].millis.unwrap() >= 450);
    assert_eq!(found.exchanges[8].outcome, "answered");
    for e in &found.exchanges {
        let text = String::from_utf8_lossy(&e.evidence.request).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let declared: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(body.len() <= declared, "a byte too many: {text}");
        assert!(head.contains(" HTTP/2"), "{head}");
    }
    let issues = shared.issues.lock();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].name, "HTTP request smuggling");
    assert_eq!(issues[0].confidence, "Tentative");
    assert!(issues[0].detail.contains("H2.CL"), "{}", issues[0].detail);
    assert_eq!(issues[0].evidence.len(), 2);
}

#[test]
fn h2_cl_is_not_found_on_a_front_end_that_rejects_or_corrects_the_length() {
    for front in [Front::Resets, Front::Refuses, Front::Normalises] {
        let heads = Heads::default();
        let port = pair(front, PROMPT, &heads);
        let shared = crate::net::Shared::in_memory();
        let report = probe(&shared, &target(true, port));
        assert_eq!(row(&report, "H2.CL").verdict, ProbeVerdict::NotFound);
        assert!(row(&report, "H2.CL").tried());
        assert_eq!(report.findings(), 0);
        assert!(shared.issues.lock().is_empty());
    }
}

/// A server that answers everything late is not a finding, whether its delay
/// is shorter or longer than the attack's wait.
#[test]
fn a_server_that_is_merely_slow_is_not_reported() {
    for delay in [200, 900] {
        let slow = Backend {
            delay: Duration::from_millis(delay),
            ..PROMPT
        };
        let heads = Heads::default();
        let shared = crate::net::Shared::in_memory();
        let report = probe(&shared, &target(false, http1_server(slow, &heads)));
        assert_eq!(report.findings(), 0, "{delay} ms: {:?}", report.rows);
        assert!(shared.issues.lock().is_empty(), "{delay} ms");

        // H2.CL by itself: the probe does not get that far on a slow host.
        let port = pair(Front::Normalises, slow, &heads);
        let mut cx = super::timing_gate_tests::ctx(&shared, port);
        cx.entry.https = true;
        let req = String::from_utf8(target(true, port).request).unwrap();
        let wait = Duration::from_millis(500);
        let mut sender = FreshH2 {
            cx: &cx,
            control_wait: wait,
        };
        let outcome = run_h2_cl(&mut sender, &req, wait);
        let as_expected = if delay < 500 {
            matches!(outcome, SmuggleOutcome::Miss)
        } else {
            matches!(outcome, SmuggleOutcome::Unreliable)
        };
        assert!(as_expected, "{delay} ms");
    }
}

/// A server that answers a well-formed chunked body and closes the
/// connection on anything else never hangs, so it is not a finding.
#[test]
fn a_server_that_closes_the_connection_on_the_attack_is_not_reported() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    spawn_contained("smuggling-test-closer", move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            if buf[..n].ends_with(b"\r\n0\r\n\r\n") {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
    });
    let shared = crate::net::Shared::in_memory();
    let report = probe(&shared, &target(false, port));
    assert_eq!(report.findings(), 0, "{:?}", report.rows);
    assert!(shared.issues.lock().is_empty());
}

#[test]
fn the_probe_runs_the_smuggling_family_and_nothing_else() {
    let heads = Heads::default();
    let shared = crate::net::Shared::in_memory();
    let port = pair(Front::Normalises, PROMPT, &heads);
    let report = probe(&shared, &target(true, port));
    let count = |start: &str| {
        report
            .rows
            .iter()
            .filter(|r| r.technique.starts_with(start))
            .count()
    };
    assert_eq!(
        [
            count("CL.TE"),
            count("TE.CL"),
            count("H2.TE"),
            count("H2.CL"),
            count("CL.0"),
            count("Client-side desync"),
        ],
        [7, 7, 2, 1, 1, 1]
    );
    assert_eq!(report.rows.len(), 19);
    assert!(report.rows.iter().all(ProbeRow::tried), "{:?}", report.rows);
    let heads = heads.lock().unwrap();
    assert!(!heads.is_empty());
    for head in heads.iter() {
        let mut words = head.split(' ');
        let (method, path) = (words.next().unwrap(), words.next().unwrap());
        assert!(matches!(method, "GET" | "POST"), "{head}");
        assert!(
            path.starts_with("/item?id=1") || path.ends_with("-canary-404"),
            "a request of another check: {head}"
        );
    }
}

#[test]
fn a_check_switched_off_in_the_scan_configuration_sends_nothing() {
    let heads = Heads::default();
    let port = http1_server(PROMPT, &heads);
    let shared = crate::net::Shared::in_memory();
    let config = crate::scan_config::shared_config(&shared);
    config
        .lock()
        .disabled_checks
        .insert("active.client-side-desync".into());
    let report = probe(&shared, &target(false, port));
    assert!(!row(&report, "Client-side desync").tried());
    assert!(row(&report, "CL.TE").tried());

    config
        .lock()
        .disabled_checks
        .insert("active.request-smuggling-timeout".into());
    heads.lock().unwrap().clear();
    let report = probe(&shared, &target(false, port));
    assert_eq!(report.requests(), 0);
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.verdict == ProbeVerdict::NotTried)
    );
    assert!(heads.lock().unwrap().is_empty());
}

#[test]
fn an_out_of_scope_request_is_refused_before_anything_is_sent() {
    let heads = Heads::default();
    let port = http1_server(PROMPT, &heads);
    let shared = crate::net::Shared::in_memory();
    assert!(shared.scope.lock().add_url("http://h.test/", true));
    let refused = run_on(
        &shared,
        &target(false, port),
        &quick(),
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert_eq!(
        refused.unwrap_err(),
        ProbeError::OutOfScope(format!("http://127.0.0.1:{port}/item"))
    );
    assert!(heads.lock().unwrap().is_empty());
}

#[test]
fn a_stopped_probe_sends_nothing_more_and_stops_no_scan() {
    let heads = Heads::default();
    let port = http1_server(PROMPT, &heads);
    let shared = crate::net::Shared::in_memory();
    let report = run_on(
        &shared,
        &target(false, port),
        &quick(),
        &AtomicBool::new(true),
        &mut |_| {},
    )
    .unwrap();
    assert!(report.stopped);
    assert_eq!(report.requests(), 0);
    assert!(heads.lock().unwrap().is_empty());
    let scan = shared.scan.run();
    assert!(!scan.stop.load(std::sync::atomic::Ordering::SeqCst));
}

/// The rows show both halves of a pair, and leaving the follow-up checks out
/// sends no body with a second request in it.
#[test]
fn cl_0_shows_the_attack_and_the_follow_up_and_can_be_left_out() {
    let ignores_bodies = Backend {
        reads_bodies: false,
        ..PROMPT
    };
    let heads = Heads::default();
    let port = http1_server(ignores_bodies, &heads);
    let shared = crate::net::Shared::in_memory();
    let report = probe(&shared, &target(false, port));
    let found = row(&report, "CL.0");
    assert_eq!(found.verdict, ProbeVerdict::Vulnerable, "{}", found.note);
    let attack = found
        .exchanges
        .iter()
        .position(|e| e.role == Role::Attack)
        .unwrap();
    let follow_up = &found.exchanges[attack + 1];
    assert_eq!(follow_up.role, Role::FollowUp);
    let answer = follow_up.evidence.response.as_deref().unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 404"),
        "the smuggled path's answer"
    );
    assert!(
        shared
            .issues
            .lock()
            .iter()
            .any(|i| i.name == "HTTP request smuggling" && i.confidence == "Firm")
    );

    let options = ProbeOptions {
        follow_ups: false,
        record: false,
        ..quick()
    };
    let shared = crate::net::Shared::in_memory();
    heads.lock().unwrap().clear();
    let report = run_on(
        &shared,
        &target(false, port),
        &options,
        &AtomicBool::new(false),
        &mut |_| {},
    )
    .unwrap();
    assert!(!row(&report, "CL.0").tried());
    assert!(!row(&report, "Client-side desync").tried());
    assert!(
        heads
            .lock()
            .unwrap()
            .iter()
            .all(|h| !h.contains("-canary-404"))
    );
    assert!(shared.issues.lock().is_empty());
}

/// CL.0 and client-side desync can affect another user of a shared front end,
/// so a run leaves them out unless it is asked for them.
#[test]
fn the_second_request_techniques_are_off_unless_asked_for() {
    assert!(!ProbeOptions::default().follow_ups);
}

#[test]
fn a_captured_request_is_put_in_the_form_the_checks_use() {
    let t = ProbeTarget::new(
        false,
        "h.test",
        80,
        b"GET http://h.test/a?b=1 HTTP/2\nHost: h.test\n\n",
    );
    assert_eq!(t.request, b"GET /a?b=1 HTTP/1.1\r\nHost: h.test\r\n\r\n");
    assert_eq!(t.url(), "http://h.test:80/a");
    assert_eq!(t.method(), "GET");
    let no_host = ProbeTarget::new(true, "h.test", 443, b"GET / HTTP/1.1\r\n\r\n");
    let refused = run_on(
        &crate::net::Shared::in_memory(),
        &no_host,
        &quick(),
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert_eq!(refused.unwrap_err(), ProbeError::NoHost);
}

#[test]
fn every_timeout_technique_has_a_name_of_its_own() {
    use crate::scan::timing::smuggling::{H2_TECHNIQUES, Technique};
    let mut names: Vec<String> = Technique::ALL
        .into_iter()
        .flat_map(|t| [Variant::ClTe, Variant::TeCl].map(|v| technique_name(v, t)))
        .chain(H2_TECHNIQUES.map(|t| technique_name(Variant::H2Te, t)))
        .collect();
    names.push(technique_name(Variant::H2Cl, Technique::NoModification));
    let total = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), total);
}
