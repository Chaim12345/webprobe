use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

const REQ: &str = "GET /a?b=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

#[test]
fn the_control_is_a_chunked_post_with_a_matching_length() {
    let c = control(REQ, Technique::NoModification);
    assert!(c.starts_with("POST /a?b=1&"));
    assert!(c.contains("\r\nConnection: keep-alive\r\n"));
    assert!(!c.contains("Connection: close"));
    assert!(c.contains("\r\nTransfer-Encoding: chunked\r\n"));
    let (head, body) = c.split_once("\r\n\r\n").unwrap();
    assert!(body.ends_with("\r\n0\r\n\r\n"));
    assert!(head.contains(&format!("Content-Length: {}", body.len())));
}

#[test]
fn each_technique_shapes_the_header_and_each_variant_the_body() {
    assert!(control(REQ, Technique::SinisterSpace).contains("Transfer-Encoding : chunked"));
    assert!(control(REQ, Technique::GangsterGareth).contains("Transfer-Encoding\r\n : chunked"));
    assert!(
        control(REQ, Technique::BourneIdentity).contains("Transfer-Encoding: chunked, identity")
    );
    assert!(control(REQ, Technique::LethalLf).contains(": x\nTransfer-Encoding: chunked"));
    assert_eq!(
        control(REQ, Technique::KillerChunks)
            .matches("Transfer-Encoding:")
            .count(),
        2
    );
    let ww = control(REQ, Technique::WickedWrap);
    assert_eq!(
        ww.split("\r\n").nth(2),
        Some(" Transfer-Encoding: chunked"),
        "second header"
    );
    let c = control(REQ, Technique::NoModification);
    let a = attack(&c, Variant::ClTe);
    let (ah, ab) = a.split_once("\r\n\r\n").unwrap();
    // Content-Length stops after the unfinished chunk's `Z`; `Q` follows
    // on the wire for a Transfer-Encoding front-end to refuse.
    let framed = ab.len() - "\r\nQ\r\n\r\n".len();
    assert!(
        ab.ends_with("1\r\nZ\r\nQ\r\n\r\n")
            && ah.ends_with(&format!("Content-Length: {framed}"))
            && ab[..framed].ends_with("1\r\nZ")
    );
    let t = attack(&c, Variant::TeCl);
    let (th, tb) = t.split_once("\r\n\r\n").unwrap();
    assert!(tb.ends_with("0\r\n\r\nX") && th.contains(&format!("Content-Length: {}", tb.len())));
}

/// Hangs (empty response) on the attacks `hang` picks; answers otherwise.
struct Script<F: Fn(&str) -> bool> {
    hang: F,
    control_fails: bool,
    sent: Vec<(bool, Option<Duration>)>,
}

impl<F: Fn(&str) -> bool> RawSend for Script<F> {
    type Evidence = usize;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, usize)> {
        let is_attack = timeout.is_some();
        self.sent.push((is_attack, timeout));
        let empty = if is_attack {
            (self.hang)(req)
        } else {
            self.control_fails
        };
        let resp = if empty {
            vec![]
        } else {
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec()
        };
        Some((resp, self.sent.len() - 1))
    }
}

#[test]
fn four_hanging_attacks_in_burps_order_are_a_hit() {
    let mut s = Script {
        hang: |r: &str| r.ends_with("Q\r\n\r\n"),
        control_fails: false,
        sent: vec![],
    };
    let SmuggleOutcome::Hit(hit) = run_smuggling_timeout(&mut s, REQ, ATTACK_TIMEOUT) else {
        panic!("expected a hit")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::NoModification, Variant::ClTe)
    );
    let order: Vec<bool> = s.sent.iter().map(|(a, _)| *a).collect();
    assert_eq!(order, SEQUENCE);
    assert!(
        s.sent
            .iter()
            .filter(|(a, _)| *a)
            .all(|(_, t)| *t == Some(Duration::from_secs(9)))
    );
    assert_eq!((hit.attack, hit.control), (0, 1));
}

#[test]
fn an_answering_attack_moves_on_and_a_silent_control_stops() {
    let mut s = Script {
        hang: |_: &str| false,
        control_fails: false,
        sent: vec![],
    };
    assert!(matches!(
        run_smuggling_timeout(&mut s, REQ, ATTACK_TIMEOUT),
        SmuggleOutcome::Miss
    ));
    assert_eq!(s.sent.len(), 14, "one attack per HTTP/1 permutation");
    let mut s = Script {
        hang: |_: &str| true,
        control_fails: true,
        sent: vec![],
    };
    assert!(matches!(
        run_smuggling_timeout(&mut s, REQ, ATTACK_TIMEOUT),
        SmuggleOutcome::Unreliable
    ));
    assert_eq!(s.sent.len(), 2);
}

/// A back-end that reads Transfer-Encoding: it parses chunks and waits for
/// more input on a chunk-size line it cannot read, as a lenient server does.
fn te_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(n) = s.read(&mut buf) else { return };
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&data);
                    let Some((_, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    if body.ends_with("\r\n0\r\n\r\n") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        return;
                    }
                    // Anything else (an unfinished chunk) waits for input.
                }
            });
        }
    });
    port
}

struct Loopback(u16);

impl RawSend for Loopback {
    type Evidence = ();
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, ())> {
        let mut s = TcpStream::connect(("127.0.0.1", self.0)).unwrap();
        s.set_read_timeout(Some(timeout.unwrap_or(Duration::from_secs(5))))
            .unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        Some((out, ()))
    }
}

#[test]
fn a_real_te_backend_hangs_on_the_cl_te_attack() {
    let mut lb = Loopback(te_backend());
    let SmuggleOutcome::Hit(hit) = run_smuggling_timeout(&mut lb, REQ, Duration::from_millis(200))
    else {
        panic!("expected a hit")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::NoModification, Variant::ClTe)
    );
}

/// #1300: the H2_TE attack ends in an unfinished 15-byte chunk; its HTTP/2
/// form keeps the chunked body and the Transfer-Encoding header (in a
/// header value after a CRLF for HTTP2_CRLF_BOOGALOO), drops Host,
/// Content-Length and Connection, and is sent verbatim.
#[test]
fn h2_te_probes_carry_the_transfer_encoding_header_or_a_crlf_value() {
    let c = control(REQ, Technique::NoModification);
    let a = attack(&c, Variant::H2Te);
    assert!(a.ends_with("\r\n1\r\nZ\r\nF\r\n\r\n"), "{a}");
    let plain = h2_request(&a, Technique::NoModification).unwrap();
    assert!(plain.verbatim);
    assert_eq!(plain.method, "POST");
    assert!(plain.body.ends_with(b"1\r\nZ\r\nF\r\n\r\n"));
    let names: Vec<String> = plain
        .headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    assert!(
        names.contains(&"transfer-encoding".to_string()),
        "{names:?}"
    );
    for gone in ["host", "content-length", "connection"] {
        assert!(!names.contains(&gone.to_string()), "{gone}: {names:?}");
    }
    assert!(!plain.authority.is_empty());
    let crlf = h2_request(&a, Technique::Http2CrlfBoogaloo).unwrap();
    assert!(
        !crlf
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    );
    let (name, value) = crlf
        .headers
        .iter()
        .find(|(_, v)| v.contains(&b'\r'))
        .expect("a CRLF header");
    assert!(name.starts_with("x-"));
    assert_eq!(value, b"x\r\nTransfer-Encoding: chunked");
    // Evidence text shows the CRLF escaped, on one line.
    let text = h2_text(&crlf);
    assert!(
        text.contains(": x\\r\\nTransfer-Encoding: chunked\r\n"),
        "{text}"
    );
    assert!(text.starts_with("POST ") && text.contains(" HTTP/2\r\n"));
}

/// A host that does not speak HTTP/2 is a miss after one probe.
#[test]
fn h2_te_stops_on_a_host_without_http2() {
    struct NoH2(usize);
    impl H2Send for NoH2 {
        type Evidence = ();
        fn send_h2(&mut self, _: &webprobe_h2::h2::H2Request, _: Option<Duration>) -> H2Sent<()> {
            self.0 += 1;
            H2Sent::NotH2
        }
    }
    let mut s = NoH2(0);
    assert!(matches!(
        run_h2_smuggling_timeout(&mut s, REQ, ATTACK_TIMEOUT),
        SmuggleOutcome::Miss
    ));
    assert_eq!(s.0, 1);
}

/// The head and the Content-Length body of one request read from `s`, or
/// None when the client went away first.
fn read_cl_request(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(h) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..h]).to_ascii_lowercase();
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if data.len() >= h + 4 + cl {
                data.truncate(h + 4 + cl);
                return Some(data);
            }
        }
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// A front-end that reads Content-Length only and relays each request, as
/// it read it, to the back-end on `backend`, then the back-end's answer.
fn cl_front_end(backend: u16) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let Some(req) = read_cl_request(&mut s) else {
                    return;
                };
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", backend)) else {
                    return;
                };
                let _ = up.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = up.write_all(&req);
                let mut out = Vec::new();
                let _ = up.read_to_end(&mut out);
                let _ = s.write_all(&out);
            });
        }
    });
    port
}

/// A back-end that reads Content-Length only, like the front-end.
fn cl_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                if read_cl_request(&mut s).is_some() {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            });
        }
    });
    port
}

/// A server that refuses any request naming Transfer-Encoding in any form
/// beside a Content-Length (RFC 9112 6.1 allows rejecting it).
fn strict_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let Some(req) = read_cl_request(&mut s) else {
                    return;
                };
                let head = String::from_utf8_lossy(&req).to_ascii_lowercase();
                let reply: &[u8] = if head.contains("transfer-encoding") {
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                let _ = s.write_all(reply);
            });
        }
    });
    port
}

/// #1300 acceptance: a real front-end/back-end pair. A Content-Length
/// front-end before a Transfer-Encoding back-end is CL.TE; the same
/// front-end before a Content-Length back-end, and a server that refuses
/// the ambiguous requests, give nothing.
#[test]
fn a_front_end_and_back_end_pair_is_found_and_consistent_ones_are_not() {
    let wait = Duration::from_millis(400);
    let mut vulnerable = Loopback(cl_front_end(te_backend()));
    let SmuggleOutcome::Hit(hit) = run_smuggling_timeout(&mut vulnerable, REQ, wait) else {
        panic!("expected CL.TE through the pair")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::NoModification, Variant::ClTe)
    );
    let mut consistent = Loopback(cl_front_end(cl_backend()));
    assert!(matches!(
        run_smuggling_timeout(&mut consistent, REQ, wait),
        SmuggleOutcome::Miss
    ));
    let mut strict = Loopback(strict_server());
    assert!(matches!(
        run_smuggling_timeout(&mut strict, REQ, wait),
        SmuggleOutcome::Miss
    ));
}

/// A front-end that reads Transfer-Encoding: chunked (only when the header
/// is plain) and relays the head and the chunked body up to the last
/// chunk, Content-Length unchanged, to the back-end on `backend`. A
/// chunk-size line it cannot read is a 400, as real front-ends answer.
/// Requests without a plain chunked header are relayed by
/// Content-Length.
fn te_front_end(backend: u16) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let Some(req) = read_te_request(&mut s) else {
                    return;
                };
                let Some(req) = req else {
                    let _ = s.write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                    );
                    return;
                };
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", backend)) else {
                    return;
                };
                let _ = up.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = up.write_all(&req);
                let mut out = Vec::new();
                let _ = up.read_to_end(&mut out);
                let _ = s.write_all(&out);
            });
        }
    });
    port
}

/// One request as a chunked front-end reads it: `Some(Some(bytes))` is
/// the head and the body through the last chunk, `Some(None)` a bad
/// chunk-size line, `None` a client that went away first.
fn read_te_request(s: &mut TcpStream) -> Option<Option<Vec<u8>>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(h) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..h]).to_ascii_lowercase();
            if !head
                .split("\r\n")
                .any(|l| l == "transfer-encoding: chunked")
            {
                return read_cl_request_from(s, data).map(Some);
            }
            let mut at = h + 4;
            while let Some(eol) = data[at..].windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&data[at..at + eol]).to_string();
                let Ok(size) = usize::from_str_radix(line.trim(), 16) else {
                    return Some(None);
                };
                let need = at + eol + 2 + size + 2;
                if data.len() < need {
                    break;
                }
                at = need;
                if size == 0 {
                    data.truncate(at);
                    return Some(Some(data));
                }
            }
        }
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// [`read_cl_request`] continued from bytes already read.
fn read_cl_request_from(s: &mut TcpStream, mut data: Vec<u8>) -> Option<Vec<u8>> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(h) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..h]).to_ascii_lowercase();
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if data.len() >= h + 4 + cl {
                data.truncate(h + 4 + cl);
                return Some(data);
            }
        }
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// #1300: the TE.CL pair. A chunked front-end before a Content-Length
/// back-end hangs on the TE.CL attack (the back-end waits for the byte
/// the front-end kept) and is reported as TE.CL; the same front-end
/// before a back-end that parses requests exactly as it does gives
/// nothing. (The lenient `te_backend` would not do: it honours the
/// obfuscated Transfer-Encoding headers this front-end ignores, which is
/// a real CL.TE desync for those techniques.)
#[test]
fn a_te_cl_front_end_and_back_end_pair_is_found_and_a_consistent_one_is_not() {
    let wait = Duration::from_millis(400);
    let mut vulnerable = Loopback(te_front_end(cl_backend()));
    let SmuggleOutcome::Hit(hit) = run_smuggling_timeout(&mut vulnerable, REQ, wait) else {
        panic!("expected TE.CL through the pair")
    };
    assert_eq!(
        (hit.technique, hit.variant),
        (Technique::NoModification, Variant::TeCl)
    );
    let mut consistent = Loopback(te_front_end(same_parsing_backend()));
    assert!(matches!(
        run_smuggling_timeout(&mut consistent, REQ, wait),
        SmuggleOutcome::Miss
    ));
}

/// A back-end that parses requests exactly as [`te_front_end`] does.
fn same_parsing_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let reply: &[u8] = match read_te_request(&mut s) {
                    None => return,
                    Some(None) => {
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                    }
                    Some(Some(_)) => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                };
                let _ = s.write_all(reply);
            });
        }
    });
    port
}

/// NX-13: whatever the request, an H2.CL probe never sends a byte past the
/// length it declares, so nothing can be left over for another user's
/// request, and only the attack's length is wrong.
/// The probes' HTTP/2 headers carry the bytes of the request they are made
/// from, odd ones too: only what a probe is about differs.
#[test]
fn h2_probes_keep_the_bytes_of_header_values() {
    let odd = "a\u{e9}\u{1}\u{b}\u{7f}\tb";
    let req = format!("POST /a HTTP/1.1\r\nHost: h\r\nX-Odd: {odd}\r\n\r\nq=1");
    let has_it = |r: &H2Request| {
        let mut headers = r.headers.iter();
        headers.any(|(k, v)| k == "X-Odd" && v == odd.as_bytes())
    };
    for technique in H2_TECHNIQUES {
        let c = control(&req, Technique::NoModification);
        assert!(has_it(&h2_request(&c, technique).unwrap()), "{technique:?}");
    }
    let r = h2_cl_requests(&req).unwrap();
    for sent in [&r.control, &r.attack, &r.truthful] {
        assert!(has_it(sent));
    }
}

#[test]
fn h2_cl_requests_never_send_more_than_they_declare() {
    for req in [
        REQ,
        "POST /a HTTP/1.1\r\nHost: h\r\nKeep-Alive: 5\r\n\r\nq",
        "POST /a HTTP/2\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"a\":\"\u{e9}\"}",
    ] {
        let r = h2_cl_requests(req).unwrap();
        for sent in [&r.control, &r.attack, &r.truthful] {
            assert!(sent.body.len() <= sent.declared_length.unwrap(), "{req}");
            assert!(sent.verbatim);
            assert!(sent.headers.iter().all(|(k, _)| {
                !webprobe_h2::h2::is_connection_header(&k.to_ascii_lowercase())
                    && !k.eq_ignore_ascii_case("content-length")
            }));
        }
        let n = r.control.body.len();
        assert_eq!(r.control.declared_length, Some(n));
        assert_eq!(
            (r.attack.body.len(), r.attack.declared_length),
            (n - 1, Some(n))
        );
        assert_eq!(r.attack.headers, r.control.headers);
        assert_eq!(r.attack.path, r.control.path);
        assert_eq!(r.truthful.body, r.attack.body);
        assert_eq!(r.truthful.declared_length, Some(n - 1));
        // The evidence shows the length that was declared.
        assert!(h2_text(&r.attack).contains(&format!("Content-Length: {n}\r\n")));
    }
}

/// How [`ScriptH2`] treats a request.
#[derive(Clone, Copy)]
enum Says {
    Answer,
    Nothing,
    Reset,
}

struct ScriptH2<F: Fn(&H2Request) -> Says> {
    says: F,
    sent: usize,
}

impl<F: Fn(&H2Request) -> Says> H2Send for ScriptH2<F> {
    type Evidence = ();
    fn send_h2(&mut self, req: &H2Request, _: Option<Duration>) -> H2Sent<()> {
        self.sent += 1;
        match (self.says)(req) {
            Says::Answer => H2Sent::Answered(b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), ()),
            Says::Nothing => H2Sent::Answered(Vec::new(), ()),
            Says::Reset => H2Sent::Refused(()),
        }
    }
}

#[test]
fn h2_cl_needs_a_hang_on_the_wrong_length_and_an_answer_to_the_true_one() {
    let short = |r: &H2Request| r.declared_length != Some(r.body.len());
    let mut vulnerable = ScriptH2 {
        says: |r: &H2Request| {
            if short(r) {
                Says::Nothing
            } else {
                Says::Answer
            }
        },
        sent: 0,
    };
    let SmuggleOutcome::Hit(hit) = run_h2_cl(&mut vulnerable, REQ, ATTACK_TIMEOUT) else {
        panic!("expected a hit")
    };
    assert_eq!(hit.variant, Variant::H2Cl);
    assert_eq!(
        vulnerable.sent,
        SEQUENCE.len() + 1,
        "the differential comes last"
    );

    // A stream reset is a refusal: one attack settles it.
    let mut strict = ScriptH2 {
        says: |r: &H2Request| if short(r) { Says::Reset } else { Says::Answer },
        sent: 0,
    };
    assert!(matches!(
        run_h2_cl(&mut strict, REQ, ATTACK_TIMEOUT),
        SmuggleOutcome::Miss
    ));
    assert_eq!(strict.sent, 1);

    // A server that hangs on the shorter body whatever its length says.
    let full = std::cell::Cell::new(0);
    let mut picky = ScriptH2 {
        says: |r: &H2Request| {
            full.set(full.get().max(r.declared_length.unwrap_or(0)));
            if r.body.len() < full.get() {
                Says::Nothing
            } else {
                Says::Answer
            }
        },
        sent: 0,
    };
    assert!(matches!(
        run_h2_cl(&mut picky, REQ, ATTACK_TIMEOUT),
        SmuggleOutcome::Miss
    ));
    assert_eq!(picky.sent, SEQUENCE.len() + 1);
}
