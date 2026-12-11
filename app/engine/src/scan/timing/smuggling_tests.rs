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
    assert!(
        ab.ends_with("1\r\nZ\r\nQ\r\n\r\n")
            && ah.contains(&format!("Content-Length: {}", ab.len()))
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
        .find(|(_, v)| v.contains('\r'))
        .expect("a CRLF header");
    assert!(name.starts_with("x-"));
    assert_eq!(value, "x\r\nTransfer-Encoding: chunked");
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
