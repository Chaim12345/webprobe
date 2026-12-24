//! #1807: Intruder puts payloads and bodies on the wire exactly as given.
//! Each case runs an attack against a local listener and reads the bytes.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use webprobe_core::intruder::{self, AttackType, PayloadSource, ProcessingRule, Processor};
use webprobe_core::intruder_run as run;

mod test_support;
use test_support::shared;

fn body_of(request: &[u8]) -> Option<(usize, &[u8])> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&request[..end]).into_owned();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))?
        .parse()
        .ok()?;
    Some((length, &request[end..]))
}

/// The bodies an attack sends, one request at a time. POST, so that no
/// unmodified baseline goes first.
fn sent(body: &[u8], mark: &str, source: PayloadSource, rules: &[Processor]) -> Vec<Vec<u8>> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let head = format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n");
    let raw = [head.as_bytes(), body].concat();
    webprobe_core::util::remember_binary_body(&raw);
    let text = String::from_utf8_lossy(&raw).replace(mark, &format!("§{mark}§"));

    let template = intruder::Template::parse(&text).unwrap();
    let mut specs = intruder::resolve_specs(&template, AttackType::Sniper, &[source]).unwrap();
    let rules: Vec<_> = rules.iter().cloned().map(ProcessingRule::new).collect();
    intruder::apply_processing_rules(&mut specs, &[rules]).unwrap();
    let mut settings = run::AttackSettings::default();
    settings.pool.max_concurrent = 1;
    settings.encoding.enabled = false;
    let target = ("127.0.0.1".to_string(), port, false);
    let state = run::start(shared(), &text, AttackType::Sniper, specs, target, settings).unwrap();

    let mut bodies = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while state.is_running() {
        assert!(Instant::now() < deadline, "attack did not finish");
        let Ok((mut stream, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        while !body_of(&request).is_some_and(|(length, body)| body.len() >= length) {
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).unwrap();
            assert_ne!(n, 0, "request truncated");
            request.extend_from_slice(&buf[..n]);
        }
        bodies.push(body_of(&request).unwrap().1.to_vec());
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    }
    bodies
}

fn list(items: &[&str]) -> PayloadSource {
    PayloadSource::SimpleList {
        items: items.iter().map(|i| i.to_string()).collect(),
    }
}

#[test]
fn list_items_keep_their_outer_spaces() {
    let text = "' OR 1=1-- \n admin\r\n\n\ttab".to_string();
    let source = intruder::effective_sources(&[text], &[]).remove(0);
    assert_eq!(
        sent(b"v=x", "x", source, &[]),
        [&b"v=' OR 1=1-- "[..], b"v= admin", b"v=\ttab"]
    );
}

#[test]
fn generated_bytes_above_0x7f_go_out_as_one_byte() {
    let flips = PayloadSource::BitFlipper {
        base: None,
        hex: false,
        mask: 0x80,
    };
    assert_eq!(sent(b"v=a", "a", flips, &[]), [b"v=\xe1"]);
    let frobs = PayloadSource::CharacterFrobber {
        base: Some("a\x7f".into()),
    };
    assert_eq!(sent(b"v=x", "x", frobs, &[]), [&b"v=b\x7f"[..], b"v=a\x80"]);
    // The request holds é as C3 A9, and those are the bytes to change.
    let frobs = PayloadSource::CharacterFrobber { base: None };
    assert_eq!(
        sent("v=é".as_bytes(), "é", frobs, &[]),
        [b"v=\xc4\xa9", b"v=\xc3\xaa"]
    );
}

#[test]
fn decoded_bytes_go_out_as_they_are_and_text_as_utf8() {
    for (payload, rule) in [
        ("rO0ABf8=", Processor::Base64Decode),
        ("%ac%ed%00%05%ff", Processor::UrlDecode),
        ("aced0005ff", Processor::HexDecode),
    ] {
        assert_eq!(
            sent(b"v=x", "x", list(&[payload]), &[rule]),
            [b"v=\xac\xed\x00\x05\xff"]
        );
    }
    assert_eq!(sent(b"v=x", "x", list(&["é日"]), &[]), ["v=é日".as_bytes()]);
}

#[test]
fn a_binary_body_survives_a_position_inside_it() {
    let body = b"--b\r\nname=\"a.png\"\r\n\r\n\x89PNG\xff\xfe\x00\xc3\r\n--b--\r\n";
    let expected = |name: &str| {
        [
            b"--b\r\nname=\"",
            name.as_bytes(),
            b"\"\r\n\r\n\x89PNG\xff\xfe\x00\xc3\r\n--b--\r\n",
        ]
        .concat()
    };
    assert_eq!(
        sent(body, "a.png", list(&["b.php", "é"]), &[]),
        [expected("b.php"), expected("é")]
    );
}

#[test]
fn a_failed_base64_decode_ends_the_rules() {
    let rules = [Processor::Base64Decode, Processor::AddSuffix("!".into())];
    assert_eq!(
        sent(b"v=x", "x", list(&["YWI=", "a-b"]), &rules),
        [b"v=ab!", b"v=a-b"]
    );
}
