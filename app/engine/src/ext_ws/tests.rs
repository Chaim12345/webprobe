use super::*;
use crate::net::Shared;
use std::net::TcpListener;

const WAIT: Duration = Duration::from_secs(20);

struct Link {
    shared: Arc<Shared>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Host for Link {
    fn open(&self, svc: &HttpService, handshake: &[u8]) -> ExtWsOpen {
        net::ext_ws_connect(&self.shared, &svc.host, svc.port, svc.secure, handshake)
    }

    fn note(&self, text: &str) {
        self.log.lock().push(text.to_string());
    }
}

/// One extension's sockets, the bridge's side of the pipe, and the loopback
/// server the test plays.
struct Rig {
    sockets: ExtSockets,
    link: Arc<Link>,
    back: BridgeLink,
    lines: mpsc::Receiver<String>,
    log: Arc<Mutex<Vec<String>>>,
    server: TcpListener,
}

impl Rig {
    fn new() -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (back, lines) = BridgeLink::to_channel();
        Rig {
            sockets: ExtSockets::default(),
            link: Arc::new(Link {
                shared: Shared::in_memory(),
                log: Arc::clone(&log),
            }),
            back,
            lines,
            log,
            server: TcpListener::bind("127.0.0.1:0").unwrap(),
        }
    }

    fn create(&self, id: u64) {
        let handshake = b64_encode(
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        let port = self.server.local_addr().unwrap().port();
        let msg = json!({"sid": id + 100, "args": {"socket": id, "host": "127.0.0.1",
            "port": port, "secure": false, "handshake": handshake}});
        self.sockets
            .create(&msg, Some(self.link.clone()), self.back.clone(), ());
    }

    /// Accept the connection and upgrade it, with `extra` header lines.
    fn accept(&self, extra: &str) -> TcpStream {
        let (mut s, _) = self.server.accept().unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        net::read_response_head(&mut s).unwrap();
        s.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{extra}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        s
    }

    /// An open socket with this id, and the server's end of it.
    fn open(&self, id: u64, extra: &str) -> TcpStream {
        self.create(id);
        let s = self.accept(extra);
        let reply = self.line();
        assert_eq!(reply["sid"], id + 100);
        assert_eq!(reply["result"]["status"], "OPEN");
        s
    }

    fn line(&self) -> Value {
        serde_json::from_str(&self.lines.recv_timeout(WAIT).expect("a line")).unwrap()
    }

    /// The payload of the next line, which must be a message.
    fn message(&self) -> Vec<u8> {
        let line = self.line();
        assert_eq!(line["type"], "ws.client-message", "{line}");
        payload_of(&line, "payload")
    }

    fn send(&self, id: u64, payload: &[u8]) {
        self.sockets.frame(
            "ws.client-send",
            &json!({"socket": id, "binary": true, "payload": b64_encode(payload)}),
        );
    }

    fn quiet(&self) -> bool {
        self.lines.recv_timeout(Duration::from_millis(300)).is_err()
    }
}

/// The next frame the server got: (first byte, payload).
fn frame_from(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        s.read_exact(&mut byte).expect("a frame");
        buf.push(byte[0]);
        let Some((_, masked, start, len)) = net::ws_frame_header(&buf) else {
            continue;
        };
        assert!(masked, "a client masks its frames");
        let mut rest = vec![0u8; start + len - buf.len()];
        s.read_exact(&mut rest).unwrap();
        buf.extend_from_slice(&rest);
        let (first, payload, _) = net::ws_parse_frame(&buf).unwrap();
        return (first, payload);
    }
}

#[test]
fn messages_go_both_ways_in_order_with_fragments_joined_and_pings_answered() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    for i in 0..50u8 {
        rig.send(1, &[i]);
    }
    for i in 0..50u8 {
        assert_eq!(frame_from(&mut s), (0x82, vec![i]));
    }
    s.write_all(&net::ws_frame(0x01, b"one ", false)).unwrap();
    s.write_all(&net::ws_frame(0x89, b"still there?", false))
        .unwrap();
    s.write_all(&net::ws_frame(0x80, b"message", false))
        .unwrap();
    s.write_all(&net::ws_frame(0x82, &[1, 2], false)).unwrap();
    assert_eq!(rig.message(), b"one message");
    assert_eq!(rig.message(), [1, 2]);
    assert_eq!(frame_from(&mut s), (0x8a, b"still there?".to_vec()));
}

#[test]
fn a_close_by_the_extension_waits_for_the_servers_answer() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    rig.sockets.frame("ws.client-close", &json!({"socket": 1}));
    assert_eq!(frame_from(&mut s), (0x88, 1000u16.to_be_bytes().to_vec()));
    // What the server still had to say arrives.
    s.write_all(&net::ws_frame(0x81, b"bye", false)).unwrap();
    s.write_all(&net::ws_close_frame(1000, "", false)).unwrap();
    assert_eq!(rig.message(), b"bye");
    assert_eq!(rig.line()["type"], "ws.client-closed");
    assert!(rig.quiet(), "one close");
    assert!(rig.sockets.0.lock().is_empty());
}

#[test]
fn a_close_by_the_server_is_answered_with_its_code() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    s.write_all(&net::ws_close_frame(4001, "why", false))
        .unwrap();
    assert_eq!(frame_from(&mut s), (0x88, 4001u16.to_be_bytes().to_vec()));
    assert_eq!(rig.line()["type"], "ws.client-closed");
}

#[test]
fn a_message_over_the_limit_closes_the_socket_with_a_reason() {
    // Declared in one frame, and reached by fragments.
    let over = {
        let mut head = vec![0x82, 127];
        head.extend_from_slice(&(net::MAX_WS_FRAME as u64 + 1).to_be_bytes());
        head
    };
    let halves = {
        let half = vec![0u8; net::MAX_WS_FRAME / 2 + 1];
        [
            net::ws_frame(0x02, &half, false),
            net::ws_frame(0x80, &half, false),
        ]
        .concat()
    };
    for bytes in [over, halves] {
        let rig = Rig::new();
        let mut s = rig.open(1, "");
        s.write_all(&bytes).unwrap();
        let (first, close) = frame_from(&mut s);
        assert_eq!(first, 0x88);
        assert_eq!(close[..2], 1009u16.to_be_bytes());
        assert_eq!(&close[2..], b"a message is over the 16 MiB limit");
        drop(s);
        assert_eq!(rig.line()["type"], "ws.client-closed");
        let log = rig.log.lock();
        assert!(
            log.iter().any(|l| l.contains("over the 16 MiB limit")),
            "{log:?}"
        );
    }
}

#[test]
fn a_message_of_exactly_the_limit_arrives() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    let big = vec![7u8; net::MAX_WS_FRAME];
    let writer = std::thread::spawn(move || {
        s.write_all(&net::ws_frame(0x82, &big, false)).unwrap();
        s
    });
    assert_eq!(rig.message().len(), net::MAX_WS_FRAME);
    writer.join().unwrap();
}

#[test]
fn an_extension_that_falls_behind_stops_the_reading() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    let part = vec![0u8; WINDOW * 3 / 4];
    let writer = std::thread::spawn(move || {
        for _ in 0..3 {
            s.write_all(&net::ws_frame(0x82, &part, false)).unwrap();
        }
        s
    });
    rig.message();
    rig.message();
    assert!(rig.quiet(), "the third waits: two are not dealt with");
    let ack = json!({"socket": 1, "bytes": WINDOW * 3 / 4 + PER_MESSAGE});
    rig.sockets.frame("ws.client-ack", &ack);
    rig.message();
    writer.join().unwrap();
}

#[test]
fn what_went_out_is_reported_so_the_extension_may_send_more() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    rig.send(1, b"small");
    frame_from(&mut s);
    assert!(rig.quiet(), "a small message is not worth a line");
    rig.send(1, &vec![0u8; REPORT]);
    frame_from(&mut s);
    let line = rig.line();
    assert_eq!(line["type"], "ws.client-written");
    assert_eq!(line["bytes"], 5 + REPORT + 2 * PER_MESSAGE);
}

/// The server reads nothing and the extension keeps sending: messages from
/// the server still arrive.
#[test]
fn a_server_that_does_not_read_is_still_heard() {
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    for _ in 0..12 {
        rig.send(1, &vec![0u8; WINDOW]);
    }
    s.write_all(&net::ws_frame(0x81, b"heard", false)).unwrap();
    loop {
        let line = rig.line();
        if line["type"] == "ws.client-message" {
            assert_eq!(payload_of(&line, "payload"), b"heard");
            break;
        }
        assert_eq!(line["type"], "ws.client-written");
    }
}

#[test]
fn the_end_of_the_sidecar_ends_its_connections() {
    let rig = Rig::new();
    let mut open = rig.open(1, "");
    // One the bridge had asked for and not heard of.
    rig.create(2);
    let (mut opening, _) = rig.server.accept().unwrap();
    opening.set_read_timeout(Some(WAIT)).unwrap();
    net::read_response_head(&mut opening).unwrap();
    rig.sockets.close_all();
    assert_eq!(open.read(&mut [0u8; 1]).unwrap(), 0);
    opening
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
    assert_eq!(opening.read(&mut [0u8; 1]).unwrap_or(0), 0);
}

#[test]
fn compressed_messages_are_read_when_compression_was_agreed() {
    // "Hello" compressed, from RFC 7692 7.2.3.1.
    let hello = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let rig = Rig::new();
    let mut s = rig.open(1, "Sec-WebSocket-Extensions: permessage-deflate\r\n");
    s.write_all(&net::ws_frame(0xc1, &hello, false)).unwrap();
    assert_eq!(rig.message(), b"Hello");
    // Without the agreement it is a protocol error.
    let rig = Rig::new();
    let mut s = rig.open(1, "");
    s.write_all(&net::ws_frame(0xc1, &hello, false)).unwrap();
    assert_eq!(frame_from(&mut s).1[..2], 1002u16.to_be_bytes());
}

#[test]
fn a_socket_that_does_not_open_says_how_and_is_forgotten() {
    let rig = Rig::new();
    rig.create(1);
    let (mut s, _) = rig.server.accept().unwrap();
    net::read_response_head(&mut s).unwrap();
    let refusal = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno";
    s.write_all(refusal).unwrap();
    let reply = rig.line();
    assert_eq!(reply["result"]["status"], "NOT_UPGRADED");
    assert_eq!(payload_of(&reply["result"], "response"), refusal);
    assert!(rig.sockets.0.lock().is_empty());
    // Frames for it are dropped.
    rig.send(1, b"late");
    // No host link: a failure, not a wait.
    let msg = json!({"sid": 5, "args": {"socket": 2, "host": "127.0.0.1", "port": 1}});
    rig.sockets.create(&msg, None, rig.back.clone(), ());
    assert_eq!(rig.line()["result"]["status"], "FAILED");
}
