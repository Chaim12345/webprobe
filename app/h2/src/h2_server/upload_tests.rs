//! A request body over what the connection holds reaches its handler while
//! the client sends it (#1826).

use super::*;
use std::sync::Mutex;
use std::time::Instant;

const HOLDS: usize = 64 * 1024;

fn conn(handler: Handler) -> Conn {
    let mut conn = Conn::new(handler, mpsc::sync_channel(1).0);
    conn.max_body = HOLDS;
    conn.settings_seen = true;
    conn
}

fn send(conn: &mut Conn, ty: u8, flags: u8, payload: Vec<u8>) {
    let frame = crate::h2::Frame {
        ty,
        flags,
        stream: 1,
        payload,
    };
    assert!(conn.frame(frame).is_ok());
}

fn send_head(conn: &mut Conn, length: Option<usize>) {
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "h.test"),
        (":path", "/up"),
    ] {
        encode_field(&mut block, name, value);
    }
    if let Some(length) = length {
        encode_field(&mut block, "content-length", length.to_string());
    }
    send(conn, FRAME_HEADERS, FLAG_END_HEADERS, block);
}

/// What the connection has let the client send more on the stream.
fn given_back(conn: &mut Conn) -> usize {
    let mut at = 0;
    let mut given = 0;
    while let Ok(Some((f, n))) = parse_frame(&conn.out[at..], DEFAULT_MAX_FRAME) {
        at += n;
        assert_ne!(f.ty, FRAME_RST_STREAM);
        if (f.ty, f.stream) == (FRAME_WINDOW_UPDATE, 1) {
            given += u32::from_be_bytes(f.payload[..].try_into().unwrap()) as usize;
        }
    }
    conn.out.clear();
    given
}

/// A client that keeps to its window: sends of `body` from `sent` on until
/// the window is used up or the body is out.
fn send_body(conn: &mut Conn, body: &[u8], sent: &mut usize, window: &mut usize) {
    loop {
        *window += given_back(conn);
        let n = (body.len() - *sent).min(*window).min(DEFAULT_MAX_FRAME);
        if n == 0 {
            return;
        }
        send(conn, FRAME_DATA, 0, body[*sent..*sent + n].to_vec());
        *sent += n;
        *window -= n;
    }
}

/// The handler reads the whole body. Until it reads, no more than the held
/// part and a window of the rest is taken in.
#[test]
fn a_large_body_is_read_as_it_comes() {
    let body: Vec<u8> = (0..100 * 1024u32).flat_map(u32::to_be_bytes).collect();
    for length in [Some(body.len()), None] {
        let (go, wait) = mpsc::channel::<()>();
        let (got, seen) = mpsc::channel();
        let wait = Mutex::new(wait);
        let mut conn = conn(Arc::new(move |raw: Vec<u8>, mut out: ResponseWriter| {
            wait.lock().unwrap().recv().unwrap();
            assert!(out.has_more_body());
            let mut all = raw;
            out.read_to_end(&mut all).unwrap();
            got.send(all).unwrap();
        }));
        send_head(&mut conn, length);
        let (mut sent, mut window) = (0, DEFAULT_WINDOW as usize);
        send_body(&mut conn, &body, &mut sent, &mut window);
        assert!(!conn.pump_uploads(), "nothing is read yet");
        let held = if length.is_some() {
            0
        } else {
            HOLDS + DEFAULT_MAX_FRAME
        };
        assert!(sent <= held + DEFAULT_WINDOW as usize, "{sent}");
        go.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while sent < body.len() {
            assert!(Instant::now() < until, "the window stays shut at {sent}");
            conn.pump_uploads();
            send_body(&mut conn, &body, &mut sent, &mut window);
            std::thread::yield_now();
        }
        send(&mut conn, FRAME_DATA, FLAG_END_STREAM, Vec::new());
        let all = seen.recv_timeout(Duration::from_secs(30)).unwrap();
        let head_end = webprobe_support::util::find_head_end(&all).unwrap();
        let head = String::from_utf8_lossy(&all[..head_end]);
        let rest = &all[head_end..];
        if length.is_some() {
            assert!(head.contains(&format!("\r\ncontent-length: {}\r\n", body.len())));
            assert!(!head.contains("Transfer-Encoding"), "{head}");
            assert!(rest == body);
        } else {
            assert!(
                head.ends_with("\r\nTransfer-Encoding: chunked\r\n\r\n"),
                "{head}"
            );
            let mut data = Vec::new();
            let fed = Dechunker::default().feed(rest, |b| data.extend_from_slice(b));
            assert!(matches!(fed, Fed::Done(n) if n == rest.len()));
            assert!(data == body);
        }
    }
}

/// A body that breaks off does not look whole to the handler, and a trailer
/// section ends one.
#[test]
fn a_large_body_ends_with_the_request_only() {
    for reset in [true, false] {
        let (got, seen) = mpsc::channel();
        let mut conn = conn(Arc::new(move |raw: Vec<u8>, mut out: ResponseWriter| {
            let mut all = raw;
            out.read_to_end(&mut all).unwrap();
            got.send((all, out.write(b"x").is_err())).unwrap();
        }));
        send_head(&mut conn, None);
        let (mut sent, mut window) = (0, DEFAULT_WINDOW as usize);
        let body = vec![b'u'; HOLDS + 1];
        send_body(&mut conn, &body, &mut sent, &mut window);
        assert_eq!(sent, body.len());
        if reset {
            send(
                &mut conn,
                FRAME_RST_STREAM,
                0,
                CANCEL.to_be_bytes().to_vec(),
            );
        } else {
            let mut trailers = Vec::new();
            encode_field(&mut trailers, "x-sum", "1");
            let flags = FLAG_END_HEADERS | FLAG_END_STREAM;
            send(&mut conn, FRAME_HEADERS, flags, trailers);
        }
        let (all, closed) = seen.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(all.ends_with(b"\r\n0\r\n\r\n"), !reset);
        assert_eq!(closed, reset);
    }
}
