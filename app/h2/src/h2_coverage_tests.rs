use super::*;
use std::io::{Cursor, Read, Write};

/// The request header block as the connection encoder emits it (pre-SETTINGS
/// peers get a literal block; a fresh Decoder reads both shapes).
fn request_block(req: &H2Request) -> Vec<u8> {
    Conn::new(Cursor::new(Vec::new())).encode_headers(req)
}

/// In-memory full-duplex socket: server frames queue in `input`, everything
/// the client writes collects in `out`.
struct Duplex {
    input: Cursor<Vec<u8>>,
    out: Vec<u8>,
}

impl Duplex {
    fn new(input: Vec<u8>) -> Self {
        Duplex {
            input: Cursor::new(input),
            out: Vec::new(),
        }
    }
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn server_frames(frames: &[(u8, u8, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (ty, flags, stream, payload) in frames {
        write_frame(&mut out, *ty, *flags, *stream, payload).unwrap();
    }
    out
}

/// Frames the client wrote after the connection preface.
fn written_frames(out: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut rest = &out[PREFACE.len()..];
    let mut frames = Vec::new();
    while let Some((frame, used)) = parse_frame(rest, DEFAULT_MAX_FRAME).unwrap() {
        frames.push((frame.ty, frame.flags, frame.stream, frame.payload));
        rest = &rest[used..];
    }
    frames
}

#[test]
fn frame_parser_waits_for_every_header_and_payload_byte() {
    let mut wire = Vec::new();
    write_frame(
        &mut wire,
        FRAME_DATA,
        FLAG_END_STREAM,
        0x8000_0001,
        b"binary\0payload",
    )
    .unwrap();
    for end in 0..wire.len() {
        assert!(
            parse_frame(&wire[..end], DEFAULT_MAX_FRAME)
                .unwrap()
                .is_none(),
            "prefix {end}"
        );
    }
    let used = wire.len();
    wire.extend_from_slice(b"next frame");
    let (frame, consumed) = parse_frame(&wire, DEFAULT_MAX_FRAME).unwrap().unwrap();
    assert_eq!(consumed, used);
    assert_eq!(
        (frame.ty, frame.flags, frame.stream),
        (FRAME_DATA, FLAG_END_STREAM, 1)
    );
    assert_eq!(frame.payload, b"binary\0payload");
}

#[test]
fn frame_parser_enforces_limit_before_waiting_for_payload() {
    let mut wire = Vec::new();
    write_frame(&mut wire, FRAME_DATA, 0, 1, &[42; 16]).unwrap();
    assert!(
        parse_frame(&wire[..9], 15)
            .err()
            .unwrap()
            .contains("SETTINGS_MAX_FRAME_SIZE")
    );
    let (frame, used) = parse_frame(&wire, 16).unwrap().unwrap();
    assert_eq!(used, 25);
    assert_eq!(frame.payload, [42; 16]);
}

#[test]
fn empty_frame_roundtrips_at_zero_payload_limit() {
    let mut wire = Vec::new();
    write_frame(&mut wire, FRAME_SETTINGS, FLAG_ACK, 0, &[]).unwrap();
    let (frame, used) = parse_frame(&wire, 0).unwrap().unwrap();
    assert_eq!(used, 9);
    assert_eq!(
        (frame.ty, frame.flags, frame.stream),
        (FRAME_SETTINGS, FLAG_ACK, 0)
    );
    assert!(frame.payload.is_empty());
}

#[test]
fn blocking_frame_reader_distinguishes_truncation_and_oversize() {
    let mut wire = Vec::new();
    write_frame(&mut wire, FRAME_DATA, 0, 1, b"abc").unwrap();
    for end in 0..wire.len() {
        let err = read_frame(&mut Cursor::new(&wire[..end])).err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }
    let oversized_header = [0, 0x40, 1, FRAME_DATA, 0, 0, 0, 0, 1];
    let err = read_frame(&mut Cursor::new(oversized_header))
        .err()
        .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn header_fragment_strips_padding_before_priority_fields() {
    let bytes = [2, 0x80, 0, 0, 3, 16, 0x88, 0xbe, 0, 0];
    assert_eq!(
        header_fragment(FLAG_PADDED | FLAG_PRIORITY, &bytes).unwrap(),
        [0x88, 0xbe]
    );
    assert_eq!(header_fragment(FLAG_PADDED, &[2, 0, 0]).unwrap(), b"");
    assert_eq!(header_fragment(FLAG_PRIORITY, &[0; 5]).unwrap(), b"");
    assert!(header_fragment(FLAG_PADDED | FLAG_PRIORITY, &[1, 0, 0, 0, 0, 0]).is_err());
}

#[test]
fn data_padding_covers_zero_full_and_invalid_lengths() {
    assert_eq!(data_payload(0, &[2, 7, 8]).unwrap(), [2, 7, 8]);
    assert_eq!(data_payload(FLAG_PADDED, &[0, 7, 8]).unwrap(), [7, 8]);
    assert_eq!(data_payload(FLAG_PADDED, &[2, 7, 8]).unwrap(), b"");
    assert!(data_payload(FLAG_PADDED, &[]).is_err());
    assert!(data_payload(FLAG_PADDED, &[3, 7, 8]).is_err());
}

fn request() -> H2Request {
    H2Request {
        method: "POST".into(),
        scheme: "https".into(),
        authority: "example.test:8443".into(),
        path: "/upload?q=1".into(),
        headers: Vec::new(),
        body: b"hi\0".to_vec(),
        connection: None,
        verbatim: false,
        declared_length: None,
    }
}

#[test]
fn hpack_encoding_filters_hop_headers_and_recomputes_length() {
    let mut req = request();
    req.headers = [
        ("Host", "wrong.test"),
        ("Content-Length", "999"),
        ("Connection", "close"),
        ("Proxy-Authorization", "secret"),
        ("Keep-Alive", "timeout=5"),
        ("Transfer-Encoding", "chunked"),
        ("Upgrade", "h2c"),
        ("HTTP2-Settings", "abc"),
        ("TE", "gzip"),
        ("TE", "trailers"),
        ("X-Trace", "yes"),
        ("", "empty"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    let decoded = Decoder::new().decode(&request_block(&req)).unwrap();
    let expected: Vec<(Vec<u8>, Vec<u8>)> = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test:8443"),
        (":path", "/upload?q=1"),
        ("te", "trailers"),
        ("x-trace", "yes"),
        ("content-length", "3"),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
    .collect();
    assert_eq!(decoded, expected);
}

/// #1300 (Burp `H2_TE`): a verbatim request keeps transfer-encoding and a
/// value carrying CRLF; Host and Content-Length still come from the request.
#[test]
fn hpack_verbatim_request_keeps_hop_headers_and_crlf_values() {
    let mut req = request();
    req.verbatim = true;
    req.headers = [
        ("Host", "wrong.test"),
        ("Content-Length", "999"),
        ("Transfer-Encoding", "chunked"),
        ("X-Abcde", "x\r\nTransfer-Encoding: chunked"),
        ("TE", "gzip"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    let decoded = Decoder::new().decode(&request_block(&req)).unwrap();
    let expected: Vec<(Vec<u8>, Vec<u8>)> = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test:8443"),
        (":path", "/upload?q=1"),
        ("transfer-encoding", "chunked"),
        ("x-abcde", "x\r\nTransfer-Encoding: chunked"),
        ("te", "gzip"),
        ("content-length", "3"),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
    .collect();
    assert_eq!(decoded, expected);
}

/// A verbatim value goes on the wire byte for byte, whatever is in it, before
/// and after the server's settings are known (two encoders).
#[test]
fn a_verbatim_value_keeps_every_byte() {
    let every: Vec<u8> = (0..=255).collect();
    let mut req = request();
    req.verbatim = true;
    req.headers = vec![("X-Every".into(), every.clone())];
    for settings_seen in [false, true] {
        let mut conn = Conn::new(Cursor::new(Vec::new()));
        conn.settings_seen = settings_seen;
        let block = conn.encode_headers(&req);
        let sent = Decoder::new().decode(&block).unwrap();
        assert!(
            sent.contains(&(b"x-every".to_vec(), every.clone())),
            "settings seen: {settings_seen}"
        );
    }
}

/// NX-13 (H2.CL): a declared length goes out once, whatever the body is, and
/// the DATA frames still carry the body alone, END_STREAM on the last.
#[test]
fn a_declared_length_changes_the_header_and_not_the_data_sent() {
    let lengths = |req: &H2Request| -> Vec<Vec<u8>> {
        Decoder::new()
            .decode(&request_block(req))
            .unwrap()
            .into_iter()
            .filter(|(k, _)| k == b"content-length")
            .map(|(_, v)| v)
            .collect()
    };
    let mut req = request();
    req.verbatim = true;
    req.declared_length = Some(4);
    assert_eq!(lengths(&req), [b"4".to_vec()]);
    let mut conn = Conn::new(Cursor::new(Vec::new()));
    let burst = conn.burst_frames(std::slice::from_ref(&req)).unwrap();
    let mut frames = Cursor::new(burst);
    let mut data = Vec::new();
    let mut ended = false;
    while let Ok(f) = read_frame(&mut frames) {
        if f.ty == FRAME_DATA {
            data.extend_from_slice(&f.payload);
            ended = f.flags & FLAG_END_STREAM != 0;
        }
    }
    assert_eq!(data, b"hi\0");
    assert!(ended, "the stream is closed: no byte follows later");
    // Declared with no body at all, and not declared with none.
    req.body.clear();
    assert_eq!(lengths(&req), [b"4".to_vec()]);
    req.declared_length = None;
    assert!(lengths(&req).is_empty());
}

#[test]
fn hpack_explicit_connection_override_is_not_silently_removed() {
    let mut req = request();
    req.connection = Some("close".into());
    let decoded = Decoder::new().decode(&request_block(&req)).unwrap();
    assert!(decoded.contains(&(b"connection".to_vec(), b"close".to_vec())));
}

#[test]
fn request_headers_set_end_stream_only_without_body() {
    let mut req = request();
    for empty in [false, true] {
        if empty {
            req.body.clear();
        }
        let mut conn = Conn::new(Duplex::new(Vec::new()));
        conn.start_request(&req).unwrap();
        let frames = written_frames(&conn.io.out);
        let heads: Vec<_> = frames.iter().filter(|f| f.0 == FRAME_HEADERS).collect();
        assert_eq!(heads.len(), 1, "a small block needs no CONTINUATION");
        let (_, flags, stream, _) = heads[0];
        assert_eq!(*stream, 1);
        assert_ne!(flags & FLAG_END_HEADERS, 0);
        assert_eq!(flags & FLAG_END_STREAM != 0, empty);
    }
}

#[test]
fn ping_ack_echoes_payload_and_does_not_ack_an_ack() {
    let mut enc = Encoder::new();
    let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
    let input = server_frames(&[
        (FRAME_SETTINGS, 0, 0, &[]),
        (FRAME_PING, 0, 0, b"12345678"),
        (FRAME_PING, FLAG_ACK, 0, b"87654321"),
        (FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &hb),
    ]);
    let mut conn = Conn::new(Duplex::new(input));
    conn.exchange(&request(), None).unwrap();
    let pings: Vec<_> = written_frames(&conn.io.out)
        .into_iter()
        .filter(|f| f.0 == FRAME_PING)
        .collect();
    // Exactly one ACK, echoing the peer's payload; the peer's ACK got none.
    assert_eq!(pings.len(), 1);
    assert_eq!((pings[0].1, pings[0].2), (FLAG_ACK, 0));
    assert_eq!(pings[0].3, b"12345678");
}

// GOAWAY/RST_STREAM retry classification is covered by h2.rs's own tests:
// resets_are_typed_and_scoped_to_their_stream (Reset(7) retryable, Reset(8)
// not) and goaway_marks_unprocessed_streams_retryable_and_closes_the_conn
// (active > Last-Stream-ID is retryable). The remaining case, an accepted
// stream (id <= last) draining instead of erroring retryable, is below.

#[test]
fn goaway_at_or_below_the_active_stream_drains_instead_of_retrying() {
    // RFC 9113 §6.8: only a stream ABOVE Last-Stream-ID was certainly never
    // processed. An accepted stream (id <= last) drains; its outcome is not
    // retryable, whatever the GOAWAY error code says.
    let mut enc = Encoder::new();
    let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
    let mut goaway = 1u32.to_be_bytes().to_vec(); // last_stream_id = 1
    goaway.extend_from_slice(&7u32.to_be_bytes()); // error code 7: no help
    let input = server_frames(&[
        (FRAME_SETTINGS, 0, 0, &[]),
        (FRAME_GOAWAY, 0, 0, &goaway),
        (FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &hb),
    ]);
    let mut conn = Conn::new(Duplex::new(input));
    // The accepted stream completes normally; no retryable error surfaces.
    let resp = conn.exchange(&request(), None).unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    // The connection is still spent: new streams are refused.
    let err = conn.start_request(&request()).unwrap_err();
    assert!(matches!(err, StreamError::GoAway { last: 1, .. }));
}

#[test]
fn continuation_cannot_be_interrupted_by_control_or_other_stream() {
    for (ty, stream_id, payload) in [
        (FRAME_PING, 0, b"12345678".as_slice()),
        (FRAME_CONTINUATION, 3, &[][..]),
        (FRAME_DATA, 1, &[][..]),
    ] {
        let input = server_frames(&[
            (FRAME_SETTINGS, 0, 0, &[]),
            (FRAME_HEADERS, 0, 1, &[0x88]),
            (ty, 0, stream_id, payload),
        ]);
        let err = Conn::new(Duplex::new(input))
            .exchange(&request(), None)
            .unwrap_err();
        assert!(
            err.message().contains("interrupted before CONTINUATION"),
            "{}",
            err.message()
        );
    }
}

#[test]
fn base64url_handles_short_tails_and_url_safe_alphabet() {
    for (input, expected) in [
        (b"f".as_slice(), "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (&[0xfb, 0xff, 0xff], "-___"),
    ] {
        assert_eq!(base64url(input), expected);
    }
    assert_eq!(empty_settings_value(), "AAIAAAAA");
}

#[test]
fn raw_request_requires_authority_and_preserves_binary_payload() {
    assert!(request_from_raw(b"GET / HTTP/1.1\r\n\r\n", "https").is_none());
    assert!(request_from_raw(b"GET / HTTP/1.1", "https").is_none());
    let req = request_from_raw(
        b"POST / HTTP/1.1\r\nhOsT: example.test:8080\r\nContent-Length: 3\r\n\r\na\0b",
        "http",
    )
    .unwrap();
    assert_eq!(req.authority, "example.test:8080");
    assert_eq!(req.body, b"a\0b");
    assert_eq!(req.scheme, "http");
}
