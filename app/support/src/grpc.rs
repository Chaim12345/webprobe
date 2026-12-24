//! gRPC message framing and schema-less protobuf decoding (F-27 slice 1, #1318).
//!
//! A gRPC body is a run of length-prefixed messages: one compression-flag byte,
//! a 4-byte big-endian length, then the message. The h2 layer hands over the
//! reassembled body, so a message may have spanned any number of DATA frames;
//! a body that ends inside a message reports the incomplete tail instead of
//! guessing. Payloads decode without a schema, like `protoc --decode_raw`:
//! field numbers and wire types, with length-delimited fields shown as text,
//! a nested message or hex. Anything that does not parse degrades to hex, so a
//! bad parse never hides bytes.

use std::fmt::Write as _;
use std::io::Read as _;

/// gRPC's default limit on one received message (4 MiB).
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Nesting depth the decoder follows before showing bytes as hex.
const MAX_DEPTH: usize = 16;

/// Whether a `content-type` is gRPC over HTTP/2 (not gRPC-Web, whose
/// framing carries trailers in the body).
pub fn is_grpc(content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    ct == "application/grpc" || ct.starts_with("application/grpc+")
}

/// One length-prefixed gRPC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The compression flag was set: the payload uses `grpc-encoding`.
    pub compressed: bool,
    pub payload: Vec<u8>,
}

/// The messages of a body, and what could not be framed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Framed {
    pub messages: Vec<Message>,
    /// Bytes after the last whole message: a truncated prefix or message.
    pub incomplete: usize,
    /// A message declared a length above [`MAX_MESSAGE`]; framing stopped.
    pub oversized: bool,
}

/// Splits a reassembled gRPC body into its messages.
pub fn frame(body: &[u8]) -> Framed {
    let mut out = Framed::default();
    let mut at = 0;
    while at < body.len() {
        let rest = &body[at..];
        if rest.len() < 5 {
            out.incomplete = rest.len();
            break;
        }
        let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        if len > MAX_MESSAGE {
            out.oversized = true;
            out.incomplete = rest.len();
            break;
        }
        if rest.len() < 5 + len {
            out.incomplete = rest.len();
            break;
        }
        out.messages.push(Message {
            compressed: rest[0] & 1 == 1,
            payload: rest[5..5 + len].to_vec(),
        });
        at += 5 + len;
    }
    out
}

/// The payload with its `grpc-encoding` undone; `None` when the encoding is
/// not one WebProbe decodes or the data is corrupt or not whole.
pub fn decompress(message: &Message, encoding: Option<&str>) -> Option<Vec<u8>> {
    if !message.compressed {
        return Some(message.payload.clone());
    }
    let mut out = Vec::new();
    let limit = MAX_MESSAGE as u64 + 1;
    let read = match encoding.map(str::trim) {
        Some("gzip") => {
            let read = crate::gzip::gunzip(&message.payload, MAX_MESSAGE).ok()?;
            return (!read.cut).then_some(read.data);
        }
        Some("deflate") => flate2::read::ZlibDecoder::new(&message.payload[..])
            .take(limit)
            .read_to_end(&mut out),
        _ => return None,
    };
    (read.is_ok() && out.len() <= MAX_MESSAGE).then_some(out)
}

/// One decoded protobuf field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub number: u64,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    /// Length-delimited: a string, a nested message, packed values or bytes.
    Bytes(Vec<u8>),
}

fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in (0..64).step_by(7) {
        let b = *data.get(*at)?;
        *at += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Decodes a protobuf message without a schema. `None` when the bytes are
/// not a well-formed message (groups are not supported: they are deprecated
/// and gRPC services do not use them).
pub fn decode(data: &[u8]) -> Option<Vec<Field>> {
    let mut at = 0;
    let mut fields = Vec::new();
    while at < data.len() {
        let key = varint(data, &mut at)?;
        let number = key >> 3;
        if number == 0 || number > 0x1FFF_FFFF {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Varint(varint(data, &mut at)?),
            1 => {
                let b: [u8; 8] = data.get(at..at + 8)?.try_into().ok()?;
                at += 8;
                Value::Fixed64(u64::from_le_bytes(b))
            }
            2 => {
                let len = usize::try_from(varint(data, &mut at)?).ok()?;
                let end = at.checked_add(len)?;
                let b = data.get(at..end)?.to_vec();
                at = end;
                Value::Bytes(b)
            }
            5 => {
                let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
                at += 4;
                Value::Fixed32(u32::from_le_bytes(b))
            }
            _ => return None,
        };
        fields.push(Field { number, value });
    }
    Some(fields)
}

fn printable(b: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(b).ok()?;
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .then_some(s)
}

fn quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    for c in s.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            '\n' => q.push_str("\\n"),
            '\r' => q.push_str("\\r"),
            '\t' => q.push_str("\\t"),
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn render_into(fields: &[Field], depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth);
    for f in fields {
        match &f.value {
            Value::Varint(v) => {
                let _ = writeln!(out, "{pad}{}: {v}", f.number);
            }
            Value::Fixed64(v) => {
                let _ = writeln!(out, "{pad}{}: 0x{v:016x}", f.number);
            }
            Value::Fixed32(v) => {
                let _ = writeln!(out, "{pad}{}: 0x{v:08x}", f.number);
            }
            Value::Bytes(b) => {
                if let Some(s) = printable(b) {
                    let _ = writeln!(out, "{pad}{}: {}", f.number, quote(s));
                } else if let Some(inner) = (depth < MAX_DEPTH && !b.is_empty())
                    .then(|| decode(b))
                    .flatten()
                {
                    let _ = writeln!(out, "{pad}{} {{", f.number);
                    render_into(&inner, depth + 1, out);
                    let _ = writeln!(out, "{pad}}}");
                } else {
                    let _ = writeln!(out, "{pad}{}: 0x{}", f.number, hex(b));
                }
            }
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Encodes fields as protobuf, the inverse of [`decode`]: `encode(&decode(b)?)`
/// gives `b` back for every message `decode` accepts.
pub fn encode(fields: &[Field]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        let (wire, value) = match &f.value {
            Value::Varint(_) => (0, &f.value),
            Value::Fixed64(_) => (1, &f.value),
            Value::Bytes(_) => (2, &f.value),
            Value::Fixed32(_) => (5, &f.value),
        };
        put_varint(&mut out, (f.number << 3) | wire);
        match value {
            Value::Varint(v) => put_varint(&mut out, *v),
            Value::Fixed64(v) => out.extend_from_slice(&v.to_le_bytes()),
            Value::Fixed32(v) => out.extend_from_slice(&v.to_le_bytes()),
            Value::Bytes(b) => {
                put_varint(&mut out, b.len() as u64);
                out.extend_from_slice(b);
            }
        }
    }
    out
}

/// One gRPC message frame around `payload`, uncompressed.
pub fn frame_message(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A text field inside a message: the field indexes from the outermost
/// message down (each the position in its message's field list), its field
/// numbers joined with dots (`1.3`), and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextField {
    pub path: Vec<usize>,
    pub name: String,
    pub value: String,
}

/// The text fields of a payload, the ones a scanner can inject into: a
/// length-delimited field whose bytes are printable UTF-8 (as the text view
/// shows them), found in nested messages too. An empty field counts.
pub fn text_fields(payload: &[u8]) -> Vec<TextField> {
    fn walk(
        fields: &[Field],
        depth: usize,
        path: &mut Vec<usize>,
        name: &str,
        out: &mut Vec<TextField>,
    ) {
        for (i, f) in fields.iter().enumerate() {
            let Value::Bytes(b) = &f.value else { continue };
            let here = if name.is_empty() {
                f.number.to_string()
            } else {
                format!("{name}.{}", f.number)
            };
            path.push(i);
            if let Some(s) = printable(b) {
                out.push(TextField {
                    path: path.clone(),
                    name: here,
                    value: s.to_string(),
                });
            } else if let Some(inner) = (depth < MAX_DEPTH).then(|| decode(b)).flatten() {
                walk(&inner, depth + 1, path, &here, out);
            }
            path.pop();
        }
    }
    let mut out = Vec::new();
    if let Some(fields) = decode(payload) {
        walk(&fields, 0, &mut Vec::new(), "", &mut out);
    }
    out
}

/// The payload with the field at `path` (from [`text_fields`]) set to
/// `value`, every enclosing length re-encoded. `None` when the path does
/// not lead to a length-delimited field.
pub fn with_field(payload: &[u8], path: &[usize], value: &[u8]) -> Option<Vec<u8>> {
    let (first, rest) = path.split_first()?;
    let mut fields = decode(payload)?;
    let field = fields.get_mut(*first)?;
    let Value::Bytes(b) = &mut field.value else {
        return None;
    };
    *b = if rest.is_empty() {
        value.to_vec()
    } else {
        with_field(b, rest, value)?
    };
    Some(encode(&fields))
}

/// The text view of one payload: decoded fields, or hex when it does not
/// parse as protobuf.
pub fn render(payload: &[u8]) -> String {
    match decode(payload) {
        Some(fields) => {
            let mut out = String::new();
            render_into(&fields, 0, &mut out);
            out
        }
        None => format!("<not protobuf> 0x{}\n", hex(payload)),
    }
}

/// The whole body as text, one block per message: what history and Repeater
/// show for a gRPC request or response.
pub fn render_body(body: &[u8], encoding: Option<&str>) -> String {
    let framed = frame(body);
    let mut out = String::new();
    for (i, m) in framed.messages.iter().enumerate() {
        let _ = writeln!(
            out,
            "# message {} ({} bytes{})",
            i + 1,
            m.payload.len(),
            if m.compressed { ", compressed" } else { "" }
        );
        match decompress(m, encoding) {
            Some(p) => out.push_str(&render(&p)),
            None => {
                let _ = writeln!(
                    out,
                    "<undecodable {}> 0x{}",
                    encoding.unwrap_or("encoding"),
                    hex(&m.payload)
                );
            }
        }
    }
    if framed.oversized {
        let _ = writeln!(out, "# message over {MAX_MESSAGE} bytes: not framed");
    }
    if framed.incomplete > 0 {
        let _ = writeln!(
            out,
            "# {} bytes after the last whole message",
            framed.incomplete
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn msg(flag: u8, p: &[u8]) -> Vec<u8> {
        let mut v = vec![flag];
        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
        v.extend_from_slice(p);
        v
    }

    #[test]
    fn content_types() {
        assert!(is_grpc("application/grpc"));
        assert!(is_grpc("application/grpc+proto; charset=x"));
        assert!(!is_grpc("application/grpc-web"));
        assert!(!is_grpc("application/json"));
    }

    #[test]
    fn the_spec_example_decodes() {
        // protobuf encoding guide: field 1 = 150.
        assert_eq!(render(&[0x08, 0x96, 0x01]), "1: 150\n");
    }

    #[test]
    fn strings_nesting_fixed_and_hex() {
        // 1: "hi", 2 { 1: 7 }, 3: fixed32, 4: bytes that are not protobuf.
        let p = [
            0x0a, 2, b'h', b'i', 0x12, 2, 0x08, 7, 0x1d, 1, 0, 0, 0, 0x22, 2, 0xff, 0xff,
        ];
        assert_eq!(
            render(&p),
            "1: \"hi\"\n2 {\n  1: 7\n}\n3: 0x00000001\n4: 0xffff\n"
        );
    }

    #[test]
    fn several_messages_and_a_truncated_tail() {
        let mut body = msg(0, &[0x08, 1]);
        body.extend(msg(0, &[0x08, 2]));
        body.extend(&msg(0, &[0x08, 3, 0x10, 4])[..6]);
        let f = frame(&body);
        assert_eq!(f.messages.len(), 2);
        assert_eq!(f.incomplete, 6);
        let text = render_body(&body, None);
        assert!(text.contains("# message 2 (2 bytes)\n1: 2\n"), "{text}");
        assert!(
            text.ends_with("# 6 bytes after the last whole message\n"),
            "{text}"
        );
    }

    #[test]
    fn a_message_split_at_every_point_frames_once_whole() {
        let whole = msg(0, &[0x0a, 3, b'a', b'b', b'c']);
        for cut in 0..whole.len() {
            assert!(frame(&whole[..cut]).messages.is_empty(), "cut {cut}");
        }
        assert_eq!(frame(&whole).messages.len(), 1);
    }

    #[test]
    fn gzip_messages_decode_and_unknown_encodings_do_not() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[0x08, 0x96, 0x01]).unwrap();
        let body = msg(1, &gz.finish().unwrap());
        assert!(render_body(&body, Some("gzip")).contains("1: 150"));
        assert!(render_body(&body, Some("snappy")).contains("<undecodable snappy>"));
        // One message in two gzip members (#1818).
        let mut two = Vec::new();
        for part in [&[0x08, 0x96][..], &[0x01]] {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(part).unwrap();
            two.extend(gz.finish().unwrap());
        }
        assert!(render_body(&msg(1, &two), Some("gzip")).contains("1: 150"));
    }

    #[test]
    fn an_oversized_length_stops_framing() {
        let mut body = vec![0];
        body.extend_from_slice(&(MAX_MESSAGE as u32 + 1).to_be_bytes());
        let f = frame(&body);
        assert!(f.oversized && f.messages.is_empty());
    }

    #[test]
    fn malformed_payloads_fall_back_to_hex() {
        assert_eq!(render(&[0x08]), "<not protobuf> 0x08\n"); // truncated varint
        assert_eq!(render(&[0x00, 0x01]), "<not protobuf> 0x0001\n"); // field 0
        assert_eq!(render(&[0x0b]), "<not protobuf> 0x0b\n"); // group
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let mut p = vec![0x08, 1];
        for _ in 0..40 {
            let mut outer = vec![0x0a, p.len() as u8];
            outer.extend(p);
            p = outer;
        }
        let _ = render(&p); // must not overflow the stack
    }

    /// #1318: encoding is the inverse of decoding, and a nested text field
    /// can be replaced with every enclosing length re-encoded.
    #[test]
    fn text_fields_can_be_found_and_replaced() {
        // { 1: "alice", 2: 7, 3: { 1: "x" } }
        let inner = encode(&[Field {
            number: 1,
            value: Value::Bytes(b"x".to_vec()),
        }]);
        let msg = encode(&[
            Field {
                number: 1,
                value: Value::Bytes(b"alice".to_vec()),
            },
            Field {
                number: 2,
                value: Value::Varint(300),
            },
            Field {
                number: 3,
                value: Value::Bytes(inner.clone()),
            },
            Field {
                number: 4,
                value: Value::Fixed32(9),
            },
        ]);
        assert_eq!(encode(&decode(&msg).unwrap()), msg);
        let found = text_fields(&msg);
        assert_eq!(
            found
                .iter()
                .map(|f| (f.name.as_str(), f.value.as_str()))
                .collect::<Vec<_>>(),
            [("1", "alice"), ("3.1", "x")]
        );
        let long = "y".repeat(200);
        let edited = with_field(&msg, &found[1].path, long.as_bytes()).unwrap();
        let again = text_fields(&edited);
        assert_eq!(again[0].value, "alice");
        assert_eq!(again[1].value, long);
        assert_eq!(decode(&edited).unwrap()[1].value, Value::Varint(300));
        assert!(
            with_field(&msg, &[1], b"z").is_none(),
            "a varint is not text"
        );
        let framed = frame_message(&msg);
        assert_eq!(frame(&framed).messages[0].payload, msg);
    }
}
