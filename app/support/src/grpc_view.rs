//! A JSON view of a gRPC request, so the scanner's insertion points and
//! checks run against protobuf fields (#1467, a WebProbe extra).
//!
//! The scanner edits requests as text, which would break a protobuf body:
//! its lengths are varints and its bytes need not be UTF-8. Instead, a gRPC
//! request is shown to the scanner as JSON. Each field becomes a member named
//! by its field number (`"1"`, and `"1~2"` for the second occurrence of
//! field 1):
//! - text becomes a string;
//! - a nested message becomes an object;
//! - a varint becomes a number;
//! - other wire types become a tagged object (`{"$fixed32": n}`,
//!   `{"$fixed64": n}`, `{"$hex": "..."}`).
//!
//! The view carries [`VIEW_TYPE`] as its content type, with the original
//! content type in a `grpc` parameter. [`unview_request`] turns it back into
//! a framed protobuf message on the way out, so the server only ever sees
//! gRPC. A payload that lands in a number makes that field a string, which
//! is what a JSON insertion point does too.

use crate::grpc::{self, Field, Value};

/// The view's content type. It contains "json", so the insertion point
/// builder reads the body as JSON.
pub const VIEW_TYPE: &str = "application/x-webprobe-grpc-view+json";

/// Nesting followed when building the view; deeper messages stay hex.
const MAX_DEPTH: usize = 16;

fn printable(b: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(b).ok()?;
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .then_some(s)
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn to_value(fields: &[Field], depth: usize) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let mut seen: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for f in fields {
        let n = seen.entry(f.number).or_insert(0);
        *n += 1;
        let key = if *n == 1 {
            f.number.to_string()
        } else {
            format!("{}~{}", f.number, n)
        };
        let v = match &f.value {
            Value::Varint(v) => serde_json::Value::from(*v),
            Value::Fixed32(v) => serde_json::json!({ "$fixed32": v }),
            Value::Fixed64(v) => serde_json::json!({ "$fixed64": v }),
            Value::Bytes(b) => {
                if let Some(s) = printable(b) {
                    serde_json::Value::from(s)
                } else if let Some(inner) = (depth < MAX_DEPTH && !b.is_empty())
                    .then(|| grpc::decode(b))
                    .flatten()
                {
                    to_value(&inner, depth + 1)
                } else {
                    serde_json::json!({ "$hex": hex(b) })
                }
            }
        };
        map.insert(key, v);
    }
    serde_json::Value::Object(map)
}

/// The JSON view of one protobuf message; `None` when it does not decode.
pub fn to_json(payload: &[u8]) -> Option<String> {
    let fields = grpc::decode(payload)?;
    serde_json::to_string(&to_value(&fields, 0)).ok()
}

fn from_object(map: &serde_json::Map<String, serde_json::Value>) -> Option<Vec<Field>> {
    let mut fields = Vec::with_capacity(map.len());
    for (key, v) in map {
        let number: u64 = key.split('~').next()?.trim().parse().ok()?;
        if number == 0 || number > 0x1FFF_FFFF {
            return None;
        }
        let value = match v {
            serde_json::Value::Number(n) => match (n.as_u64(), n.as_i64()) {
                (Some(u), _) => Value::Varint(u),
                // Negative int32/int64 values are sent as 64-bit two's complement.
                (None, Some(i)) => Value::Varint(i as u64),
                _ => Value::Bytes(n.to_string().into_bytes()),
            },
            serde_json::Value::String(s) => Value::Bytes(s.as_bytes().to_vec()),
            serde_json::Value::Bool(b) => Value::Varint(u64::from(*b)),
            serde_json::Value::Null => Value::Bytes(Vec::new()),
            serde_json::Value::Array(items) => {
                // Not produced by the view; a scanner edit may make one.
                Value::Bytes(serde_json::to_string(items).ok()?.into_bytes())
            }
            serde_json::Value::Object(inner) => {
                let tagged = |tag: &str| inner.get(tag).filter(|_| inner.len() == 1);
                if let Some(x) = tagged("$fixed32") {
                    Value::Fixed32(u32::try_from(x.as_u64()?).ok()?)
                } else if let Some(x) = tagged("$fixed64") {
                    Value::Fixed64(x.as_u64()?)
                } else if let Some(x) = tagged("$hex") {
                    Value::Bytes(unhex(x.as_str()?)?)
                } else {
                    Value::Bytes(grpc::encode(&from_object(inner)?))
                }
            }
        };
        fields.push(Field { number, value });
    }
    Some(fields)
}

/// The protobuf message a (possibly edited) view stands for; `None` when the
/// text is not a JSON object of field numbers.
pub fn from_json(text: &str) -> Option<Vec<u8>> {
    match serde_json::from_str::<serde_json::Value>(text).ok()? {
        serde_json::Value::Object(map) => Some(grpc::encode(&from_object(&map)?)),
        _ => None,
    }
}

/// Splits a raw request at its blank line: the head lines and the body.
fn split(raw: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..at]);
    Some((
        head.split("\r\n").map(str::to_string).collect(),
        &raw[at + 4..],
    ))
}

fn header_name_is(line: &str, name: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
}

fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines
        .iter()
        .skip(1)
        .find(|l| header_name_is(l, name))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim())
}

/// The request rebuilt with `content_type` and `body`, Content-Length (when
/// the request had one) set to match.
fn rebuild(lines: &[String], content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 256);
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        if i > 0 && header_name_is(line, "content-type") {
            out.extend_from_slice(format!("Content-Type: {content_type}").as_bytes());
        } else if i > 0 && header_name_is(line, "content-length") {
            out.extend_from_slice(format!("Content-Length: {}", body.len()).as_bytes());
        } else {
            out.extend_from_slice(line.as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// The JSON view of a gRPC request: a gRPC content type (not gRPC-Web), one
/// uncompressed message that decodes, and nothing after it. `None` for any
/// other request.
pub fn view_request(raw: &[u8]) -> Option<Vec<u8>> {
    let (lines, body) = split(raw)?;
    let ct = header(&lines, "content-type")?.to_string();
    if !grpc::is_grpc(&ct) {
        return None;
    }
    let framed = grpc::frame(body);
    if framed.messages.len() != 1 || framed.incomplete != 0 || framed.oversized {
        return None;
    }
    let message = &framed.messages[0];
    if message.compressed {
        return None;
    }
    let json = to_json(&message.payload)?;
    let view_type = format!("{VIEW_TYPE}; grpc={}", ct.replace([';', ' '], ""));
    Some(rebuild(&lines, &view_type, json.as_bytes()))
}

/// The gRPC request a view stands for, or `None` when `raw` is not a view.
/// A body edited beyond JSON is sent framed as it is: the server then
/// answers it like any malformed message.
pub fn unview_request(raw: &[u8]) -> Option<Vec<u8>> {
    let (lines, body) = split(raw)?;
    let ct = header(&lines, "content-type")?;
    let (kind, params) = ct.split_once(';').unwrap_or((ct, ""));
    if !kind.trim().eq_ignore_ascii_case(VIEW_TYPE) {
        return None;
    }
    let original = params
        .split(';')
        .find_map(|p| p.trim().strip_prefix("grpc="))
        .filter(|v| grpc::is_grpc(v))
        .unwrap_or("application/grpc")
        .to_string();
    let payload = std::str::from_utf8(body)
        .ok()
        .and_then(from_json)
        .unwrap_or_else(|| body.to_vec());
    Some(rebuild(&lines, &original, &grpc::frame_message(&payload)))
}

/// A response to a view request as the checks read it. The head is kept,
/// with `grpc-message` percent-decoded. The body becomes text:
/// `grpc-status` and `grpc-message` (gRPC sends them as trailers, out of a
/// body search's reach), then the reply's messages rendered as
/// `protoc --decode_raw` would. That way the error searches, reflection
/// checks and response diffs work on what the server said, not on wire
/// bytes.
pub fn view_response(resp: &[u8]) -> Vec<u8> {
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..end]);
    let body = resp.get(end + 4..).unwrap_or_default();
    let text = String::from_utf8_lossy(resp);
    let mut status = None;
    let mut message = None;
    let mut encoding = None;
    for line in text.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            match k.as_str() {
                "grpc-status" => status = Some(v.trim().to_string()),
                "grpc-message" => message = Some(crate::util::url_decode(v.trim())),
                "grpc-encoding" => encoding = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let mut out = String::with_capacity(head.len() + body.len() * 2 + 64);
    for (i, line) in head.split("\r\n").enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        match line.split_once(':') {
            Some((k, _)) if k.trim().eq_ignore_ascii_case("grpc-message") => {
                out.push_str(k);
                out.push_str(": ");
                out.push_str(message.as_deref().unwrap_or_default());
            }
            _ => out.push_str(line),
        }
    }
    out.push_str("\r\n\r\n");
    if let Some(s) = &status {
        out.push_str("grpc-status: ");
        out.push_str(s);
        out.push('\n');
    }
    if let Some(m) = &message {
        out.push_str("grpc-message: ");
        out.push_str(m);
        out.push('\n');
    }
    out.push_str(&grpc::render_body(body, encoding.as_deref()));
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(number: u64, value: Value) -> Field {
        Field { number, value }
    }

    fn sample() -> Vec<u8> {
        let inner = grpc::encode(&[
            field(1, Value::Bytes(b"alice".to_vec())),
            field(2, Value::Varint(7)),
        ]);
        grpc::encode(&[
            field(1, Value::Bytes(b"seed".to_vec())),
            field(2, Value::Bytes(inner)),
            field(3, Value::Varint(42)),
            field(3, Value::Varint(43)),
            field(4, Value::Fixed32(9)),
            field(5, Value::Fixed64(10)),
            field(6, Value::Bytes(vec![0, 1, 0xFF])),
        ])
    }

    #[test]
    fn the_view_round_trips_every_wire_type() {
        let json = to_json(&sample()).expect("view");
        let v: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(v["1"], "seed");
        assert_eq!(v["2"]["1"], "alice");
        assert_eq!(v["3"], 42);
        assert_eq!(v["3~2"], 43);
        assert_eq!(v["4"]["$fixed32"], 9);
        assert_eq!(v["5"]["$fixed64"], 10);
        assert_eq!(v["6"]["$hex"], "0001ff");
        let back = grpc::decode(&from_json(&json).expect("back")).expect("decode");
        let mut want = grpc::decode(&sample()).expect("decode");
        // The view orders members by name; protobuf fields are unordered.
        let key = |f: &Field| (f.number, format!("{:?}", f.value));
        let mut got = back.clone();
        got.sort_by_key(key);
        want.sort_by_key(key);
        assert_eq!(got, want);
    }

    #[test]
    fn a_request_goes_to_the_view_and_back_with_a_payload_in_a_field() {
        let body = grpc::frame_message(&sample());
        let mut raw = format!(
            "POST /svc.Users/Get HTTP/2\r\nHost: api.test\r\nContent-Type: application/grpc\r\nContent-Length: {}\r\nTE: trailers\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let view = view_request(&raw).expect("view");
        let text = String::from_utf8(view.clone()).expect("utf-8");
        assert!(text.contains(&format!("Content-Type: {VIEW_TYPE}; grpc=application/grpc")));
        assert!(text.contains(r#""1":"seed""#), "{text}");
        // The view sends back as the original request.
        assert_eq!(unview_request(&view).expect("unview"), raw);
        // A scanner payload in field 2.1 reaches the server in that field.
        let attacked = text.replace("\"alice\"", "\"alice'\\\"\"");
        let sent = unview_request(attacked.as_bytes()).expect("unview");
        let split_at = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&sent[..split_at]);
        assert!(
            head.contains("Content-Type: application/grpc\r\n"),
            "{head}"
        );
        let framed = grpc::frame(&sent[split_at..]);
        assert!(head.contains(&format!("Content-Length: {}", sent.len() - split_at)));
        let fields = grpc::decode(&framed.messages[0].payload).expect("decode");
        let Value::Bytes(inner) = &fields.iter().find(|f| f.number == 2).unwrap().value else {
            panic!("field 2 is a message");
        };
        let inner = grpc::decode(inner).expect("inner");
        assert_eq!(inner[0].value, Value::Bytes(b"alice'\"".to_vec()));
    }

    #[test]
    fn a_view_response_shows_the_trailers_and_the_reply_as_text() {
        let reply = grpc::encode(&[Field {
            number: 1,
            value: Value::Bytes(b"order-7".to_vec()),
        }]);
        let mut resp = b"HTTP/2 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 2\r\ngrpc-message: You%20have%20an%20error%3B\r\n\r\n".to_vec();
        resp.extend_from_slice(&grpc::frame_message(&reply));
        let v = view_response(&resp);
        let text = String::from_utf8_lossy(&v);
        assert!(
            text.contains("grpc-message: You have an error;\r\n"),
            "{text}"
        );
        let body = &text[text.find("\r\n\r\n").unwrap() + 4..];
        assert!(
            body.starts_with("grpc-status: 2\ngrpc-message: You have an error;\n"),
            "{body}"
        );
        assert!(body.contains("order-7"), "{body}");
    }

    #[test]
    fn other_requests_have_no_view_and_a_broken_view_is_still_framed() {
        assert!(
            view_request(b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}").is_none()
        );
        let web = b"POST / HTTP/1.1\r\nContent-Type: application/grpc-web-text\r\n\r\nAAAA";
        assert!(view_request(web).is_none());
        assert!(unview_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
        let broken = format!(
            "POST / HTTP/2\r\nContent-Type: {VIEW_TYPE}; grpc=application/grpc+proto\r\n\r\n{{\"1\":\"x"
        );
        let sent = unview_request(broken.as_bytes()).expect("framed anyway");
        let text = String::from_utf8_lossy(&sent);
        assert!(
            text.contains("Content-Type: application/grpc+proto\r\n"),
            "{text}"
        );
    }
}
