//! #1318: error-based SQL injection in the string fields of a gRPC request.
//!
//! The scanner's insertion points edit requests as text, which would break
//! a protobuf body: its lengths are varints and its bytes are not UTF-8.
//! This check works on the raw request instead. It finds the text fields
//! of the first message ([`webprobe_support::grpc::text_fields`]), puts a
//! payload in one field at a time, re-encodes every enclosing length and
//! the gRPC frame, and looks for a database error the base response lacks.
//! gRPC carries errors in the `grpc-message` trailer, percent-encoded, so
//! that header is decoded before the search.
//!
//! Burp has no gRPC insertion points, so this is a WebProbe extra check:
//! it sends nothing unless Settings > Scanner > "WebProbe extra checks" is
//! on, and a default scan's traffic stays Burp's.

use super::*;
use webprobe_support::grpc;

/// Fields tried per request: a large message is not sprayed field by field.
const MAX_FIELDS: usize = 24;

/// gRPC SQL injection, error based.
pub struct GrpcSqlInjection;

/// Whether `raw` is a gRPC request this check can edit: an
/// `application/grpc` content type (not grpc-web's text form) and an
/// uncompressed first message.
fn grpc_request(raw: &[u8]) -> Option<(usize, grpc::Framed)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&raw[..split]);
    let ct = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-type")
                .then(|| v.trim().to_ascii_lowercase())
        })
        .unwrap_or_default();
    let grpc_type = ct == "application/grpc"
        || ct.starts_with("application/grpc+")
        || ct.starts_with("application/grpc;");
    if !grpc_type {
        return None;
    }
    let framed = grpc::frame(&raw[split..]);
    let first = framed.messages.first()?;
    (!first.compressed).then_some((split, framed))
}

/// `raw` with its body replaced by `body`, a Content-Length header (when
/// there is one) set to match.
fn with_body(raw: &[u8], split: usize, body: &[u8]) -> Vec<u8> {
    let head = String::from_utf8_lossy(&raw[..split - 4]);
    let mut out = Vec::with_capacity(split + body.len());
    for (i, line) in head.split("\r\n").enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        let is_len = line
            .split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"));
        if is_len {
            out.extend_from_slice(format!("Content-Length: {}", body.len()).as_bytes());
        } else {
            out.extend_from_slice(line.as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// The text a database error can show in: the response, with every
/// `grpc-message` value percent-decoded beside it.
fn searchable(resp: &[u8]) -> String {
    let text = String::from_utf8_lossy(resp).into_owned();
    let mut out = text.clone();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("grpc-message")
        {
            out.push('\n');
            out.push_str(&webprobe_support::util::url_decode(v.trim()));
        }
    }
    out
}

/// The request with field `path` of the first message set to `value`, the
/// rest of the body (later messages) kept.
fn injected(
    raw: &[u8],
    split: usize,
    framed: &grpc::Framed,
    path: &[usize],
    value: &str,
) -> Option<Vec<u8>> {
    let first = framed.messages.first()?;
    let payload = grpc::with_field(&first.payload, path, value.as_bytes())?;
    let mut body = grpc::frame_message(&payload);
    for m in &framed.messages[1..] {
        body.extend_from_slice(&grpc::frame_message(&m.payload));
    }
    Some(with_body(raw, split, &body))
}

impl RequestCheck for GrpcSqlInjection {
    fn id(&self) -> &'static str {
        "active.grpc-sql-injection"
    }
    fn issue(&self) -> &'static str {
        "SQL injection"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if !crate::scan_config::run_extra_checks(&cx.shared)
            || !crate::scan_config::run_config(&cx.shared)
                .lock()
                .check_enabled(self.id())
            || cx.stopped()
        {
            return;
        }
        // #1467: a scan with extra checks audits the JSON view of a gRPC
        // request; this check edits the protobuf itself.
        let raw: Vec<u8> = cx.entry.req_raw.to_vec();
        let raw = webprobe_support::grpc_view::unview_request(&raw).unwrap_or(raw);
        let Some((split, framed)) = grpc_request(&raw) else {
            return;
        };
        let fields = grpc::text_fields(&framed.messages[0].payload);
        let Some(base) = cx.send(&raw) else {
            return;
        };
        let base = searchable(&base);
        for field in fields.into_iter().take(MAX_FIELDS) {
            if cx.stopped() {
                return;
            }
            let quoted = format!("{}'", field.value);
            let Some(probe) = injected(&raw, split, &framed, &field.path, &quoted) else {
                continue;
            };
            let Some(resp) = cx.send(&probe) else {
                continue;
            };
            let text = searchable(&resp);
            let Some((_, sig)) = crate::scan::sql_error_in(&text, &base) else {
                continue;
            };
            // Two quotes close the string again: a real injection's error
            // goes away, an error page that shows for any odd input stays.
            let doubled = format!("{}''", field.value);
            // A send that gets no answer says nothing either way: it is
            // tried once more before the finding stays tentative.
            let confirmed = injected(&raw, split, &framed, &field.path, &doubled)
                .and_then(|p| cx.send(&p).or_else(|| cx.send(&p)))
                .is_some_and(|r| !searchable(&r).contains(sig));
            let mut issue = mk(
                "high",
                "SQL injection",
                &cx.entry,
                format!(
                    "The gRPC message field <b>{}</b> appears to be vulnerable to SQL injection attacks. A single quote was appended to its value and a database error message was returned{}: <b>{}</b>.",
                    webprobe_support::util::html_encode(&field.name),
                    if confirmed {
                        "; two single quotes did not cause it"
                    } else {
                        ""
                    },
                    webprobe_support::util::html_encode(sig)
                ),
            );
            issue.confidence = if confirmed { "Firm" } else { "Tentative" }.into();
            issue.insertion_point = format!("gRPC field {}", field.name);
            cx.report(vec![
                issue.with_evidence(vec![ScanEvidence::new(&probe, Some(&resp[..]))]),
            ]);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "POST /shop.Orders/Find HTTP/2\r\nHost: x\r\nContent-Type: application/grpc\r\nTE: trailers\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    /// field 1 = "seed", field 2 = { field 1 = "inner" }, field 3 = 7
    fn message() -> Vec<u8> {
        let mut m = vec![0x0a, 4];
        m.extend_from_slice(b"seed");
        m.extend_from_slice(&[0x12, 7, 0x0a, 5]);
        m.extend_from_slice(b"inner");
        m.extend_from_slice(&[0x18, 7]);
        m
    }

    #[test]
    fn a_field_is_replaced_and_every_length_follows() {
        let raw = request(&grpc::frame_message(&message()));
        let (split, framed) = grpc_request(&raw).expect("a gRPC request");
        let fields = grpc::text_fields(&framed.messages[0].payload);
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["1", "2.1"]);
        let out = injected(&raw, split, &framed, &fields[1].path, "inner'").unwrap();
        let (split2, framed2) = grpc_request(&out).expect("still gRPC");
        let again = grpc::text_fields(&framed2.messages[0].payload);
        assert_eq!(again[0].value, "seed");
        assert_eq!(again[1].value, "inner'");
        let body_len = out.len() - split2;
        let head = String::from_utf8_lossy(&out[..split2]);
        assert!(
            head.contains(&format!("Content-Length: {body_len}")),
            "{head}"
        );
        assert_eq!(grpc::frame(&out[split2..]).incomplete, 0);
    }

    #[test]
    fn only_uncompressed_grpc_requests_are_edited() {
        let body = grpc::frame_message(&message());
        assert!(grpc_request(&request(&body)).is_some());
        let mut compressed = body.clone();
        compressed[0] = 1;
        assert!(grpc_request(&request(&compressed)).is_none());
        let web_text = String::from_utf8(request(&body))
            .unwrap_or_default()
            .replace("application/grpc", "application/grpc-web-text");
        assert!(grpc_request(web_text.as_bytes()).is_none());
        let json = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}";
        assert!(grpc_request(json).is_none());
    }

    #[test]
    fn a_percent_encoded_grpc_message_is_searched() {
        let resp = b"HTTP/2 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 13\r\ngrpc-message: near%20%22%27%22:%20syntax%20error\r\n\r\n";
        assert!(searchable(resp).contains("near \"'\": syntax error"));
    }
}
