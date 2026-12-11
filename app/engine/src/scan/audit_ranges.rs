//! Extension audits (M4 rows 9-10, #612): what an audit task does under its
//! plan (`crate::audit_plan`) before and while it scans.
//!
//! A span is found by injecting a marker with the scan's own `inject` and
//! diffing the request, so it is exact for the bytes the injection rewrites
//! and heuristic only where two points share bytes. A point whose span
//! cannot be located is dropped when ranges are given and kept when none
//! are. A range set that matches no point attacks nothing; there is no
//! fall-back to a full scan. The ranges are byte offsets into the request the
//! extension gave and the scan reads it as lossy text, so `text_ranges` maps
//! them across invalid UTF-8 first (#724).

use crate::audit_plan::{Mode, Span, plan_of, update};
use crate::net::{HistEntry, Shared};

use super::{InsertionPoint, IpKind, audit_points, inject};

/// What the runner does with one item of an extension audit.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Start the active scan (it applies the ranges itself).
    Scan,
    /// Nothing to attack; the item counts as done.
    Done,
}

/// Decide, before any request is sent, what audit task `id` does with
/// `entry`. Passive audits run the passive checks here and send nothing.
pub fn before_scan(shared: &Shared, id: u64, entry: &HistEntry) -> Next {
    let Some(plan) = plan_of(shared, id) else {
        return Next::Scan;
    };
    if plan.mode == Mode::Passive {
        let has_response = entry.resp_raw.is_some();
        if has_response && let Some(hooks) = crate::net::scan_hooks() {
            let issues = hooks.passive_check_live(shared, entry);
            // The task's own findings (#1105): no scan is busy here, so
            // add_issues would not record an owner.
            crate::scan::add_passive_issues_owned(shared, issues, Some(id));
        }
        let note = if has_response {
            "Passive audit: no request was sent".to_string()
        } else {
            "Passive audit without a response: nothing was checked and no request was sent"
                .to_string()
        };
        update(shared, id, |p| p.note = note);
        return Next::Done;
    }
    let req = String::from_utf8_lossy(&entry.req_raw).into_owned();
    let config = crate::scan_config::run_config(shared).lock().clone();
    let all = audit_points(&req, &config);
    let points = match &plan.ranges {
        Some(ranges) => restrict(&req, all, &text_ranges(&entry.req_raw, ranges)),
        None => all,
    };
    let n = points.len();
    if plan.ranges.is_some() && n == 0 {
        let note = "No insertion point overlaps the ranges given: nothing was attacked".to_string();
        shared.event(
            webprobe_support::diagnostics::Level::Warn,
            "scan.audit_ranges_unmatched",
            "Extension audit: no insertion point overlaps the ranges given, nothing was attacked",
            &[],
        );
        shared.log_for_task(id, &format!("Extension audit task {id}: {note}"));
        update(shared, id, |p| {
            p.points = 0;
            p.note = note;
        });
        return Next::Done;
    }
    update(shared, id, |p| p.points = n);
    Next::Scan
}

/// Used by the active scan: the points of the audit task that is running,
/// restricted to its ranges. Other scans pass through unchanged.
pub fn restrict_running(
    shared: &Shared,
    raw: &[u8],
    req: &str,
    points: Vec<InsertionPoint>,
) -> Vec<InsertionPoint> {
    let id = shared.scan.current_task();
    match plan_of(shared, id) {
        Some(crate::audit_plan::AuditPlan {
            ranges: Some(ranges),
            ..
        }) if id != 0 => restrict(req, points, &text_ranges(raw, &ranges)),
        _ => points,
    }
}

/// The extension's ranges are byte offsets into the request it gave. The
/// scan works on `String::from_utf8_lossy` of those bytes, where every
/// invalid sequence is one three-byte U+FFFD, so offsets after it move. Map
/// each range into the text in a single walk: endpoints are sorted and
/// resolved as the walk reaches them — a start inside an invalid sequence
/// goes to the start of its replacement and an end inside one to the end
/// of it, so a range still covers what it covered — and the walk stops
/// at the largest endpoint, storing nothing per sequence (a binary body
/// of invalid bytes must not cost a segment list; #826 follow-up). Two
/// edge rules (#731): a zero-width range is an insertion position and
/// maps to the single boundary its start maps to, never widened across a
/// replacement; and a range starting past the end of the request is
/// dropped — clamping it to an empty span at the end could still match a
/// point there. An end past the end clamps to the end.
pub fn text_ranges(raw: &[u8], ranges: &[Span]) -> Vec<Span> {
    // Endpoint kinds: 0 start, 1 end, 2 zero-width (both slots, start rule).
    let mut endpoints: Vec<(usize, u8, usize)> = Vec::new();
    let mut out: Vec<Span> = Vec::with_capacity(ranges.len());
    for &(a, b) in ranges {
        if a > raw.len() {
            continue;
        }
        let slot = out.len();
        out.push((0, 0));
        if a == b {
            endpoints.push((a, 2, slot));
        } else {
            endpoints.push((a, 0, slot));
            endpoints.push((b, 1, slot));
        }
    }
    if endpoints.is_empty() {
        return out;
    }
    endpoints.sort_unstable_by_key(|e| e.0);
    let mut ep = 0usize;
    let (mut raw_pos, mut text_pos) = (0usize, 0usize);
    // Resolve every endpoint before `step_end` against the step starting
    // at `step_start` (raw) / `text_start` (text): valid steps map 1:1,
    // an invalid step is one replacement character.
    macro_rules! drain {
        ($step_start:expr, $step_end:expr, $text_start:expr, $valid:expr) => {{
            while ep < endpoints.len() && endpoints[ep].0 < $step_end {
                let (off, kind, slot) = endpoints[ep];
                let t = if $valid {
                    $text_start + (off - $step_start)
                } else if kind == 1 && off > $step_start {
                    $text_start + 3
                } else {
                    $text_start
                };
                match kind {
                    0 => out[slot].0 = t,
                    1 => out[slot].1 = t,
                    _ => out[slot] = (t, t),
                }
                ep += 1;
            }
        }};
    }
    'walk: for chunk in raw.utf8_chunks() {
        let valid = chunk.valid().len();
        if valid > 0 {
            drain!(raw_pos, raw_pos + valid, text_pos, true);
            raw_pos += valid;
            text_pos += valid;
        }
        let mut rest = chunk.invalid();
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                // Unreachable inside an invalid chunk (it holds no valid
                // text), but consume it as valid rather than loop forever.
                Ok(_) => {
                    drain!(raw_pos, raw_pos + rest.len(), text_pos, true);
                    raw_pos += rest.len();
                    text_pos += rest.len();
                    break;
                }
                Err(e) if e.valid_up_to() > 0 => {
                    let upto = e.valid_up_to();
                    drain!(raw_pos, raw_pos + upto, text_pos, true);
                    raw_pos += upto;
                    text_pos += upto;
                    rest = &rest[upto..];
                }
                Err(e) => {
                    let len = e.error_len().unwrap_or(rest.len());
                    drain!(raw_pos, raw_pos + len, text_pos, false);
                    raw_pos += len;
                    text_pos += 3;
                    rest = &rest[len..];
                }
            }
            if ep >= endpoints.len() {
                break 'walk;
            }
        }
        if ep >= endpoints.len() {
            break;
        }
    }
    // Endpoints at or past the request end clamp to the text end. (If the
    // walk stopped at the largest endpoint, none remain unresolved.)
    while ep < endpoints.len() {
        let (kind, slot) = (endpoints[ep].1, endpoints[ep].2);
        match kind {
            0 => out[slot].0 = text_pos,
            1 => out[slot].1 = text_pos,
            _ => out[slot] = (text_pos, text_pos),
        }
        ep += 1;
    }
    out
}

/// The points whose span overlaps a range. A point with no locatable span
/// is dropped.
pub fn restrict(req: &str, points: Vec<InsertionPoint>, ranges: &[Span]) -> Vec<InsertionPoint> {
    points
        .into_iter()
        .filter(|p| span_of(req, p).is_some_and(|s| ranges.iter().any(|r| overlaps(s, *r))))
        .collect()
}

/// A range covers a span when they share a byte, or when an empty span
/// (an empty value) sits inside or at an edge of the range.
fn overlaps(span: Span, range: Span) -> bool {
    if span.0 == span.1 {
        range.0 <= span.0 && span.0 <= range.1
    } else {
        span.0 < range.1 && range.0 < span.1
    }
}

const MARKER: &str = "zXwpSpanKq7";

/// Where in `req` the point's value sits: the bytes `inject` rewrites.
/// None for points that add something the request does not have (a
/// parameter name, an absent header) and when the injection changes nothing.
pub fn span_of(req: &str, ip: &InsertionPoint) -> Option<Span> {
    match &ip.kind {
        IpKind::ParamName(_) => return None,
        IpKind::Header if !has_header(req, &ip.name) => return None,
        _ => {}
    }
    let injected = inject(req, ip, MARKER);
    if !injected.contains(MARKER) {
        return None;
    }
    // A body point rewrites Content-Length too, which would pull the diff
    // back into the headers: when only that header differs, diff the bodies.
    let (head, body_at) = split_head(req);
    let (injected_head, injected_body_at) = split_head(&injected);
    if without_content_length(head) == without_content_length(injected_head) {
        let (s, e) = diff_span(
            &req.as_bytes()[body_at..],
            &injected.as_bytes()[injected_body_at..],
        );
        return Some((body_at + s, body_at + e));
    }
    Some(diff_span(req.as_bytes(), injected.as_bytes()))
}

/// The head of a request and where its body starts.
fn split_head(req: &str) -> (&str, usize) {
    match req.find("\r\n\r\n") {
        Some(i) => (&req[..i], i + 4),
        None => (req, req.len()),
    }
}

fn without_content_length(head: &str) -> Vec<&str> {
    head.split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("content-length:"))
        .collect()
}

/// The bytes of `a` that differ from `b` once their common start and end
/// are removed.
fn diff_span(a: &[u8], b: &[u8]) -> Span {
    let limit = a.len().min(b.len());
    let mut start = 0;
    while start < limit && a[start] == b[start] {
        start += 1;
    }
    let mut tail = 0;
    while tail < limit - start && a[a.len() - 1 - tail] == b[b.len() - 1 - tail] {
        tail += 1;
    }
    (start, a.len() - tail)
}

fn has_header(req: &str, name: &str) -> bool {
    let head = req.split("\r\n\r\n").next().unwrap_or(req);
    head.lines().skip(1).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
    })
}

/// Intruder's payload marker.
pub const PAYLOAD_MARKER: char = '\u{a7}';

/// Why Intruder's marked request could not be queued for an audit.
#[derive(Debug, thiserror::Error)]
pub enum MarkedAuditError {
    #[error("a payload position is not closed: the request has an odd number of \u{a7} markers")]
    Unclosed,
    #[error("no payload positions are defined: mark them with Add \u{a7} first")]
    NoMarkers,
    #[error("the request got no response: {0}")]
    NoResponse(String),
}

/// Intruder's "Scan defined insertion points": the request with its `§`
/// markers removed (lone `\n` line endings made `\r\n`) and the byte range
/// of each marked pair in it. No markers, or an odd number, is an error.
pub fn marked_request(marked: &str) -> Result<(String, Vec<Span>), MarkedAuditError> {
    let text = if marked.contains("\r\n") {
        marked.to_string()
    } else {
        marked.replace('\n', "\r\n")
    };
    let mut out = String::with_capacity(text.len());
    let mut spans = Vec::new();
    let mut open: Option<usize> = None;
    for c in text.chars() {
        if c == PAYLOAD_MARKER {
            match open.take() {
                Some(start) => spans.push((start, out.len())),
                None => open = Some(out.len()),
            }
        } else {
            out.push(c);
        }
    }
    if open.is_some() {
        return Err(MarkedAuditError::Unclosed);
    }
    if spans.is_empty() {
        return Err(MarkedAuditError::NoMarkers);
    }
    Ok((out, spans))
}

/// Queue an audit of Intruder's marked positions as a Dashboard task:
/// only the insertion points whose span overlaps a marked range are
/// attacked (the same plan as Montoya's `addRequest(request, ranges)`).
/// Without `response` the request is sent once first for its baseline.
pub fn queue_marked_audit(
    shared: &std::sync::Arc<Shared>,
    marked: &str,
    host: &str,
    port: u16,
    https: bool,
    mode: crate::audit_plan::Mode,
    response: Option<Vec<u8>>,
) -> Result<u64, MarkedAuditError> {
    let (req, ranges) = marked_request(marked)?;
    let mut first = req.split("\r\n").next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("GET").to_string();
    let path = first.next().unwrap_or("/").to_string();
    let mut entry = HistEntry {
        method,
        host: host.to_string(),
        port,
        path,
        https,
        ..Default::default()
    };
    entry.req_raw = req.clone().into_bytes().into();
    let response = match (mode, response) {
        // Both modes need a response: a passive check reads it, and an
        // active one compares against it. Burp fetches it the same way.
        (_, Some(r)) => Some(r),
        (_, None) => {
            let up = if https {
                crate::net::send_tls_raw(shared, host, port, &entry.req_raw)
            } else {
                crate::net::send_raw(shared, host, port, &entry.req_raw)
            };
            Some(up.resp.ok_or_else(|| {
                MarkedAuditError::NoResponse(up.error.unwrap_or_else(|| "no answer".into()))
            })?)
        }
    };
    if let Some(r) = response {
        entry.status = webprobe_support::util::parse_http(&r).status;
        entry.resp_len = r.len();
        entry.resp_raw = Some(r.into());
    }
    let count = {
        let config = crate::scan_config::run_config(shared).lock().clone();
        crate::scan::burp_point_count(&req, &config)
    };
    let kind = match mode {
        crate::audit_plan::Mode::Active => "Active",
        crate::audit_plan::Mode::Passive => "Passive",
    };
    let name = format!(
        "{kind} scan of defined insertion points: {}{}",
        crate::net::history_host(&entry),
        entry.path
    );
    Ok(crate::tasks::enqueue_audit(
        shared,
        name,
        entry,
        crate::audit_plan::AuditPlan {
            mode,
            ranges: Some(ranges),
            points: 0,
            note: String::new(),
            count,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_plan::{AuditPlan, AuditPlans, totals};
    use crate::tasks::TaskState;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// The bytes of `req` a span covers.
    fn cut(req: &str, s: Span) -> &str {
        &req[s.0..s.1]
    }

    /// The span of the first point named `name` of the scan's own builder.
    fn span_named(req: &str, name: &str) -> Option<Span> {
        let p = crate::scan::insertion_points(req)
            .into_iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("no point named {name}"));
        span_of(req, &p)
    }

    #[test]
    fn a_query_and_a_body_parameter_of_one_name_get_their_own_spans() {
        let req = "POST /s?a=111 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\na=222";
        let points = crate::scan::insertion_points(req);
        let query = points
            .iter()
            .find(|p| matches!(p.kind, IpKind::Query) && p.name == "a")
            .unwrap();
        let body = points
            .iter()
            .find(|p| matches!(p.kind, IpKind::Body) && p.name == "a")
            .unwrap();
        assert_eq!(cut(req, span_of(req, query).unwrap()), "111");
        assert_eq!(cut(req, span_of(req, body).unwrap()), "222");
    }

    #[test]
    fn a_url_encoded_value_is_spanned_as_sent() {
        let req = "GET /s?q=a%20b%26c HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(cut(req, span_named(req, "q").unwrap()), "a%20b%26c");
    }

    #[test]
    fn a_nested_json_value_is_spanned() {
        let body = r#"{"user":{"id":7,"name":"bob"}}"#;
        let req = format!(
            "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let p = crate::scan::insertion_points(&req)
            .into_iter()
            .find(|p| matches!(&p.kind, IpKind::Json(path) if path.last().map(String::as_str) == Some("name")))
            .expect("a json point for name");
        let s = cut(&req, span_of(&req, &p).unwrap());
        assert!(s.contains("bob"), "span {s:?}");
        assert!(!s.contains("\"id\""), "span {s:?}");
    }

    #[test]
    fn a_cookie_and_a_header_are_spanned() {
        let req = "GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=abc123; theme=dark\r\nX-Token: tok999\r\n\r\n";
        assert_eq!(cut(req, span_named(req, "sid").unwrap()), "abc123");
        assert_eq!(cut(req, span_named(req, "X-Token").unwrap()), "tok999");
    }

    #[test]
    fn a_multipart_part_is_spanned() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue1\r\n--B--\r\n";
        let req = format!(
            "POST /m HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let p = crate::scan::insertion_points(&req)
            .into_iter()
            .find(|p| matches!(p.kind, IpKind::Multipart { .. }))
            .expect("a multipart point");
        let s = cut(&req, span_of(&req, &p).unwrap());
        assert!(s.contains("value1"), "span {s:?}");
        assert!(!s.contains("--B"), "span {s:?}");
    }

    #[test]
    fn an_empty_value_has_an_empty_span_that_a_range_can_cover() {
        let req = "GET /s?e=&k=v HTTP/1.1\r\nHost: h\r\n\r\n";
        let s = span_named(req, "e").unwrap();
        assert_eq!(s.0, s.1, "empty value, empty span");
        assert_eq!(&req[..s.0], "GET /s?e=");
        assert!(overlaps(s, (s.0 - 2, s.0 + 1)));
        assert!(!overlaps(s, (s.0 + 1, s.0 + 4)));
    }

    #[test]
    fn points_that_add_something_have_no_span_and_are_dropped_under_ranges() {
        let req = "GET /s?a=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        let all = crate::scan::insertion_points(req);
        let added: Vec<_> = all
            .iter()
            .filter(|p| matches!(p.kind, IpKind::ParamName(_)))
            .collect();
        assert!(!added.is_empty(), "the builder adds a parameter-name point");
        for p in added {
            assert!(span_of(req, p).is_none());
        }
        let whole = (0, req.len());
        let kept = restrict(req, all.clone(), &[whole]);
        assert!(kept.len() < all.len(), "unlocatable points are not kept");
        assert!(kept.iter().all(|p| span_of(req, p).is_some()));
    }

    #[test]
    fn ranges_move_with_the_text_when_the_request_has_invalid_utf8() {
        // 0xFF is one invalid byte, one three-byte U+FFFD in the text.
        let mut raw = b"GET /s?x=".to_vec();
        raw.extend_from_slice(&[0xFF, 0xFF]);
        raw.extend_from_slice(b"&a=111&b=222 HTTP/1.1\r\nHost: h\r\n\r\n");
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert_eq!(
            text.len(),
            raw.len() + 4,
            "two invalid bytes, two extra bytes each"
        );
        let at = |hay: &[u8], needle: &[u8]| {
            hay.windows(needle.len()).position(|w| w == needle).unwrap()
        };
        // The extension's range covers "a=111" in the bytes it sent.
        let a0 = at(&raw, b"a=111");
        let mapped = text_ranges(&raw, &[(a0, a0 + 5)]);
        assert_eq!(&text[mapped[0].0..mapped[0].1], "a=111");
        // Without the mapping the same numbers land 4 bytes early.
        assert_ne!(&text[a0..a0 + 5], "a=111");
        // A range inside the invalid run covers its replacement; one past the
        // end clamps.
        let run = at(&raw, &[0xFF]);
        let inside = text_ranges(&raw, &[(run, run + 1)]);
        assert_eq!(&text[inside[0].0..inside[0].1], "\u{FFFD}");
        assert_eq!(text_ranges(&raw, &[(0, raw.len() + 50)])[0].1, text.len());
        // A range that starts on the first byte after the invalid bytes starts
        // at the boundary after their replacements, not inside them.
        let run_end = at(&raw, b"&a=111");
        let after = text_ranges(&raw, &[(run_end + 1, run_end + 6)]);
        assert_eq!(&text[after[0].0..after[0].1], "a=111");
        let bare = text_ranges(&raw, &[(run_end, run_end + 6)]);
        assert_eq!(&text[bare[0].0..bare[0].1], "&a=111");
        // The points the range keeps are the same as for a clean request.
        let points = crate::scan::insertion_points(&text);
        let kept = restrict(&text, points, &mapped);
        let names: Vec<_> = kept
            .iter()
            .filter(|p| matches!(p.kind, IpKind::Query))
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["a"]);
    }

    #[test]
    fn text_ranges_zero_width_and_past_end_edges() {
        // #731: a zero-width range inside an invalid run maps to one
        // boundary (not widened across the replacement), and a range
        // starting past the end matches nothing.
        let mut raw = b"GET /s?x=".to_vec();
        raw.extend_from_slice(&[0xFF, 0xFF]);
        raw.extend_from_slice(b"&a=111 HTTP/1.1\r\nHost: h\r\n\r\n");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let at = |hay: &[u8], needle: &[u8]| {
            hay.windows(needle.len()).position(|w| w == needle).unwrap()
        };
        let run = at(&raw, &[0xFF]);
        let first_replacement = at(text.as_bytes(), "\u{FFFD}".as_bytes());

        // Zero-width on the second invalid byte: the boundary between the
        // two replacement characters, still empty.
        let mapped = text_ranges(&raw, &[(run + 1, run + 1)]);
        assert_eq!(mapped, vec![(first_replacement + 3, first_replacement + 3)]);
        assert_eq!(&text[mapped[0].0..mapped[0].1], "");
        // Zero-width on the first invalid byte: before both replacements.
        let mapped = text_ranges(&raw, &[(run, run)]);
        assert_eq!(mapped, vec![(first_replacement, first_replacement)]);

        // Starting past the end drops the range; starting exactly at the
        // end is an empty range at the text end and survives.
        assert!(text_ranges(&raw, &[(raw.len() + 10, raw.len() + 20)]).is_empty());
        assert_eq!(
            text_ranges(&raw, &[(raw.len(), raw.len())]),
            vec![(text.len(), text.len())]
        );
        // A past-end range keeps no points through `restrict` either.
        let points = crate::scan::insertion_points(&text);
        let kept = restrict(
            &text,
            points,
            &text_ranges(&raw, &[(raw.len() + 10, raw.len() + 20)]),
        );
        assert!(kept.is_empty());
    }

    #[test]
    fn text_ranges_handles_a_truncated_sequence_as_one_replacement() {
        // #731: [0xE2, 0x82] is one truncated three-byte sequence, so the
        // lossy text holds one U+FFFD for both bytes (+1 net), and a range
        // after it still lands on the bytes it names.
        let mut raw = b"GET /s?x=".to_vec();
        raw.extend_from_slice(&[0xE2, 0x82]);
        raw.extend_from_slice(b"&a=111 HTTP/1.1\r\nHost: h\r\n\r\n");
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert_eq!(text.len(), raw.len() + 1, "one replacement for both bytes");
        let a0 = raw.windows(6).position(|w| w == b"&a=111").unwrap();
        let mapped = text_ranges(&raw, &[(a0, a0 + 6)]);
        assert_eq!(&text[mapped[0].0..mapped[0].1], "&a=111");
    }

    #[test]
    fn text_ranges_stays_exact_after_a_long_invalid_run() {
        // #826 follow-up: thousands of invalid sequences before the range
        // must not change the mapping (and no longer materialise a
        // segment per sequence to do it).
        let mut raw = b"GET /s?x=".to_vec();
        raw.extend(std::iter::repeat_n(0xFF, 4096));
        raw.extend_from_slice(b"&a=111 HTTP/1.1\r\nHost: h\r\n\r\n");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let a0 = raw.windows(6).position(|w| w == b"&a=111").unwrap();
        let mapped = text_ranges(&raw, &[(a0, a0 + 6)]);
        assert_eq!(&text[mapped[0].0..mapped[0].1], "&a=111");
        // A range inside the run still widens per sequence, not per run.
        let run = raw.windows(1).position(|w| w == [0xFF]).unwrap();
        let inside = text_ranges(&raw, &[(run, run + 1)]);
        assert_eq!(&text[inside[0].0..inside[0].1], "\u{FFFD}");
    }

    #[test]
    fn a_range_keeps_only_the_points_it_covers() {
        let req = "GET /s?a=111&b=222 HTTP/1.1\r\nHost: h\r\n\r\n";
        let a = span_named(req, "a").unwrap();
        let kept = restrict(req, crate::scan::insertion_points(req), &[a]);
        let names: Vec<_> = kept
            .iter()
            .filter(|p| matches!(p.kind, IpKind::Query))
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["a"]);
    }

    fn origin() -> (u16, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
            }
        });
        (port, hits)
    }

    fn entry(port: u16, path: &str, with_response: bool) -> HistEntry {
        let resp: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
        HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: with_response.then(|| resp.to_vec().into()),
            status: "200".into(),
            ..Default::default()
        }
    }

    fn enqueue(
        shared: &Arc<Shared>,
        name: String,
        entry: HistEntry,
        mode: Mode,
        ranges: Option<Vec<Span>>,
    ) -> u64 {
        let plan = AuditPlan {
            mode,
            ranges,
            points: 0,
            note: String::new(),
            count: 0,
        };
        crate::tasks::enqueue_audit(shared, name, entry, plan)
    }

    fn finished(shared: &Shared, id: u64) {
        let t0 = Instant::now();
        loop {
            let state = shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.state);
            if state == Some(TaskState::Finished) {
                return;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(120),
                "task {id} is {state:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_passive_audit_sends_nothing() {
        crate::scan::register_task_ops();
        crate::scan::register_scan_hooks();
        let shared = Shared::new();
        let (port, hits) = origin();
        let id = enqueue(
            &shared,
            "passive".into(),
            entry(port, "/p?x=1", true),
            Mode::Passive,
            None,
        );
        finished(&shared, id);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a passive audit sends no request"
        );
        let (points, note) = totals(&shared, &[id]);
        assert_eq!(points, 0);
        assert!(note.contains("no request was sent"), "{note}");
    }

    #[test]
    fn a_passive_audit_without_a_response_still_sends_nothing_and_says_so() {
        crate::scan::register_task_ops();
        crate::scan::register_scan_hooks();
        let shared = Shared::new();
        let (port, hits) = origin();
        let id = enqueue(
            &shared,
            "passive".into(),
            entry(port, "/p?x=1", false),
            Mode::Passive,
            None,
        );
        finished(&shared, id);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(totals(&shared, &[id]).1.contains("without a response"));
    }

    #[test]
    fn an_active_audit_without_ranges_is_unchanged() {
        crate::scan::register_task_ops();
        crate::scan::register_scan_hooks();
        let shared = Shared::new();
        let (port, hits) = origin();
        let e = entry(port, "/a?x=1", true);
        let expected = crate::scan::insertion_points(&String::from_utf8_lossy(&e.req_raw)).len();
        let id = enqueue(&shared, "active".into(), e, Mode::Active, None);
        finished(&shared, id);
        assert!(hits.load(Ordering::SeqCst) > 0, "an active audit attacks");
        let (points, note) = totals(&shared, &[id]);
        assert_eq!(points, expected, "every point of the scan's own builder");
        assert!(note.is_empty(), "{note}");
    }

    #[test]
    fn ranges_that_match_nothing_attack_nothing_and_say_so() {
        crate::scan::register_task_ops();
        crate::scan::register_scan_hooks();
        let shared = Shared::new();
        let (port, hits) = origin();
        // A range inside the request line's method: no point lives there.
        let id = enqueue(
            &shared,
            "unmatched".into(),
            entry(port, "/a?x=1", true),
            Mode::Active,
            Some(vec![(0, 2)]),
        );
        finished(&shared, id);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no fall-back to a full scan"
        );
        let (points, note) = totals(&shared, &[id]);
        assert_eq!(points, 0);
        assert!(note.contains("nothing was attacked"), "{note}");
    }

    #[test]
    fn two_audits_keep_their_own_ranges() {
        crate::scan::register_task_ops();
        crate::scan::register_scan_hooks();
        let shared = Shared::new();
        let e = entry(1, "/s?a=111&b=222", true);
        let req = String::from_utf8_lossy(&e.req_raw).into_owned();
        let (sa, sb) = (
            span_named(&req, "a").unwrap(),
            span_named(&req, "b").unwrap(),
        );
        // Plans are inserted directly: no runner may touch running_task.
        let plans: AuditPlans = shared.tool_state.get_or_insert();
        let (a, b) = (9001, 9002);
        for (id, span) in [(a, sa), (b, sb)] {
            plans.lock().insert(
                id,
                AuditPlan {
                    mode: Mode::Active,
                    ranges: Some(vec![span]),
                    points: 0,
                    note: String::new(),
                    count: 0,
                },
            );
        }
        assert_eq!(plan_of(&shared, a).unwrap().ranges, Some(vec![sa]));
        assert_eq!(plan_of(&shared, b).unwrap().ranges, Some(vec![sb]));
        let all = crate::scan::insertion_points(&req);
        for (id, want) in [(a, "a"), (b, "b")] {
            shared.scan.running_task.store(id, Ordering::SeqCst);
            let kept = restrict_running(&shared, &e.req_raw, &req, all.clone());
            let names: Vec<_> = kept
                .iter()
                .filter(|p| matches!(p.kind, IpKind::Query))
                .map(|p| p.name.as_str())
                .collect();
            assert_eq!(names, [want], "audit {id}");
        }
        shared.scan.running_task.store(0, Ordering::SeqCst);
    }

    /// Intruder "Scan defined insertion points": markers become byte
    /// ranges of the clean request, and those ranges keep exactly the
    /// marked parameter's points.
    #[test]
    fn intruder_markers_become_ranges_that_keep_the_marked_point() {
        let marked = "GET /s?a=111&b=\u{a7}222\u{a7} HTTP/1.1\nHost: h\n\n";
        let (req, spans) = marked_request(marked).unwrap();
        assert_eq!(req, "GET /s?a=111&b=222 HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(spans.len(), 1);
        assert_eq!(&req[spans[0].0..spans[0].1], "222");
        let kept = restrict(&req, crate::scan::insertion_points(&req), &spans);
        let names: Vec<_> = kept
            .iter()
            .filter(|p| matches!(p.kind, IpKind::Query))
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["b"]);
        assert!(
            marked_request("GET / HTTP/1.1\r\n\r\n").is_err(),
            "no markers"
        );
        assert!(
            marked_request("GET /?a=\u{a7}1 HTTP/1.1\r\n\r\n").is_err(),
            "an odd marker"
        );
    }

    /// Without a response, the marked request (markers removed) is sent
    /// once for the baseline, and its status is kept on the queued item.
    #[test]
    fn an_active_scan_of_defined_points_fetches_its_baseline() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let shared = Shared::in_memory();
        let marked = format!(
            "GET /s?q=\u{a7}x\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        let id = queue_marked_audit(
            &shared,
            &marked,
            "127.0.0.1",
            port,
            false,
            Mode::Active,
            None,
        )
        .unwrap();
        let sent = server.join().unwrap();
        assert!(sent.starts_with("GET /s?q=x HTTP/1.1\r\n"), "{sent}");
        let plan = plan_of(&shared, id).expect("a plan");
        assert_eq!(plan.mode, Mode::Active);
        assert!(plan.ranges.is_some());
    }

    /// A passive scan of defined points is queued with its ranges and the
    /// given response, and sends nothing.
    #[test]
    fn a_passive_scan_of_defined_points_is_queued_with_its_ranges() {
        let shared = Shared::in_memory();
        let marked = "GET /s?q=\u{a7}x\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n";
        let id = queue_marked_audit(
            &shared,
            marked,
            "127.0.0.1",
            9,
            false,
            Mode::Passive,
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        )
        .unwrap();
        let plan = plan_of(&shared, id).expect("a plan");
        assert_eq!(plan.mode, Mode::Passive);
        let (req, spans) = marked_request(marked).unwrap();
        assert_eq!(plan.ranges, Some(spans.clone()));
        assert_eq!(&req[spans[0].0..spans[0].1], "x");
    }
}
