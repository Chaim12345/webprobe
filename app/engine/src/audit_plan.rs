//! What an extension asked of one `Scanner.startAudit` request (M4 rows 9
//! and 10, #612): the built-in configuration and the ranges of
//! `addRequest(request, ranges)`.
//!
//! * `passive` sends nothing: the request (and its response, when the
//!   extension gave one) goes through the passive checks only. This is
//!   WebProbe's own definition of `LEGACY_PASSIVE_AUDIT_CHECKS`.
//! * `active` is the active scan under WebProbe's own settings.
//! * Ranges restrict the scan to the insertion points whose span in the
//!   request overlaps a range. A span is found by injecting a marker with
//!   the scan's own `inject` and diffing the request, so it is exact for the
//!   bytes the injection rewrites and heuristic only where two points share
//!   bytes. A point whose span cannot be located is dropped when ranges are
//!   given and kept when none are. A range set that matches no point attacks
//!   nothing; there is no fall-back to a full scan.
//!
//! Plans are keyed by audit task id, so concurrent audits never see each
//! other's ranges.

use std::collections::HashMap;

use parking_lot::Mutex;

use crate::net::{HistEntry, Shared};
use crate::scan::{InsertionPoint, IpKind, audit_points, inject};
use crate::tasks::TaskKind;

/// Byte range of a request, `start` inclusive, `end` exclusive.
pub type Span = (usize, usize);

/// The mode of an audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Passive,
    Active,
}

impl Mode {
    /// `passive` or `active`. Anything else is refused by the caller.
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "passive" => Some(Mode::Passive),
            "active" => Some(Mode::Active),
            _ => None,
        }
    }
}

/// One queued audit request's plan and what came of it.
#[derive(Clone, Debug)]
pub struct AuditPlan {
    pub mode: Mode,
    /// None: the whole request. Some: only the points that overlap.
    pub ranges: Option<Vec<Span>>,
    /// Insertion points attacked (0 for passive).
    pub points: usize,
    /// Why nothing was attacked, or what was skipped; empty otherwise.
    pub note: String,
}

crate::net::tool_slot!(
    AuditPlans(Mutex<HashMap<u64, AuditPlan>>)
);

/// Queue an audit task and record its plan under the task's id. The plans
/// lock is held across the enqueue, so the runner cannot read the plan
/// before it exists.
pub fn enqueue(
    shared: &std::sync::Arc<Shared>,
    name: String,
    entry: HistEntry,
    mode: Mode,
    ranges: Option<Vec<Span>>,
) -> u64 {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let mut map = plans.lock();
    let id = crate::tasks::enqueue(shared, name, TaskKind::Audit(vec![entry]));
    map.insert(
        id,
        AuditPlan {
            mode,
            ranges,
            points: 0,
            note: String::new(),
        },
    );
    id
}

/// The plan of audit task `id`, if it is an extension audit.
pub fn plan_of(shared: &Shared, id: u64) -> Option<AuditPlan> {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    plans.lock().get(&id).cloned()
}

fn update(shared: &Shared, id: u64, f: impl FnOnce(&mut AuditPlan)) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    if let Some(p) = plans.lock().get_mut(&id) {
        f(p);
    }
}

/// Forget the plans of deleted tasks.
pub fn forget(shared: &Shared, ids: &[u64]) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let mut map = plans.lock();
    for id in ids {
        map.remove(id);
    }
}

/// Insertion points attacked and the first note, summed over `ids`.
pub fn totals(shared: &Shared, ids: &[u64]) -> (usize, String) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let map = plans.lock();
    let mut points = 0;
    let mut note = String::new();
    for id in ids {
        if let Some(p) = map.get(id) {
            points += p.points;
            if note.is_empty() {
                note.clone_from(&p.note);
            }
        }
    }
    (points, note)
}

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
            hooks.add_passive_issues(shared, issues);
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
    let config = crate::scan_config::shared_config(shared).lock().clone();
    let all = audit_points(&req, &config);
    let points = match &plan.ranges {
        Some(ranges) => restrict(&req, all, ranges),
        None => all,
    };
    let n = points.len();
    if plan.ranges.is_some() && n == 0 {
        let note = "No insertion point overlaps the ranges given: nothing was attacked".to_string();
        shared.event(
            webprobe_support::diagnostics::Level::Warn,
            "scan.audit_ranges_unmatched",
            &format!("Extension audit task {id}: {note}"),
            &[],
        );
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
    req: &str,
    points: Vec<InsertionPoint>,
) -> Vec<InsertionPoint> {
    let id = shared
        .scan
        .running_task
        .load(std::sync::atomic::Ordering::SeqCst);
    match plan_of(shared, id) {
        Some(AuditPlan {
            ranges: Some(ranges),
            ..
        }) if id != 0 => restrict(req, points, &ranges),
        _ => points,
    }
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
    let (a, b) = (req.as_bytes(), injected.as_bytes());
    let limit = a.len().min(b.len());
    let mut start = 0;
    while start < limit && a[start] == b[start] {
        start += 1;
    }
    let mut tail = 0;
    while tail < limit - start && a[a.len() - 1 - tail] == b[b.len() - 1 - tail] {
        tail += 1;
    }
    Some((start, a.len() - tail))
}

fn has_header(req: &str, name: &str) -> bool {
    let head = req.split("\r\n\r\n").next().unwrap_or(req);
    head.lines().skip(1).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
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
            status: 200,
            ..Default::default()
        }
    }

    fn finished(shared: &Shared, id: u64) {
        let t0 = Instant::now();
        loop {
            let state = shared.tasks.lock().iter().find(|t| t.id == id).map(|t| t.state);
            if state == Some(TaskState::Finished) {
                return;
            }
            assert!(t0.elapsed() < Duration::from_secs(120), "task {id} is {state:?}");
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
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a passive audit sends no request");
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
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no fall-back to a full scan");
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
        let (sa, sb) = (span_named(&req, "a").unwrap(), span_named(&req, "b").unwrap());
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
                },
            );
        }
        assert_eq!(plan_of(&shared, a).unwrap().ranges, Some(vec![sa]));
        assert_eq!(plan_of(&shared, b).unwrap().ranges, Some(vec![sb]));
        let all = crate::scan::insertion_points(&req);
        for (id, want) in [(a, "a"), (b, "b")] {
            shared.scan.running_task.store(id, Ordering::SeqCst);
            let kept = restrict_running(&shared, &req, all.clone());
            let names: Vec<_> = kept
                .iter()
                .filter(|p| matches!(p.kind, IpKind::Query))
                .map(|p| p.name.as_str())
                .collect();
            assert_eq!(names, [want], "audit {id}");
        }
        shared.scan.running_task.store(0, Ordering::SeqCst);
    }
}
