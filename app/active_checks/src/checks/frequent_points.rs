//! `scanner.frequently_occurring_insertion_points` ("Handling frequent
//! insertion points"): an insertion point that keeps coming back with the
//! same value gets a lightweight audit once several full audits of it have
//! raised no issue. When that shows server-side processing, the point gets
//! its full audit after all.
//!
//! An issue on one page does not count against the others: a page that
//! shows the User-Agent header says nothing about the next one, and that
//! page is found by its own lightweight audit. Burp 2026.11.3 does the same
//! (measured on 627 pages: 27 got a full audit of the User-Agent header).
//!
//! Burp does not publish how many times a point must occur, nor what its
//! lightweight audit sends. WebProbe's choices: a point is frequent after
//! [`FREQUENT_AFTER`] full audits in the same task that raised no issue
//! ([`FREQUENT_PARAM_AFTER`] for a parameter's value),
//! and the lightweight audit is one request with a marker and the characters
//! that upset parsers and template engines appended to the value. Its response shows processing when the marker comes back, or the
//! status or the body is not the base response's. When the bodies differ,
//! the base request is sent once more: a page that changes by itself is
//! judged by its length only.

use super::*;

/// Full audits without an issue before a point counts as frequent.
pub const FREQUENT_AFTER: u32 = 3;

/// The same for the value of a query or body parameter. A header or a cookie
/// goes with every request and means the same on each page; `id=1` belongs
/// to the page it is on, and three pages that ignore it say little about the
/// fourth (#2183).
pub const FREQUENT_PARAM_AFTER: u32 = 20;

/// What the lightweight audit appends after its marker: the quotes of SQL,
/// shells and JavaScript, markup, the openings of the common template
/// languages and an escape. A server that reads the value as any of these
/// tends to answer with an error.
const UPSETTING: &str = "'\"`<${{%\\";

/// The full audits after which `ip` counts as frequent. A value inside
/// another goes by the point that carries it.
fn frequent_after(ip: &InsertionPoint) -> u32 {
    if let Some(parent) = &ip.parent {
        return frequent_after(parent);
    }
    match ip.kind {
        IpKind::Header
        | IpKind::Cookie
        | IpKind::ParamName(_)
        | IpKind::EntireBody
        | IpKind::PathFolder(_)
        | IpKind::PathFilename(_) => FREQUENT_AFTER,
        IpKind::Query
        | IpKind::Body
        | IpKind::Json(_)
        | IpKind::GraphqlArg { .. }
        | IpKind::Multipart { .. }
        | IpKind::MultipartFilename { .. }
        | IpKind::XmlParam { .. }
        | IpKind::XmlTag { .. }
        | IpKind::XmlAttr { .. }
        | IpKind::Base64 { .. } => FREQUENT_PARAM_AFTER,
    }
}

/// The point's identity across audit items: task, origin, type, name and
/// base value.
pub fn frequent_key(cx: &ScanCtx, ip: &InsertionPoint) -> String {
    let mut kind = format!("{:?}", ip.kind);
    let mut parent = ip.parent.as_deref();
    while let Some(p) = parent {
        kind = format!("{:?}/{}={}>{kind}", p.kind, p.name, p.value);
        parent = p.parent.as_deref();
    }
    format!(
        "{}|{}:{}|{kind}|{}#{}|{}",
        cx.shared.scan.current_task(),
        cx.host,
        cx.port,
        ip.name,
        ip.occurrence,
        ip.value
    )
}

/// Whether the point is frequent and gets the lightweight audit.
pub fn is_frequent(cx: &ScanCtx, ip: &InsertionPoint, key: &str) -> bool {
    cx.state()
        .frequent_points
        .lock()
        .get(key)
        .is_some_and(|clean| *clean >= frequent_after(ip))
}

/// Whether an issue added at or after index `before` was found at this
/// point: same host, same path (without query string) and the point's short
/// name. Other items audited at the same time add issues too; those must
/// not count, or under a busy scan no point ever becomes frequent (RV-17:
/// 25 lightweight audits in 648 items on the BurpSy baseline).
pub fn raised_at_point(
    issues: &[webprobe_support::issues::ScanIssue],
    before: usize,
    host: &str,
    path: &str,
    point: &str,
) -> bool {
    let path = path.split('?').next().unwrap_or("");
    issues
        .iter()
        .skip(before)
        .any(|i| i.host == host && i.path == path && i.insertion_point == point)
}

/// A full audit of the point finished; `raised` when it reported an issue,
/// and then it does not count.
pub fn record_full_audit(cx: &ScanCtx, key: String, raised: bool) {
    if !raised {
        let dedup = cx.state();
        let mut seen = dedup.frequent_points.lock();
        let clean = seen.entry(key).or_insert(0);
        *clean = clean.saturating_add(1);
    }
}

/// The lightweight audit: true when the response shows the value is
/// processed server-side, and the point needs its full audit.
pub fn quick_scan_shows_processing(cx: &ScanCtx, idx: usize, ip: &InsertionPoint) -> bool {
    let Some(base) = cx.baseline.resp.as_deref() else {
        return true;
    };
    let marker = format!("wbfq{idx:03}z");
    // In a GraphQL document the value is written as GraphQL: placed as it
    // is, its quote ended the string and the server read nothing (#1752).
    let req = inject_written(
        &cx.req,
        ip,
        &format!("{}{marker}{UPSETTING}", ip.raw_value()),
    );
    let Some(resp) = cx.send(req.as_bytes()) else {
        return false;
    };
    if resp.is_empty() {
        return false;
    }
    if webprobe_support::util::find_sub(&resp, marker.as_bytes()).is_some() {
        return true;
    }
    let (b, r) = (util::parse_http(base), util::parse_http(&resp));
    if b.status != r.status {
        return true;
    }
    let base_body = &base[b.head_len.min(base.len())..];
    let body = &resp[r.head_len.min(resp.len())..];
    if body == base_body {
        return false;
    }
    let (bl, rl) = (base_body.len(), body.len());
    if bl.abs_diff(rl) > (bl / 10).max(64) {
        return true;
    }
    // Another body of about the same length: an encrypted or hashed value
    // looks like this (#2183), and so does a page with a clock on it.
    cx.send(cx.req.as_bytes()).is_some_and(|again| {
        let a = util::parse_http(&again);
        &again[a.head_len.min(again.len())..] == base_body
    })
}

#[cfg(test)]
mod tests {
    use super::raised_at_point;
    use webprobe_support::issues::ScanIssue;

    fn issue(host: &str, path: &str, point: &str) -> ScanIssue {
        ScanIssue {
            host: host.into(),
            path: path.into(),
            insertion_point: point.into(),
            ..Default::default()
        }
    }

    /// Only an issue at this item's path and this point counts; another
    /// item's issue, added while this point was audited, does not.
    #[test]
    fn only_an_issue_at_the_point_itself_counts_as_raised() {
        let issues = vec![
            issue("a", "/x", "q parameter"),
            issue("a", "/other", "User-Agent HTTP header"),
            issue("a", "/x", "id parameter"),
        ];
        let ua = "User-Agent HTTP header";
        assert!(!raised_at_point(&issues, 0, "a", "/x?q=1", ua));
        assert!(raised_at_point(&issues, 0, "a", "/other?z", ua));
        assert!(raised_at_point(&issues, 0, "a", "/x", "q parameter"));
        // Issues before the audit started are not this audit's.
        assert!(!raised_at_point(&issues, 1, "a", "/x", "q parameter"));
        assert!(!raised_at_point(&issues, 0, "b", "/x", "q parameter"));
    }

    /// #2183: three pages that ignore `id=1` do not speak for the next one.
    #[test]
    fn a_parameter_is_frequent_later_than_a_header() {
        use webprobe_support::insertion::{InsertionPoint, IpKind};
        let shared = crate::net::Shared::in_memory();
        let cx = super::super::timing_gate_tests::ctx(&shared, 9);
        let clean = |ip: &InsertionPoint, times: u32| {
            let key = super::frequent_key(&cx, ip);
            for _ in 0..times {
                super::record_full_audit(&cx, key.clone(), false);
            }
            super::is_frequent(&cx, ip, &key)
        };
        let id = InsertionPoint::new(IpKind::Query, "id", "1");
        assert!(!clean(&id, super::FREQUENT_AFTER));
        assert!(clean(
            &id,
            super::FREQUENT_PARAM_AFTER - super::FREQUENT_AFTER
        ));
        let agent = InsertionPoint::new(IpKind::Header, "User-Agent", "x");
        assert!(clean(&agent, super::FREQUENT_AFTER));
    }

    /// An issue on one page does not keep the point from becoming frequent
    /// on the others; a point that raises one each time never does.
    #[test]
    fn an_issue_on_one_page_does_not_stop_the_shortcut() {
        use webprobe_support::insertion::{InsertionPoint, IpKind};
        let shared = crate::net::Shared::in_memory();
        let cx = super::super::timing_gate_tests::ctx(&shared, 9);
        let after = |name: &str, raised: &[bool]| {
            let ip = InsertionPoint::new(IpKind::Header, name, "x");
            let key = super::frequent_key(&cx, &ip);
            for issue in raised {
                super::record_full_audit(&cx, key.clone(), *issue);
            }
            super::is_frequent(&cx, &ip, &key)
        };
        assert!(after("User-Agent", &[false, true, false, false]));
        assert!(!after("Referer", &[true; 6]));
        assert!(!after("Origin", &[false, true, false]));
    }

    /// #2183: an answer of the same length can still be another answer. A
    /// page that encrypts its input is processed; one that ignores it, or
    /// that shows something new each time, is not.
    #[test]
    fn a_changed_body_of_the_same_length_shows_processing() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let hits = AtomicU64::new(0);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, _| {
            let body = if path.starts_with("/sealed") {
                let sum = path.bytes().fold(7u64, |a, b| {
                    a.wrapping_mul(1_000_003).wrapping_add(u64::from(b))
                });
                format!("sealed: {sum:016x}")
            } else if path.starts_with("/clock") {
                format!("now: {:016}", hits.fetch_add(1, Ordering::SeqCst))
            } else {
                "nothing to see here".to_string()
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let processed = |path: &str| {
            let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
            cx.req = format!("GET {path}?data=hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            let resp = cx.send(cx.req.as_bytes());
            assert!(resp.is_some(), "{path}");
            cx.baseline = std::sync::Arc::new(crate::scan::Baseline {
                resp,
                raw: Vec::new(),
                body: String::new(),
                elapsed_ms: 0,
            });
            let points = crate::scan::insertion::insertion_points(&cx.req);
            let point = points.iter().find(|p| p.name == "data").unwrap();
            super::quick_scan_shows_processing(&cx, 0, point)
        };
        assert!(processed("/sealed"));
        assert!(!processed("/clock"), "it changes by itself");
        assert!(!processed("/still"));
    }

    /// RV-21: some point checks build their issues without a point name; an
    /// issue reported while a point is audited gets that point's name, so
    /// the audit counts as raised. Outside a point audit nothing is added.
    #[test]
    fn an_issue_reported_during_a_point_audit_names_the_point() {
        let shared = crate::net::Shared::in_memory();
        let cx = super::super::timing_gate_tests::ctx(&shared, 9);
        let mk = || ScanIssue {
            name: "Input returned in response (reflected)".into(),
            host: "127.0.0.1".into(),
            path: "/".into(),
            ..Default::default()
        };
        cx.report(vec![mk()]);
        let point_cx = super::super::ScanCtx {
            point: "q parameter".into(),
            ..cx.clone()
        };
        point_cx.report(vec![mk()]);
        let mut named = mk();
        named.insertion_point = "gRPC field a".into();
        point_cx.report(vec![named]);
        cx.report(vec![mk()]);
        let issues = shared.issues.lock();
        let points: Vec<&str> = issues.iter().map(|i| i.insertion_point.as_str()).collect();
        assert_eq!(points, ["", "q parameter", "gRPC field a", ""]);
        assert!(raised_at_point(
            &issues,
            1,
            "127.0.0.1",
            "/?q=1",
            "q parameter"
        ));
        assert!(!raised_at_point(
            &issues,
            3,
            "127.0.0.1",
            "/",
            "q parameter"
        ));
    }
}
