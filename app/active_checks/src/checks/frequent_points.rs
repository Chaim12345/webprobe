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
//!
//! A folder or a file name of the URL path is special (#2194): any other
//! name is "not found", so an answer that differs from the base response
//! says nothing. Its lightweight audit is compared with the answer to a
//! harmless made-up name in the same place. When that answer is also the one
//! for an address that cannot exist, the server only looks the name up, and
//! the names in one folder count as one point.

use super::*;

/// Full audits without an issue before a point counts as frequent.
pub const FREQUENT_AFTER: u32 = 3;

/// The same for the value of a query or body parameter. A header or a cookie
/// goes with every request and means the same on each page; `id=1` belongs
/// to the page it is on, and three pages that ignore it say little about the
/// fourth (#2183).
pub const FREQUENT_PARAM_AFTER: u32 = 20;

/// The same for the names in one folder that only find a page. One full
/// audit covers what serves the folder (a file server with a path traversal,
/// say).
const FREQUENT_NAME_AFTER: u32 = 1;

/// The checks a path point must have before the server is asked for a
/// made-up name: a few checks cost no more than the question.
const WORTH_ASKING: usize = 4;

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
        | IpKind::Base64 { .. }
        | IpKind::Extension(_) => FREQUENT_PARAM_AFTER,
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

/// What the server says to a made-up name in the place of a path point.
pub struct MadeUpName {
    req: String,
    resp: Vec<u8>,
    marker: String,
    /// The same as for an address that cannot exist: the server only looks
    /// the name up.
    only_looked_up: bool,
}

impl MadeUpName {
    /// Ask for one, when `ip` is a folder or the file name of the path.
    pub fn ask(cx: &ScanCtx, idx: usize, ip: &InsertionPoint) -> Option<Self> {
        if ip.parent.is_some()
            || !matches!(ip.kind, IpKind::PathFolder(_) | IpKind::PathFilename(_))
        {
            return None;
        }
        let marker = format!("wbfn{idx:03}z");
        let req = inject_written(&cx.req, ip, &format!("{}{marker}", ip.raw_value()));
        let resp = cx.send(req.as_bytes()).filter(|r| !r.is_empty())?;
        let only_looked_up = !names_a_record(&ip.value)
            && no_such_address(cx).is_some_and(|nowhere| nowhere == without_path(&req, &resp));
        Some(MadeUpName {
            req,
            resp,
            marker,
            only_looked_up,
        })
    }
}

/// A number, a hash or a code made mostly of digits (`/orders/17`): the
/// server may look it up in a database, and say "not found" as it does for
/// a page.
fn names_a_record(name: &str) -> bool {
    let digits = name.bytes().filter(u8::is_ascii_digit).count();
    let hex = name.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    digits > 0 && (hex || digits * 2 > name.len())
}

/// The status and the body of an answer, without the path that was asked
/// for: error pages like to repeat it.
fn without_path(req: &str, resp: &[u8]) -> (String, Vec<u8>) {
    let target = util::parse_http(req.as_bytes()).path;
    let path = target.split('?').next().unwrap_or_default().as_bytes();
    let parts = util::parse_http(resp);
    let mut body = &resp[parts.head_len.min(resp.len())..];
    let mut out = Vec::with_capacity(body.len());
    while let Some(at) = (path.len() > 1)
        .then(|| webprobe_support::util::find_sub(body, path))
        .flatten()
    {
        out.extend_from_slice(&body[..at]);
        body = &body[at + path.len()..];
    }
    out.extend_from_slice(body);
    (parts.status, out)
}

/// What the host says to the item's method and an address that cannot
/// exist, asked for once.
fn no_such_address(cx: &ScanCtx) -> Option<(String, Vec<u8>)> {
    let key = format!("{}:{}|{}", cx.host, cx.port, cx.parts.method);
    let dedup = cx.state();
    if let Some(known) = dedup.missing_pages.lock().get(&key) {
        return Some(known.clone());
    }
    let query = (cx.parts.path.split_once('?')).map_or(String::new(), |(_, q)| format!("?{q}"));
    let req = rebuild_with_path(&cx.req, &format!("/wbfqnone/wbfqnone{query}"));
    let resp = cx.send(req.as_bytes()).filter(|r| !r.is_empty())?;
    let answer = without_path(&req, &resp);
    dedup.missing_pages.lock().insert(key, answer.clone());
    Some(answer)
}

/// A point as the shortcut for frequent points sees it.
pub struct FrequentPoint {
    key: String,
    after: u32,
    made_up: Option<MadeUpName>,
}

impl FrequentPoint {
    /// `checks`: how many checks a full audit of the point runs.
    pub fn of(cx: &ScanCtx, idx: usize, ip: &InsertionPoint, checks: usize) -> Self {
        let made_up = (checks >= WORTH_ASKING)
            .then(|| MadeUpName::ask(cx, idx, ip))
            .flatten();
        let only_looked_up = made_up.as_ref().is_some_and(|m| m.only_looked_up);
        let (key, after) = match ip.kind {
            IpKind::PathFolder(at) | IpKind::PathFilename(at) if only_looked_up => {
                let path = cx.parts.path.split('?').next().unwrap_or_default();
                let folder: Vec<_> = path.trim_start_matches('/').split('/').take(at).collect();
                let kind = ip.kind.point_type();
                let key = format!(
                    "{}|{}:{}|{kind:?} in /{}",
                    cx.shared.scan.current_task(),
                    cx.host,
                    cx.port,
                    folder.join("/")
                );
                (key, FREQUENT_NAME_AFTER)
            }
            _ => (frequent_key(cx, ip), frequent_after(ip)),
        };
        FrequentPoint {
            key,
            after,
            made_up,
        }
    }

    /// Whether the point is frequent and gets the lightweight audit.
    pub fn is_frequent(&self, cx: &ScanCtx) -> bool {
        cx.state()
            .frequent_points
            .lock()
            .get(&self.key)
            .is_some_and(|clean| *clean >= self.after)
    }

    /// The lightweight audit: true when the response shows the value is
    /// processed server-side, and the point needs its full audit.
    pub fn is_processed(&self, cx: &ScanCtx, idx: usize, ip: &InsertionPoint) -> bool {
        quick_scan_shows_processing(cx, idx, ip, self.made_up.as_ref())
    }

    /// See [`record_full_audit`].
    pub fn audited(self, cx: &ScanCtx, raised: bool) {
        record_full_audit(cx, self.key, raised);
    }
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

/// The lightweight audit of [`FrequentPoint::is_processed`].
fn quick_scan_shows_processing(
    cx: &ScanCtx,
    idx: usize,
    ip: &InsertionPoint,
    made_up: Option<&MadeUpName>,
) -> bool {
    // What the answer is compared with, and the request that gives it.
    let (usual_req, usual) = match (made_up, cx.baseline.resp.as_deref()) {
        (Some(m), _) => (m.req.as_str(), m.resp.as_slice()),
        (None, Some(base)) => (cx.req.as_str(), base),
        (None, None) => return true,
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
    let (b, r) = (util::parse_http(usual), util::parse_http(&resp));
    if webprobe_support::util::find_sub(&resp, marker.as_bytes()).is_some() {
        // A "not found" page that repeats the address does so for every
        // address; the full audits of the folder have seen it.
        let every_address = made_up.is_some_and(|m| {
            m.only_looked_up
                && webprobe_support::util::find_sub(&m.resp, m.marker.as_bytes()).is_some()
        });
        return !every_address || b.status != r.status;
    }
    if b.status != r.status {
        return true;
    }
    let usual_body = &usual[b.head_len.min(usual.len())..];
    let body = &resp[r.head_len.min(resp.len())..];
    if body == usual_body {
        return false;
    }
    let (bl, rl) = (usual_body.len(), body.len());
    if bl.abs_diff(rl) > (bl / 10).max(64) {
        return true;
    }
    // Another body of about the same length: an encrypted or hashed value
    // looks like this (#2183), and so does a page with a clock on it.
    cx.send(usual_req.as_bytes()).is_some_and(|again| {
        let a = util::parse_http(&again);
        &again[a.head_len.min(again.len())..] == usual_body
    })
}

#[cfg(test)]
mod tests {
    use super::raised_at_point;

    fn is_frequent(
        cx: &super::ScanCtx,
        ip: &webprobe_support::insertion::InsertionPoint,
        key: &str,
    ) -> bool {
        let clean = cx.state().frequent_points.lock().get(key).copied();
        clean.is_some_and(|times| times >= super::frequent_after(ip))
    }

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
            is_frequent(&cx, ip, &key)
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
            is_frequent(&cx, &ip, &key)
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
            super::quick_scan_shows_processing(&cx, 0, point, None)
        };
        assert!(processed("/sealed"));
        assert!(!processed("/clock"), "it changes by itself");
        assert!(!processed("/still"));
    }

    /// #2194: any other name in a path is "not found". The names the server
    /// only looks up get one full audit a folder; a name that is read as data
    /// keeps its audits.
    #[test]
    fn names_that_only_find_a_page_are_audited_once_a_folder() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use webprobe_support::insertion::IpKind;
        let asked = std::sync::Arc::new(AtomicU64::new(0));
        let counted = asked.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, _| {
            counted.fetch_add(1, Ordering::SeqCst);
            let (status, body) = if ["/shop/cart", "/shop/help", "/about"].contains(&path) {
                ("200 OK", "a page".to_string())
            } else if path.starts_with("/user/") {
                if path.contains('\'') || path.contains("%27") {
                    ("500 Internal Server Error", "database error".to_string())
                } else {
                    ("404 Not Found", "no such user".to_string())
                }
            } else {
                ("404 Not Found", format!("Cannot find {path}"))
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        // Whether the file name of `path` gets the light audit only; a full
        // one is recorded as clean.
        let light = |path: &str| {
            let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
            cx.req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            cx.parts = webprobe_support::util::parse_http(cx.req.as_bytes());
            let points = crate::scan::insertion::insertion_points(&cx.req);
            let point = (points.iter())
                .find(|p| matches!(p.kind, IpKind::PathFilename(_)))
                .unwrap();
            let seen = super::FrequentPoint::of(&cx, 0, point, super::WORTH_ASKING);
            let light = seen.is_frequent(&cx) && !seen.is_processed(&cx, 0, point);
            if !light {
                seen.audited(&cx, false);
            }
            light
        };
        assert!(!light("/shop/cart"));
        assert!(light("/shop/help"), "the folder has had its full audit");
        assert!(!light("/about"), "another folder");
        for _ in 0..5 {
            assert!(!light("/user/alice"), "a quote upsets the database");
        }
        for _ in 0..super::FREQUENT_AFTER {
            assert!(!light("/shop/17"), "it may be a record");
        }
        // Two requests a point and one for the address that cannot exist.
        asked.store(0, Ordering::SeqCst);
        assert!(light("/shop/help"));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_name_of_mostly_digits_is_taken_for_a_record() {
        for record in [
            "17",
            "2024-12-26",
            "INV-2024-17",
            "9f3c2a",
            "a1b2c3d4-0000-4a5b",
        ] {
            assert!(super::names_a_record(record), "{record}");
        }
        for name in [
            "v1",
            "cafe",
            "jquery-3.7.1.js",
            "s3-nokey",
            "index.html",
            "",
        ] {
            assert!(!super::names_a_record(name), "{name}");
        }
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
