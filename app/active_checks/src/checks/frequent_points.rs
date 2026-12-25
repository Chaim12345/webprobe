//! `scanner.frequently_occurring_insertion_points` ("Handling frequent
//! insertion points"): an insertion point that keeps coming back with the
//! same value, and has raised no issue, gets a lightweight audit. When that
//! shows server-side processing, the point gets its full audit after all.
//!
//! Burp does not publish how many times a point must occur, nor what its
//! lightweight audit sends. WebProbe's choices: a point is frequent after
//! [`FREQUENT_AFTER`] full audits in the same task that raised no issue,
//! and the lightweight audit is one request with a marker appended to the
//! value. Its response shows processing when the marker comes back, or the
//! status or body length moves away from the base response.

use super::*;

/// Full audits without an issue before a point counts as frequent.
pub const FREQUENT_AFTER: u32 = 3;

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
pub fn is_frequent(cx: &ScanCtx, key: &str) -> bool {
    cx.state()
        .frequent_points
        .lock()
        .get(key)
        .is_some_and(|(clean, issue)| !issue && *clean >= FREQUENT_AFTER)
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

/// A full audit of the point finished; `raised` when it reported an issue.
pub fn record_full_audit(cx: &ScanCtx, key: String, raised: bool) {
    let dedup = cx.state();
    let mut seen = dedup.frequent_points.lock();
    let slot = seen.entry(key).or_insert((0, false));
    if raised {
        slot.1 = true;
    } else {
        slot.0 = slot.0.saturating_add(1);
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
    let req = inject_written(&cx.req, ip, &format!("{}{marker}'\"<", ip.raw_value()));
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
    let (bl, rl) = (
        base.len().saturating_sub(b.head_len),
        resp.len().saturating_sub(r.head_len),
    );
    bl.abs_diff(rl) > (bl / 10).max(64)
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
