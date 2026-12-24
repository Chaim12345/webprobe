//! Scan-vs-scan diff and the remediation status it assigns (roadmap F-24).
//!
//! Issues carry identity already: the engine's passive merge key (name,
//! host, path, pervasive identifier), and for an active finding the place it
//! was found at, its insertion point and port. An older project may not say
//! where; there the number of findings with one key is compared, so an extra
//! one never passes as known (#1814). An issue only in the new scan is New, one in both is Open
//! (the remediation status "still open"), and one only in the baseline is
//! Resolved, reported from the baseline's copy. The diff drives the
//! headless `--baseline` gate: with a baseline, `--fail-on` counts only
//! New issues, so CI fails on newly introduced risk, not known findings.

use std::collections::HashMap;

use webprobe_core::project::ProjectIssue;
use webprobe_core::scan::{ORIGIN_SCOPED, ScanIssue, passive_merge_key};
use webprobe_core::util::html_encode;

/// An issue's remediation status against a baseline scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Found now, not in the baseline.
    New,
    /// In the baseline and still found.
    Open,
    /// In the baseline, no longer found.
    Resolved,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::New => "New",
            Status::Open => "Still open",
            Status::Resolved => "Resolved",
        }
    }
}

/// The identity and render facts the diff needs from an issue, however it
/// is stored (a live `ScanIssue`, a project file's `ProjectIssue).
pub trait DiffIssue {
    fn sev(&self) -> &str;
    fn name(&self) -> &str;
    fn host(&self) -> &str;
    fn path(&self) -> &str;
    fn ident(&self) -> &str;
    fn false_positive(&self) -> bool;
    /// Where in the request an active check found it; empty for a passive
    /// issue and in projects written before it was kept.
    fn insertion_point(&self) -> &str;
    /// The port of the service it was found on, from the request that proved
    /// it: `Some(None)` when the request names none, None when unknown.
    fn port(&self) -> Option<Option<u16>>;
    /// The engine's merge key: name, host, path (left out for the
    /// origin-scoped types) and the pervasive identifier.
    fn merge_key(&self) -> String {
        let path = if ORIGIN_SCOPED.contains(&self.name()) {
            ""
        } else {
            self.path()
        };
        format!("{}|{}|{}|{}", self.name(), self.host(), path, self.ident())
    }
}

impl DiffIssue for ScanIssue {
    fn sev(&self) -> &str {
        &self.sev
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn host(&self) -> &str {
        &self.host
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn ident(&self) -> &str {
        &self.ident
    }
    fn false_positive(&self) -> bool {
        self.false_positive
    }
    fn insertion_point(&self) -> &str {
        &self.insertion_point
    }
    fn port(&self) -> Option<Option<u16>> {
        crate::report::evidence_port(self)
    }
    fn merge_key(&self) -> String {
        passive_merge_key(self)
    }
}

impl DiffIssue for ProjectIssue {
    fn sev(&self) -> &str {
        &self.severity
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn host(&self) -> &str {
        &self.host
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn ident(&self) -> &str {
        &self.ident
    }
    fn false_positive(&self) -> bool {
        self.false_positive
    }
    fn insertion_point(&self) -> &str {
        &self.insertion_point
    }
    fn port(&self) -> Option<Option<u16>> {
        let (request, _) = self.evidence.first()?.decode()?;
        crate::report::request_port(&request, &self.host)
    }
}

/// An issue as the diff reports it, owned so the baseline's copy outlives
/// the project file it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedIssue {
    pub sev: String,
    pub name: String,
    pub host: String,
    pub path: String,
    /// The insertion point; empty when there is none.
    pub point: String,
    pub false_positive: bool,
}

fn owned(i: &impl DiffIssue) -> OwnedIssue {
    OwnedIssue {
        sev: i.sev().to_string(),
        name: i.name().to_string(),
        host: i.host().to_string(),
        path: i.path().to_string(),
        point: i.insertion_point().to_string(),
        false_positive: i.false_positive(),
    }
}

/// The three sets a baseline comparison produces.
#[derive(Clone, Debug, Default)]
pub struct Diff {
    pub new_issues: Vec<OwnedIssue>,
    pub open: Vec<OwnedIssue>,
    pub resolved: Vec<OwnedIssue>,
}

impl Diff {
    /// New issues at or above a severity (an index into
    /// [`crate::report::SEVERITIES`], 0 = High): the set `--fail-on` gates
    /// on when a baseline is given. False positives never count.
    pub fn new_breaches(&self, fail_at_or_above: usize) -> usize {
        self.new_issues
            .iter()
            .filter(|i| {
                !i.false_positive && crate::report::severity_index(&i.sev) <= fail_at_or_above
            })
            .count()
    }
}

/// Where an active finding is. Two findings with one merge key are the same
/// one only when they are in the same place.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Place {
    point: String,
    port: Option<Option<u16>>,
}

impl Place {
    fn of(i: &impl DiffIssue) -> Self {
        let point = i.insertion_point().to_string();
        // Passive issues of one host merge whatever the port (the engine's
        // merge key), so which one they name is chance.
        let port = if point.is_empty() { None } else { i.port() };
        // The default port is the same port written out or left out.
        let port = port.map(|p| p.filter(|p| !matches!(p, 80 | 443)));
        Self { point, port }
    }

    /// Whether the two can be one place, taking what a side does not say as
    /// it comes.
    fn may_be(&self, other: &Self) -> bool {
        (self.point == other.point || self.point.is_empty() || other.point.is_empty())
            && (self.port == other.port || self.port.is_none() || other.port.is_none())
    }
}

/// Compare a baseline scan's issues with the current scan's, by merge key
/// and place.
pub fn diff<B: DiffIssue, C: DiffIssue>(baseline: &[B], current: &[C]) -> Diff {
    // Each baseline issue's place, and whether the current scan has it.
    let base: Vec<Place> = baseline.iter().map(Place::of).collect();
    let mut seen = vec![false; base.len()];
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (n, i) in baseline.iter().enumerate() {
        by_key.entry(i.merge_key()).or_default().push(n);
    }
    let keyed: Vec<(String, Place)> = current
        .iter()
        .map(|i| (i.merge_key(), Place::of(i)))
        .collect();
    // The same place first, so that it is not taken for another one below.
    let mut known: HashMap<&(String, Place), bool> = HashMap::new();
    for at in &keyed {
        for &n in by_key.get(&at.0).into_iter().flatten() {
            if base[n] == at.1 {
                seen[n] = true;
                known.insert(at, true);
            }
        }
    }
    let mut d = Diff::default();
    for (i, at) in current.iter().zip(&keyed) {
        // One that says less than the other stands for one finding only.
        let is_known = *known.entry(at).or_insert_with(|| {
            let same = by_key.get(&at.0).into_iter().flatten().copied();
            let one = same.filter(|&n| !seen[n]).find(|&n| base[n].may_be(&at.1));
            one.inspect(|&n| seen[n] = true).is_some()
        });
        if is_known {
            d.open.push(owned(i));
        } else {
            d.new_issues.push(owned(i));
        }
    }
    let gone = baseline.iter().zip(&seen).filter(|(_, seen)| !**seen);
    d.resolved.extend(gone.map(|(i, _)| owned(i)));
    d
}

fn row(i: &OwnedIssue) -> String {
    let point = if i.point.is_empty() {
        String::new()
    } else {
        format!(" [{}]", html_encode(&i.point))
    };
    format!(
        "<tr><td>{}</td><td>{}</td><td>{}{}{point}</td></tr>\n",
        html_encode(&i.sev),
        html_encode(&i.name),
        html_encode(&i.host),
        html_encode(&i.path)
    )
}

fn section(out: &mut String, status: Status, issues: &[OwnedIssue]) {
    out.push_str(&format!("<h2>{} ({})</h2>\n", status.label(), issues.len()));
    if issues.is_empty() {
        out.push_str("<p>None.</p>\n");
        return;
    }
    out.push_str("<table><tr><th>Severity</th><th>Issue</th><th>Location</th></tr>\n");
    for i in issues {
        out.push_str(&row(i));
    }
    out.push_str("</table>\n");
}

/// The diff as a standalone HTML document. Deterministic for a given diff:
/// golden-file tests pin the layout.
pub fn render_html(d: &Diff) -> String {
    let mut out = String::from(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>WebProbe scan diff</title></head><body>\n<h1>Scan diff</h1>\n",
    );
    out.push_str(&format!(
        "<p>{} new, {} still open, {} resolved.</p>\n",
        d.new_issues.len(),
        d.open.len(),
        d.resolved.len()
    ));
    section(&mut out, Status::New, &d.new_issues);
    section(&mut out, Status::Open, &d.open);
    section(&mut out, Status::Resolved, &d.resolved);
    out.push_str("</body></html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(name: &str, host: &str, path: &str, sev: &str) -> ScanIssue {
        ScanIssue {
            sev: sev.into(),
            name: name.into(),
            host: host.into(),
            path: path.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_diff_splits_new_open_and_resolved_by_merge_key() {
        let old = [
            issue("SQL injection", "http://a.test", "/login", "high"),
            issue("Frameable response", "http://a.test", "/", "info"),
        ];
        let new = [
            issue("Frameable response", "http://a.test", "/", "info"),
            issue("XSS (reflected)", "http://a.test", "/search?q=1", "high"),
        ];
        let d = diff(&old, &new);
        assert_eq!(d.new_issues.len(), 1);
        assert_eq!(d.new_issues[0].name, "XSS (reflected)");
        assert_eq!(d.open.len(), 1);
        assert_eq!(d.resolved.len(), 1);
        assert_eq!(d.resolved[0].name, "SQL injection");
    }

    #[test]
    fn new_breaches_counts_only_new_issues_at_or_above_the_severity() {
        let old = [issue("SQL injection", "http://a.test", "/login", "high")];
        let new = [
            issue("SQL injection", "http://a.test", "/login", "high"),
            issue("XSS (reflected)", "http://a.test", "/search?q=1", "high"),
            issue("Frameable response", "http://a.test", "/", "info"),
        ];
        let d = diff(&old, &new);
        assert_eq!(d.new_breaches(0), 1, "only the new High");
        assert_eq!(d.new_breaches(3), 2, "the new High and the new Information");
    }

    #[test]
    fn an_origin_scoped_issue_matches_without_its_path() {
        let old = [issue(
            "Source code disclosure",
            "http://a.test",
            "/a",
            "medium",
        )];
        let new = [issue(
            "Source code disclosure",
            "http://a.test",
            "/b",
            "medium",
        )];
        let d = diff(&old, &new);
        assert_eq!(d.open.len(), 1, "origin-scoped types ignore the path");
        assert!(d.new_issues.is_empty() && d.resolved.is_empty());
    }

    #[test]
    fn a_stored_project_issue_matches_a_live_scan_issue() {
        // The --baseline case: the baseline read from a project file, the
        // current scan live - one merge key across both types.
        let stored = ProjectIssue {
            id: 7,
            severity: "high".into(),
            name: "SQL injection".into(),
            host: "http://a.test".into(),
            path: "/login".into(),
            detail: String::new(),
            false_positive: false,
            confidence: "Certain".into(),
            timestamp: 0,
            type_id: 0x2000,
            evidence: Vec::new(),
            ident: String::new(),
            insertion_point: String::new(),
        };
        let live = [issue("SQL injection", "http://a.test", "/login", "high")];
        let d = diff(&[stored], &live);
        assert_eq!(d.open.len(), 1);
        assert!(d.new_issues.is_empty() && d.resolved.is_empty());
    }

    fn sqli(point: &str, port: u16) -> ScanIssue {
        let request = format!("GET /q HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n");
        ScanIssue {
            insertion_point: point.into(),
            evidence: vec![webprobe_core::scan::ScanEvidence::new(
                request.as_bytes(),
                None,
            )],
            ..issue("SQL injection", "a.test", "/q", "high")
        }
    }

    fn counts(d: &Diff) -> (usize, usize, usize) {
        (d.new_issues.len(), d.open.len(), d.resolved.len())
    }

    /// #1814: a second vulnerable parameter of a known page is a new issue,
    /// and one parameter fixed of two is resolved.
    #[test]
    fn findings_of_one_page_are_told_apart_by_their_place() {
        let (a, b) = (sqli("a parameter", 80), sqli("b parameter", 80));
        let d = diff(std::slice::from_ref(&a), &[a.clone(), b.clone()]);
        assert_eq!(counts(&d), (1, 1, 0));
        assert_eq!(d.new_issues[0].point, "b parameter");
        assert_eq!(d.new_breaches(0), 1);
        assert!(render_html(&d).contains("a.test/q [b parameter]"));
        let d = diff(&[a.clone(), b.clone()], std::slice::from_ref(&b));
        assert_eq!(counts(&d), (0, 1, 1));
        assert_eq!(d.resolved[0].point, "a parameter");
        // The same page of another service on that host.
        let other = sqli("a parameter", 8443);
        assert_eq!(
            counts(&diff(std::slice::from_ref(&a), &[a.clone(), other])),
            (1, 1, 0)
        );
        // Reported twice in one run: still the one that is known.
        assert_eq!(
            counts(&diff(std::slice::from_ref(&a), &[a.clone(), a.clone()])),
            (0, 2, 0)
        );
    }

    /// A baseline that does not say where: each of its findings stands for
    /// one, so an extra one is new.
    #[test]
    fn a_baseline_without_places_is_compared_by_count() {
        let old = issue("SQL injection", "a.test", "/q", "high");
        let (a, b) = (sqli("a parameter", 80), sqli("b parameter", 80));
        let both = [a.clone(), b.clone()];
        assert_eq!(counts(&diff(std::slice::from_ref(&old), &both)), (1, 1, 0));
        assert_eq!(counts(&diff(&[old.clone(), old.clone()], &both)), (0, 2, 0));
        assert_eq!(counts(&diff(&[old.clone(), old.clone()], &[a])), (0, 1, 1));
        assert_eq!(counts(&diff(&both, &[old])), (0, 1, 1));
    }

    #[test]
    fn the_html_report_matches_the_golden_file() {
        let old = [
            issue("SQL injection", "http://a.test", "/login", "high"),
            issue(
                "TLS <configuration> & \"quotes\"",
                "https://b.test",
                "/",
                "medium",
            ),
        ];
        let new = [issue(
            "TLS <configuration> & \"quotes\"",
            "https://b.test",
            "/",
            "medium",
        )];
        let html = render_html(&diff(&old, &new));
        assert!(html.contains("SQL injection"));
        assert!(!html.contains("<configuration>"), "markup escaped: {html}");
        // Golden update: GOLDEN_UPDATE=1 cargo test rewrites the file when
        // the layout intentionally changes.
        if std::env::var_os("GOLDEN_UPDATE").is_some() {
            std::fs::write(
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden_diff.html"),
                &html,
            )
            .unwrap();
            return;
        }
        let golden = include_str!("../tests/golden_diff.html");
        assert_eq!(html, golden, "golden file tests/golden_diff.html changed");
    }
}
