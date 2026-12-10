//! Scan-vs-scan diff and the remediation status it assigns (roadmap F-24).
//!
//! Issues carry identity already - the engine's passive merge key (name,
//! host, path, pervasive identifier) - so two scans compare as sets of
//! those keys. An issue only in the new scan is New, one in both is Open
//! (the remediation status "still open"), and one only in the baseline is
//! Resolved, reported from the baseline's copy. The diff drives the
//! headless `--baseline` gate: with a baseline, `--fail-on` counts only
//! New issues, so CI fails on newly introduced risk, not known findings.

use std::collections::HashSet;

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
}

/// An issue as the diff reports it, owned so the baseline's copy outlives
/// the project file it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedIssue {
    pub sev: String,
    pub name: String,
    pub host: String,
    pub path: String,
    pub false_positive: bool,
}

fn owned(i: &impl DiffIssue) -> OwnedIssue {
    OwnedIssue {
        sev: i.sev().to_string(),
        name: i.name().to_string(),
        host: i.host().to_string(),
        path: i.path().to_string(),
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

/// Compare a baseline scan's issues with the current scan's, by merge key.
pub fn diff<B: DiffIssue, C: DiffIssue>(baseline: &[B], current: &[C]) -> Diff {
    let base_keys: HashSet<String> = baseline.iter().map(|i| i.merge_key()).collect();
    let current_keys: HashSet<String> = current.iter().map(|i| i.merge_key()).collect();
    let mut d = Diff::default();
    for i in current {
        if base_keys.contains(&i.merge_key()) {
            d.open.push(owned(i));
        } else {
            d.new_issues.push(owned(i));
        }
    }
    for i in baseline {
        if !current_keys.contains(&i.merge_key()) {
            d.resolved.push(owned(i));
        }
    }
    d
}

fn row(i: &OwnedIssue) -> String {
    format!(
        "<tr><td>{}</td><td>{}</td><td>{}{}</td></tr>\n",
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
