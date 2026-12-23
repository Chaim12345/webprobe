//! webprobe-report: scan/history report generation (Stage A, issue #37).

#[cfg(feature = "agent")]
pub mod agent_tools;
pub mod cvss;
pub mod diff;
mod issue_texts;
pub mod junit;
pub mod report;
pub mod sarif;

use report::{ReportIssue, ReportOptions};

/// Generate the report in the chosen format.
pub fn render(issues: &[ReportIssue], o: &ReportOptions, now_secs: u64) -> String {
    report::render_markup(issues, o, now_secs).unwrap_or_else(|| sarif::sarif_report(issues, o))
}
