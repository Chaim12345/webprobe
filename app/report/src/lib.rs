//! webprobe-report: scan/history report generation (Stage A, issue #37).

#[cfg(feature = "agent")]
pub mod agent_tools;
pub mod cvss;
pub mod diff;
pub mod junit;
pub mod report;
pub mod sarif;

use report::{ReportIssue, ReportOptions};
use std::io;
use std::path::Path;

/// Write the report in the chosen format to `to` and return its size.
pub fn write_to(
    issues: &[ReportIssue],
    o: &ReportOptions,
    now_secs: u64,
    to: &mut dyn io::Write,
) -> io::Result<u64> {
    report::write_markup(issues, o, now_secs, to).unwrap_or_else(|| {
        let text = sarif::sarif_report(issues, o);
        to.write_all(text.as_bytes())?;
        to.flush()?;
        Ok(text.len() as u64)
    })
}

/// [`write_to`] a file, in place of the one of that name. It is written as it
/// is made, so a large report does not have to fit in memory.
pub fn write_file(
    issues: &[ReportIssue],
    o: &ReportOptions,
    now_secs: u64,
    path: impl AsRef<Path>,
) -> io::Result<u64> {
    write_to(issues, o, now_secs, &mut std::fs::File::create(path)?)
}
