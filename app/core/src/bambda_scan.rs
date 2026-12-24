//! S-03: a Bambda as a passive scan check.
//!
//! The script sees one exchange (`requestResponse`, `utilities`) and returns
//! an `AuditResult`. Every issue in it is reported as Burp's type
//! "Bambda generated issue" (0x09008000) against that exchange, with the
//! script's own issue name at the top of the detail.
use crate::bambda::{CheckIssue, Error, Kind, Outcome, Program};
use crate::net::HistEntry;
use std::sync::atomic::Ordering;
use std::time::Duration;
use webprobe_support::issues::{ScanEvidence, ScanIssue};

/// Burp's name for an issue a Bambda scan check raises.
pub const ISSUE_NAME: &str = webprobe_support::issues::BAMBDA_ISSUE_NAME;

/// What one run over a set of exchanges produced.
#[derive(Default)]
pub struct Report {
    pub issues: Vec<ScanIssue>,
    /// Exchanges the script was given.
    pub rows: usize,
    /// Exchanges whose script threw or returned something other than an
    /// `AuditResult`.
    pub row_errors: usize,
    /// Exchanges too large for a script, never shown to it.
    pub skipped: usize,
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// One raised issue as a scanner issue on the exchange it was raised for.
pub fn issue(entry: &HistEntry, found: &CheckIssue) -> ScanIssue {
    let sev = match found.severity.as_str() {
        "HIGH" => "high",
        "MEDIUM" => "medium",
        "LOW" => "low",
        _ => "info",
    };
    let mut detail = format!("<p><b>{}</b></p>", escape(&found.name));
    if !found.detail.is_empty() {
        // The script's own words are untrusted: only plain formatting survives
        // (#959, #980).
        detail.push_str(&format!(
            "<p>{}</p>",
            webprobe_support::util::sanitize_issue_html(&found.detail)
        ));
    }
    if !found.remediation.is_empty() {
        detail.push_str(&format!(
            "<p>Remediation: {}</p>",
            webprobe_support::util::sanitize_issue_html(&found.remediation)
        ));
    }
    let mut out =
        crate::scan::mk(sev, ISSUE_NAME, entry, detail).with_evidence(vec![ScanEvidence::new(
            &entry.req_raw,
            entry.resp_raw.as_deref(),
        )]);
    out.confidence = match found.confidence.as_str() {
        "CERTAIN" => "Certain",
        "TENTATIVE" => "Tentative",
        _ => "Firm",
    }
    .into();
    // Two checks, or two findings of one check, on the same location stay
    // separate issues: the script's name is part of the merge key.
    out.ident = found.name.clone();
    out
}

/// Run a compiled passive check over `entries`, each taken when the one
/// before it is done. The deadline is per exchange. A failed run gives no
/// issues; a failed row is counted.
pub fn run_passive<Entry: std::borrow::Borrow<HistEntry>>(
    program: &Program,
    entries: impl IntoIterator<Item = Entry>,
    deadline: Duration,
) -> Result<Report, Error> {
    let mut report = Report::default();
    // The entry whose row the program has.
    let current = std::cell::RefCell::new(None);
    let rows = entries.into_iter().map(|entry| {
        let row = crate::bambda_rows::history_row(entry.borrow());
        current.replace(Some(entry));
        row
    });
    let skipped = program.each(rows, deadline, |row| {
        let mut outcome = Outcome::default();
        outcome.add(Kind::PassiveCheck, row);
        report.rows += 1;
        report.row_errors += outcome.row_errors;
        let entry = current.borrow();
        let Some(entry) = entry.as_ref() else {
            return;
        };
        for (_, found) in &outcome.issues {
            let issues = found.iter().map(|f| issue(entry.borrow(), f));
            report.issues.extend(issues);
        }
    })?;
    report.skipped = skipped.len();
    Ok(report)
}

/// S-03: run every enabled saved passive check over `entries` and report
/// what they raise. Returns the number of issues raised. A check that does
/// not compile or fails is reported in the event log and skipped; with no
/// enabled check nothing is started (no JVM).
pub fn run_enabled(shared: &crate::net::Shared, entries: &[HistEntry]) -> usize {
    let checks = crate::bambda_library::Store::default_store().enabled_passive_checks();
    if checks.is_empty() || entries.is_empty() {
        return 0;
    }
    // A scan's end does not wait for the user to answer.
    let tools = crate::jdk::java_or_ask()
        .map_err(|e| e.to_string())
        .and_then(|java| {
            let api = crate::maven::montoya_jar_fetching().map_err(|e| e.to_string())?;
            Ok((java, api))
        });
    let (java, api) = match tools {
        Ok(tools) => tools,
        Err(e) => {
            shared.log(&format!(
                "Enabled Bambda scan checks were skipped: they need a JDK 17+ and the Montoya API jar ({e})"
            ));
            return 0;
        }
    };
    let mut raised = 0;
    for check in checks {
        // A scan stopped while a (slow) compile runs publishes nothing
        // further: the compile is cancellable via the scan's stop flag,
        // and results are discarded if the stop landed meanwhile.
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let program = match Program::compile_cancellable(
            &java,
            &api,
            Kind::PassiveCheck,
            &check.source,
            Duration::from_secs(60),
            shared.scan.run().stop.flag(),
        ) {
            Ok(program) => program,
            Err(Error::Cancelled) => break,
            Err(e) => {
                shared.log(&format!(
                    "Bambda scan check \"{}\" did not compile: {e}",
                    check.name
                ));
                continue;
            }
        };
        match run_passive(&program, entries, Duration::from_secs(10)) {
            Ok(report) => {
                if shared.scan.run().stop.load(Ordering::SeqCst) {
                    break;
                }
                if report.row_errors > 0 {
                    shared.log(&format!(
                        "Bambda scan check \"{}\": {} exchange(s) threw or returned no AuditResult",
                        check.name, report.row_errors
                    ));
                }
                raised += report.issues.len();
                crate::scan::add_passive_issues(shared, report.issues);
            }
            Err(e) => shared.log(&format!("Bambda scan check \"{}\" failed: {e}", check.name)),
        }
    }
    raised
}

/// Make [`run_enabled`] the scan engine's post-scan step (start-up).
pub fn register_post_scan() {
    crate::scan::register_post_scan(|shared, items| {
        run_enabled(shared, items);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bambda::RowResult;

    fn row(id: u64, json: &str) -> RowResult {
        serde_json::from_str(&format!("{{\"id\":{id},{json}}}")).unwrap()
    }

    #[test]
    fn audit_results_become_issues_and_bad_shapes_are_row_errors() {
        let rows = vec![
            row(
                1,
                r#""value":{"issues":[{"name":"Debug header","detail":"d","severity":"MEDIUM","confidence":"CERTAIN"}]}"#,
            ),
            row(2, r#""value":null"#),
            row(3, r#""value":{"issues":[]}"#),
            row(4, r#""value":true"#),
            row(5, r#""error":"NullPointerException: x""#),
        ];
        let out = Outcome::interpret(Kind::PassiveCheck, rows, vec![9]);
        assert_eq!(out.issues.len(), 1);
        assert_eq!(out.issues[0].0, 1);
        assert_eq!(out.row_errors, 2);
        assert_eq!(out.skipped, [9]);
        let entry = HistEntry {
            id: 1,
            host: "h.test".into(),
            path: "/p".into(),
            ..Default::default()
        };
        let got = issue(&entry, &out.issues[0].1[0]);
        assert_eq!(got.name, ISSUE_NAME);
        assert_eq!(got.sev, "medium");
        assert_eq!(got.confidence, "Certain");
        assert_eq!(got.ident, "Debug header");
        assert!(got.detail.starts_with("<p><b>Debug header</b></p>"));
        assert_eq!(crate::scan::issue_type_id(&got.name), 0x0900_8000);
    }

    /// #959, #980: a Bambda check is user code, so its detail and remediation
    /// are untrusted like an extension's: markup other than plain formatting
    /// comes out encoded, in both fields.
    #[test]
    fn a_scripts_markup_in_detail_and_remediation_is_encoded() {
        let rows = vec![row(
            1,
            r#""value":{"issues":[{"name":"x","detail":"<b>ok</b><script>alert(1)</script>","remediation":"<img src=x onerror=alert(2)>fix","severity":"LOW","confidence":"FIRM"}]}"#,
        )];
        let out = Outcome::interpret(Kind::PassiveCheck, rows, Vec::new());
        let entry = HistEntry {
            id: 1,
            host: "h.test".into(),
            path: "/p".into(),
            ..Default::default()
        };
        let got = issue(&entry, &out.issues[0].1[0]);
        assert!(got.detail.contains("<b>ok</b>"), "{}", got.detail);
        for raw in ["<script", "<img", "onerror=alert(2)>"] {
            assert!(!got.detail.contains(raw), "{raw} survived: {}", got.detail);
        }
        assert!(got.detail.contains("&lt;script&gt;"), "{}", got.detail);
        assert!(got.detail.contains("&lt;img"), "{}", got.detail);
    }
}
