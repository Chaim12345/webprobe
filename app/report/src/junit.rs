//! JUnit XML export of scan issues, for CI test-report dashboards (roadmap
//! F-20). JUnit has no severity concept, so the caller passes the failure
//! threshold as an index into [`SEVERITIES`]: an issue at or above the
//! threshold is a failing test case, anything milder is a passing one, and
//! an issue the user classified as a false positive is skipped. One test
//! case per issue, one suite per report.

use crate::report::{ReportIssue, SEVERITIES};

/// XML text with the five predefined entities escaped.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The report as JUnit XML. `fail_at_or_above` is an index into
/// [`SEVERITIES`] (0 = High): issues with a severity index at or below it
/// fail their test case.
pub fn junit_report(issues: &[ReportIssue], fail_at_or_above: usize) -> String {
    let failures = issues
        .iter()
        .filter(|i| !i.false_positive && i.severity.min(3) <= fail_at_or_above)
        .count();
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n");
    out.push_str(&format!(
        "  <testsuite name=\"webprobe-scan\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">\n",
        issues.len(),
        failures,
        issues.iter().filter(|i| i.false_positive).count()
    ));
    for i in issues {
        let case = format!("{}: {}", i.severity_label(), i.url());
        out.push_str(&format!(
            "    <testcase classname=\"{}\" name=\"{}\">\n",
            esc(&i.name),
            esc(&case)
        ));
        if i.false_positive {
            out.push_str("      <skipped message=\"classified as a false positive\"/>\n");
        } else if i.severity.min(3) <= fail_at_or_above {
            let message = format!(
                "{} ({}, {})",
                i.name,
                SEVERITIES[i.severity.min(3)],
                i.confidence_label()
            );
            out.push_str(&format!("      <failure message=\"{}\">", esc(&message)));
            if let Some(detail) = &i.detail {
                out.push_str(&esc(detail));
            }
            out.push_str("</failure>\n");
        }
        out.push_str("    </testcase>\n");
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(severity: usize, false_positive: bool) -> ReportIssue {
        ReportIssue {
            serial: 1,
            type_index: 0x8000,
            name: "SQL <injection> & \"friends\"".into(),
            origin: "http://app.test".into(),
            ip: String::new(),
            path: "/login?u=1".into(),
            location: String::new(),
            severity,
            confidence: 0,
            false_positive,
            background: None,
            remediation: None,
            references: None,
            classifications: None,
            detail: Some("detail with <angle> & amp".into()),
            remediation_detail: None,
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_severity_at_the_threshold_fails_and_a_milder_one_passes() {
        let xml = junit_report(&[issue(1, false), issue(2, false)], 1);
        assert!(xml.contains("tests=\"2\" failures=\"1\""), "{xml}");
        // The Medium issue fails, the Low one does not.
        assert_eq!(xml.matches("<failure ").count(), 1, "{xml}");
        assert!(xml.contains("Medium, Certain"), "{xml}");
    }

    #[test]
    fn a_false_positive_is_skipped_never_failed() {
        let xml = junit_report(&[issue(0, true)], 3);
        assert!(xml.contains("failures=\"0\" skipped=\"1\""), "{xml}");
        assert!(xml.contains("<skipped message="), "{xml}");
        assert!(!xml.contains("<failure"), "{xml}");
    }

    #[test]
    fn markup_in_names_and_details_is_escaped() {
        let xml = junit_report(&[issue(0, false)], 0);
        assert!(!xml.contains("<injection>"), "{xml}");
        assert!(
            xml.contains("SQL &lt;injection&gt; &amp; &quot;friends&quot;"),
            "{xml}"
        );
        assert!(xml.contains("detail with &lt;angle&gt; &amp; amp"), "{xml}");
    }

    #[test]
    fn an_empty_scan_is_an_empty_passing_suite() {
        let xml = junit_report(&[], 0);
        assert!(
            xml.contains("tests=\"0\" failures=\"0\" skipped=\"0\""),
            "{xml}"
        );
    }
}
