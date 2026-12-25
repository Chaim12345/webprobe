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

/// Hide what the project's sensitive data rules find, in everything of
/// `issues` that a report prints: the texts, the place, and the requests
/// and responses. Returns how many of those were changed. Rules with
/// "mask in reports" off, and rules that are off, hide nothing.
pub fn mask_sensitive(shared: &webprobe_core::net::Shared, issues: &mut [ReportIssue]) -> usize {
    let Some(masker) = webprobe_core::sensitive::Masker::of(shared) else {
        return 0;
    };
    let mut changed = 0;
    let mut text = |field: &mut String| {
        if let Some(masked) = masker.mask_text(field) {
            *field = masked;
            changed += 1;
        }
    };
    for issue in issues.iter_mut() {
        text(&mut issue.path);
        text(&mut issue.location);
        for field in [&mut issue.detail, &mut issue.remediation_detail]
            .into_iter()
            .flatten()
        {
            text(field);
        }
    }
    for evidence in issues.iter_mut().flat_map(|i| i.evidence.iter_mut()) {
        if let Some(masked) = masker.mask_message(&evidence.request) {
            evidence.request = masked.into();
            changed += 1;
        }
        if let Some(response) = &evidence.response
            && let Some(masked) = masker.mask_message(response)
        {
            // A body that was compressed is given decoded: the marks were
            // made for the bytes as they came.
            if masked.len() != response.len() {
                evidence.response_marks.clear();
            }
            evidence.response = Some(masked.into());
            changed += 1;
        }
    }
    changed
}

/// [`mask_sensitive`] for a scan comparison, which prints each issue's
/// path.
pub fn mask_sensitive_diff(shared: &webprobe_core::net::Shared, d: &mut diff::Diff) -> usize {
    let Some(masker) = webprobe_core::sensitive::Masker::of(shared) else {
        return 0;
    };
    let mut changed = 0;
    for issue in d
        .new_issues
        .iter_mut()
        .chain(d.open.iter_mut())
        .chain(d.resolved.iter_mut())
    {
        for field in [&mut issue.path, &mut issue.point] {
            if let Some(masked) = masker.mask_text(field) {
                *field = masked;
                changed += 1;
            }
        }
    }
    changed
}

/// What a report's writer says when [`mask_sensitive`] hid something:
/// a reader has to know the report is not the traffic as it was.
pub fn masked_note(places: usize) -> Option<String> {
    (places > 0).then(|| {
        webprobe_core::util::plurals(format!(
            "{places} place(s) hidden by the sensitive data rules"
        ))
    })
}

#[cfg(test)]
mod mask_tests {
    use super::report::{KnowledgeBase, ReportFormat, build_report_issues};
    use super::*;
    use webprobe_core::net::Shared;
    use webprobe_core::scan::{ScanEvidence, ScanIssue};
    use webprobe_core::sensitive::{self, Rule, RunControl};

    const KEY: &str = "AKIAIOSFODNN7EXAMPL1";

    fn render(shared: &Shared, issues: &[ScanIssue], format: ReportFormat, mask: bool) -> String {
        let options = ReportOptions {
            format,
            ..Default::default()
        };
        let mut items = build_report_issues(issues, &[], &KnowledgeBase::default());
        if mask {
            mask_sensitive(shared, &mut items);
        }
        let mut text = Vec::new();
        write_to(&items, &options, 0, &mut text).unwrap();
        String::from_utf8_lossy(&text).into_owned()
    }

    /// #1752: what a sensitive data rule finds is in the issue list and the
    /// window in the clear, and in no report of any format.
    #[test]
    fn a_report_of_any_format_hides_what_the_rules_find() {
        let shared = Shared::in_memory();
        let request = format!("GET /config?token={KEY} HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let response =
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\naws_key = {KEY}\n");
        shared.history.push(webprobe_core::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "app.test".into(),
            port: 443,
            https: true,
            path: format!("/config?token={KEY}"),
            status: "200".into(),
            req_raw: request.clone().into_bytes().into(),
            resp_raw: Some(response.clone().into_bytes().into()),
            ..Default::default()
        });
        let mut rule = Rule::new("AWS key", r"AKIA[0-9A-Z]{16}");
        rule.sections = sensitive::Sections::EVERYTHING;
        sensitive::set_rules(&shared, vec![rule]).unwrap();
        let summary = sensitive::run_history(&shared, &RunControl::default());
        assert_eq!(summary.new_matches, 1);
        // An issue of another check whose evidence happens to hold the key.
        let other = ScanIssue {
            name: "Cross-site scripting (reflected)".into(),
            host: "app.test".into(),
            path: format!("/search?q={KEY}"),
            sev: "high".into(),
            detail: format!("The value {KEY} is copied into the page."),
            evidence: vec![ScanEvidence::new(
                request.as_bytes(),
                Some(response.as_bytes()),
            )],
            ..Default::default()
        };
        let mut issues = shared.issues.lock().clone();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].name, "Sensitive data: AWS key");
        issues.push(other);
        for format in [ReportFormat::Html, ReportFormat::Xml, ReportFormat::Sarif] {
            let clear = render(&shared, &issues, format, false);
            assert!(
                clear.contains(KEY),
                "{format:?}: the test needs the key to be there unmasked"
            );
            let masked = render(&shared, &issues, format, true);
            assert!(!masked.contains(KEY), "{format:?}");
            assert!(
                !masked.contains(&KEY[4..]),
                "{format:?}: not a part of it either"
            );
            assert!(masked.contains("********************"), "{format:?}");
            assert!(masked.contains("Sensitive data: AWS key"), "{format:?}");
        }
        // Base64 of a message is another spelling of it, and Burp's XML
        // carries requests and responses that way: the masked one is there.
        let xml = render(&shared, &issues, ReportFormat::Xml, true);
        let b64 = |text: &str| webprobe_core::util::b64_encode(text.as_bytes());
        let hidden = response.replace(KEY, &"*".repeat(KEY.len()));
        assert!(!xml.contains(&b64(&response)), "the response as it came");
        assert!(
            xml.contains(&b64(&hidden)) || xml.contains(&hidden),
            "the response with the key hidden"
        );
        let clear = render(&shared, &issues, ReportFormat::Xml, false);
        assert!(clear.contains(&b64(&response)) || clear.contains(&response));
        // A scan comparison prints paths: the key in one is hidden too.
        let mut d = diff::diff(&[] as &[ScanIssue], &issues);
        assert!(diff::render_html(&d).contains(KEY));
        let hidden = mask_sensitive_diff(&shared, &mut d);
        assert_eq!(hidden, 1);
        assert!(!diff::render_html(&d).contains(KEY));
        assert_eq!(
            masked_note(3).as_deref(),
            Some("3 places hidden by the sensitive data rules")
        );
        assert_eq!(masked_note(0), None);
        // A project that never used the tool: its reports are as they were,
        // though the built-in list would find the key.
        let untouched = Shared::in_memory();
        let mut items = build_report_issues(&issues, &[], &KnowledgeBase::default());
        assert_eq!(mask_sensitive(&untouched, &mut items), 0);
        // With the rule's "mask in reports" off, reports are as before.
        sensitive::store(&shared).update(|s| s.rules.as_mut().unwrap()[0].mask_in_reports = false);
        let mut items = build_report_issues(&issues, &[], &KnowledgeBase::default());
        assert_eq!(mask_sensitive(&shared, &mut items), 0);
    }
}
