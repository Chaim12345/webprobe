use webprobe_core::scan::{ScanEvidence, ScanIssue};
use webprobe_report::report::{
    KnowledgeBase, ReportOptions, build_report_issues, html_report, select_issues, xml_report,
};
use webprobe_report::sarif::{artifact_uri, sarif_report};

#[test]
fn hardening_report_boundary_keeps_probe_order_and_missing_response() {
    let issues = [ScanIssue {
        name: "SQL injection".into(),
        host: "example.test".into(),
        path: "/search".into(),
        sev: "high".into(),
        confidence: "Firm".into(),
        evidence: vec![
            ScanEvidence::new(
                b"POST /search HTTP/1.1\r\nHost: example.test\r\n\r\nprobe",
                None,
            ),
            ScanEvidence::new(
                b"GET /control HTTP/1.1\r\nHost: example.test\r\n\r\n",
                Some(b""),
            ),
        ],
        ..Default::default()
    }];
    let result = build_report_issues(&issues, &[], &KnowledgeBase::default());
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].evidence.len(), 2);
    assert_eq!(result[0].evidence[0].method, "POST");
    assert_eq!(
        result[0].evidence[0].request,
        issues[0].evidence[0].request.as_ref()
    );
    assert!(result[0].evidence[0].response.is_none());
    assert_eq!(result[0].evidence[1].response.as_deref(), Some(&b""[..]));
}

#[test]
fn hardening_report_filter_preserves_order_and_shares_evidence_bytes() {
    let evidence = ScanEvidence::new(b"request", Some(b"response"));
    let issues: Vec<_> = [3, 1, 2]
        .into_iter()
        .map(|id| ScanIssue {
            id,
            sev: if id == 1 { "low" } else { "high" }.into(),
            confidence: "Firm".into(),
            evidence: vec![evidence.clone()],
            ..Default::default()
        })
        .collect();
    let options = ReportOptions {
        severities: [true, false, false, false],
        ..Default::default()
    };
    let selected = select_issues(&issues, &options);
    assert_eq!(
        selected.iter().map(|issue| issue.id).collect::<Vec<_>>(),
        [3, 2]
    );
    assert!(std::sync::Arc::ptr_eq(
        &selected[0].evidence[0].request,
        &evidence.request
    ));
    assert_eq!(issues.len(), 3);
}
/// #959, #960: issue text that reached the store without passing an entry
/// sanitizer (an older project file, a hand-edited one) is still encoded
/// where it is rendered. One check per export that writes the detail.
fn issue_with_markup() -> ScanIssue {
    ScanIssue {
        name: "Stored <script>alert(0)</script> name".into(),
        host: "example.test".into(),
        path: "/<img src=x onerror=alert(3)>".into(),
        sev: "high".into(),
        confidence: "Firm".into(),
        // An extension's remediation reaches the store appended to the
        // detail (`untrusted_detail`); ScanIssue has no field of its own
        // for it, and the reports' remediation section is the knowledge
        // base's text, not the extension's.
        detail: "<b>kept</b><script>alert(1)</script><img src=x onerror=alert(2)>\
                 <p><b>Remediation:</b> <script>alert(4)</script></p>"
            .into(),
        ..Default::default()
    }
}

const RAW: [&str; 5] = [
    "<script>alert(0)",
    "<script>alert(1)",
    "<img src=x onerror=alert(2)",
    "<img src=x onerror=alert(3)",
    "<script>alert(4)",
];

#[test]
fn the_html_report_encodes_markup_in_issue_text() {
    let issues = build_report_issues(&[issue_with_markup()], &[], &KnowledgeBase::default());
    let out = html_report(&issues, &ReportOptions::default(), "now");
    for raw in RAW {
        assert!(
            !out.contains(raw),
            "{raw} reached the HTML report as markup"
        );
    }
    // The name, path, detail and remediation are all there, as text.
    for shown in [
        "Stored &lt;script&gt;alert(0)",
        "&lt;img src=x onerror=alert(3)",
        "&lt;script&gt;alert(1)",
        "&lt;script&gt;alert(4)",
    ] {
        assert!(out.contains(shown), "{shown} missing from the HTML report");
    }
}

#[test]
fn the_xml_report_encodes_markup_in_issue_text() {
    let issues = build_report_issues(&[issue_with_markup()], &[], &KnowledgeBase::default());
    let out = xml_report(&issues, &ReportOptions::default(), "now");
    // issueDetail holds HTML (as in Burp's XML), so it is encoded inside CDATA.
    for raw in [RAW[1], RAW[2], RAW[4]] {
        assert!(!out.contains(raw), "{raw} reached issueDetail as markup");
    }
    // issueDetail is written, encoded, with the remediation in it.
    let detail = out
        .split("<issueDetail>")
        .nth(1)
        .and_then(|s| s.split("</issueDetail>").next())
        .expect("issueDetail is written");
    assert!(detail.contains("&lt;script&gt;alert(1)"), "{detail}");
    assert!(detail.contains("&lt;script&gt;alert(4)"), "{detail}");
    // The name and path are plain text in CDATA, as Burp writes them: text
    // for an XML reader, not markup.
    assert!(
        out.contains("<![CDATA[Stored <script>alert(0)</script> name]]>"),
        "{out}"
    );
}

/// SARIF carries the detail as message.text, which the format defines as
/// plain text; nothing is offered as markdown for a viewer to render.
#[test]
fn the_sarif_report_carries_issue_text_as_plain_text_only() {
    let issues = build_report_issues(&[issue_with_markup()], &[], &KnowledgeBase::default());
    let out = sarif_report(&issues, &ReportOptions::default());
    assert!(!out.contains("\"markdown\""), "no markdown message: {out}");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("SARIF is JSON");
    let text = doc["runs"][0]["results"][0]["message"]["text"]
        .as_str()
        .expect("message text");
    assert!(text.contains("<script>alert(1)</script>"), "{text}");
}

/// GitHub code scanning takes only checkout-relative artifact URIs (its
/// validator rejected the first F-20 demo upload: the scanned URL's `http`
/// scheme did not match the checkout's `file`). The URI is the URL's path;
/// the full URL is in the message and the `url` property.
#[test]
fn the_sarif_artifact_uri_is_checkout_relative_and_keeps_the_url() {
    assert_eq!(artifact_uri("http://127.0.0.1:8080/"), "./");
    assert_eq!(
        artifact_uri("https://shop.example/rest/search"),
        "rest/search"
    );
    assert_eq!(artifact_uri("https://a.test"), "./");
    let issues = build_report_issues(&[issue_with_markup()], &[], &KnowledgeBase::default());
    let out = sarif_report(&issues, &ReportOptions::default());
    let doc: serde_json::Value = serde_json::from_str(&out).expect("SARIF is JSON");
    let result = &doc["runs"][0]["results"][0];
    let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .expect("artifact uri");
    assert!(!uri.contains("://"), "scheme-free uri: {uri}");
    let url = result["properties"]["url"].as_str().expect("url property");
    assert!(url.contains("://"), "full url kept: {url}");
    let text = result["message"]["text"].as_str().unwrap();
    assert!(text.contains(url), "message names the url: {text}");
}

/// Roadmap F-24: a built-in issue type's CVSS vector and computed base
/// score render in the issue header; a name the table does not know (an
/// extension's or BCheck's) gets no row.
#[test]
fn the_html_report_carries_cvss_only_for_known_issue_types() {
    let issues = build_report_issues(
        &[
            ScanIssue {
                name: "SQL injection".into(),
                sev: "high".into(),
                ..Default::default()
            },
            ScanIssue {
                name: "A check we wrote last week".into(),
                sev: "high".into(),
                ..Default::default()
            },
        ],
        &[],
        &KnowledgeBase::default(),
    );
    let out = html_report(&issues, &ReportOptions::default(), "now");
    assert!(
        out.contains("<b>9.8</b> (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)"),
        "{out}"
    );
    assert_eq!(out.matches("CVSS:&nbsp;").count(), 1, "{out}");
}
