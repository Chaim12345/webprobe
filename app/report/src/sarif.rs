//! SARIF 2.1.0 export of scan issues, for CI systems and code-scanning
//! dashboards (GitHub code scanning reads this format).
//!
//! One rule per issue type, one result per issue. Severity maps to the
//! SARIF level and to the `security-severity` score GitHub sorts by;
//! confidence maps to `precision`; CWE links in the knowledge base become
//! `external/cwe/cwe-N` tags. The types are `serde-sarif`'s, generated from
//! the SARIF schema.

use std::collections::BTreeMap;

use serde_sarif::sarif::{
    ArtifactLocation, Location, Message, MultiformatMessageString, PhysicalLocation, PropertyBag,
    ReportingDescriptor, Result as SarifResult, ResultKind, ResultLevel, Run, Sarif, Tool,
    ToolComponent,
};

use crate::report::{ReportIssue, ReportOptions};

/// (SARIF level, `security-severity`) for a severity index (High, Medium,
/// Low, Information). The scores sit in GitHub's high / medium / low bands.
fn level_of(severity: usize) -> (ResultLevel, &'static str) {
    match severity {
        0 => (ResultLevel::Error, "8.0"),
        1 => (ResultLevel::Warning, "5.5"),
        2 => (ResultLevel::Note, "3.0"),
        _ => (ResultLevel::Note, "0.0"),
    }
}

/// SARIF `precision` for a confidence index (Certain, Firm, Tentative).
fn precision_of(confidence: usize) -> &'static str {
    match confidence {
        0 => "very-high",
        1 => "high",
        _ => "medium",
    }
}

/// `CWE-89` style ids named in a knowledge-base classifications block, as
/// the tags code-scanning tools recognise.
pub fn cwe_tags(classifications: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let mut rest = classifications;
    while let Some(at) = rest.find("CWE-") {
        rest = &rest[at + 4..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            let tag = format!("external/cwe/cwe-{digits}");
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }
    tags
}

fn bag(tags: Vec<String>, values: &[(&str, serde_json::Value)]) -> PropertyBag {
    let additional_properties: BTreeMap<String, serde_json::Value> = values
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    let mut bag = PropertyBag::builder()
        .additional_properties(additional_properties)
        .build();
    if !tags.is_empty() {
        bag.tags = Some(tags);
    }
    bag
}

/// A stable, readable rule id from the issue name:
/// `webprobe/sql-injection`. The numeric type index is not used: without
/// the knowledge base every issue carries the same fallback index.
pub fn rule_id(name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    format!("webprobe/{}", slug.trim_end_matches('-'))
}

fn rule_for(issue: &ReportIssue) -> ReportingDescriptor {
    let mut tags = vec!["security".to_string()];
    tags.extend(cwe_tags(
        issue.classifications.as_deref().unwrap_or_default(),
    ));
    let mut rule = ReportingDescriptor::builder()
        .id(rule_id(&issue.name))
        .name(issue.name.clone())
        .short_description(
            MultiformatMessageString::builder()
                .text(issue.name.clone())
                .build(),
        )
        .properties(bag(
            tags,
            &[
                ("issue-type", format!("{:#010x}", issue.type_index).into()),
                // Of the first issue of the type; each result carries its own.
                ("security-severity", level_of(issue.severity).1.into()),
                ("precision", precision_of(issue.confidence).into()),
            ],
        ))
        .build();
    // The knowledge base text is trusted HTML; Markdown carries inline HTML.
    let help: Vec<&str> = [issue.background.as_deref(), issue.remediation.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if !help.is_empty() {
        rule.help = Some(
            MultiformatMessageString::builder()
                .text(issue.name.clone())
                .markdown(help.join("\n\n"))
                .build(),
        );
    }
    rule
}

/// GitHub code scanning only accepts checkout-relative artifact URIs (the
/// demo workflow's first upload failed validation: the scanned URL's `http`
/// scheme did not match the checkout's `file`). The URI is the scanned
/// URL's path as a relative reference; the full URL stays in the result's
/// message and its `url` property.
pub fn artifact_uri(url: &str) -> String {
    let after_scheme = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let path = after_scheme
        .find('/')
        .map(|i| &after_scheme[i..])
        .unwrap_or("/");
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let rel = path.trim_start_matches('/');
    if rel.is_empty() {
        "./".into()
    } else {
        rel.into()
    }
}

/// The issues as one SARIF run.
pub fn sarif_report(issues: &[ReportIssue], o: &ReportOptions) -> String {
    let mut rules: Vec<ReportingDescriptor> = Vec::new();
    let mut rule_index: BTreeMap<String, i64> = BTreeMap::new();
    let mut results = Vec::with_capacity(issues.len());
    for issue in issues {
        let rule = rule_for(issue);
        let index = *rule_index.entry(rule.id.clone()).or_insert_with(|| {
            rules.push(rule.clone());
            rules.len() as i64 - 1
        });
        let (level, score) = level_of(issue.severity);
        let url = issue.url();
        let text = match issue.detail.as_deref().filter(|d| !d.trim().is_empty()) {
            Some(detail) if o.issue_detail => format!("{} at {url}: {detail}", issue.name),
            _ => format!("{} at {url}", issue.name),
        };
        let mut location = Location::builder()
            .physical_location(
                PhysicalLocation::builder()
                    .artifact_location(ArtifactLocation::builder().uri(artifact_uri(&url)).build())
                    .build(),
            )
            .build();
        if !issue.location.is_empty() {
            location.message = Some(Message::builder().text(issue.location.clone()).build());
        }
        let mut result = SarifResult::builder()
            .rule_id(rule.id.clone())
            .rule_index(index)
            .message(Message::builder().text(text).build())
            .locations(vec![location])
            .partial_fingerprints(BTreeMap::from([(
                "webprobe/issue/v1".to_string(),
                format!("{}|{}|{}", rule.id, issue.url(), issue.location),
            )]))
            .properties(bag(
                Vec::new(),
                &[
                    ("severity", issue.severity_label().into()),
                    ("confidence", issue.confidence_label().into()),
                    ("security-severity", score.into()),
                    ("url", url.clone().into()),
                ],
            ))
            .build();
        if issue.false_positive {
            // Kept in the file when the report includes them, but not as a
            // finding.
            result.kind = Some(ResultKind::Pass);
            result.level = Some(ResultLevel::None);
        } else {
            result.level = Some(level);
        }
        results.push(result);
    }
    let driver = ToolComponent::builder()
        .name("WebProbe")
        .semantic_version(env!("CARGO_PKG_VERSION"))
        .rules(rules)
        .build();
    let sarif = Sarif::builder()
        .schema(serde_sarif::sarif::SCHEMA_URL)
        .version(serde_json::Value::String("2.1.0".into()))
        .runs(vec![
            Run::builder()
                .tool(Tool::builder().driver(driver).build())
                .results(results)
                .build(),
        ])
        .build();
    serde_json::to_string_pretty(&sarif).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(name: &str, type_index: u64, severity: usize, path: &str) -> ReportIssue {
        ReportIssue {
            serial: 1,
            type_index,
            name: name.into(),
            origin: "https://shop.test".into(),
            path: path.into(),
            location: format!("{path} [id parameter]"),
            severity,
            confidence: 1,
            classifications: Some(
                "<ul><li><a href=\"https://cwe.mitre.org/data/definitions/89.html\">CWE-89</a></li>\
                 <li>CWE-94: code injection</li><li>CWE-89 again</li></ul>"
                    .into(),
            ),
            background: Some("<p>Background.</p>".into()),
            detail: Some("The id parameter is injectable.".into()),
            ..Default::default()
        }
    }

    #[test]
    fn cwe_ids_become_code_scanning_tags_once_each() {
        assert_eq!(
            cwe_tags("<a>CWE-89</a> CWE-94: x CWE-89 CWE- none"),
            ["external/cwe/cwe-89", "external/cwe/cwe-94"]
        );
        assert!(cwe_tags("").is_empty());
    }

    #[test]
    fn report_is_valid_sarif_with_one_rule_per_type_and_one_result_per_issue() {
        let mut fp = issue("Cross-site scripting (reflected)", 0x0020_0300, 0, "/c");
        fp.false_positive = true;
        let issues = [
            issue("SQL injection", 0x0010_0200, 0, "/a?id=1"),
            issue("SQL injection", 0x0010_0200, 0, "/b?id=1"),
            issue("Cookie without HttpOnly flag set", 0x0050_0600, 2, "/"),
            fp,
        ];
        let text = sarif_report(&issues, &ReportOptions::default());
        // It reads back as SARIF through the schema-generated types.
        let parsed: Sarif = serde_json::from_str(&text).expect("valid SARIF");
        assert_eq!(parsed.version, serde_json::json!("2.1.0"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "WebProbe");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3, "one rule per issue type");
        assert_eq!(rules[0]["id"], "webprobe/sql-injection");
        assert_eq!(rules[1]["id"], "webprobe/cookie-without-httponly-flag-set");
        assert_eq!(rules[2]["id"], "webprobe/cross-site-scripting-reflected");
        assert_eq!(rules[0]["properties"]["security-severity"], "8.0");
        assert_eq!(rules[0]["properties"]["precision"], "high");
        let tags = rules[0]["properties"]["tags"].as_array().unwrap();
        assert!(tags.contains(&"security".into()) && tags.contains(&"external/cwe/cwe-89".into()));
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["ruleIndex"], 0);
        assert_eq!(results[2]["level"], "note");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "a"
        );
        assert_eq!(results[0]["properties"]["url"], "https://shop.test/a?id=1");
        assert_eq!(
            results[0]["message"]["text"],
            "SQL injection at https://shop.test/a?id=1: The id parameter is injectable."
        );
        assert_ne!(
            results[0]["partialFingerprints"]["webprobe/issue/v1"],
            results[1]["partialFingerprints"]["webprobe/issue/v1"]
        );
        // A false positive is in the file as a pass, not as a finding.
        assert_eq!(results[3]["kind"], "pass");
        assert_eq!(results[3]["level"], "none");
    }

    /// Without the knowledge base every issue has the same type index; the
    /// rules must still be one per issue name.
    #[test]
    fn issues_sharing_a_type_index_still_get_their_own_rules() {
        let issues = [
            issue("Unencrypted communications", 0x0800_0000, 2, "/"),
            issue("Cookie without HttpOnly flag set", 0x0800_0000, 2, "/"),
        ];
        let v: serde_json::Value =
            serde_json::from_str(&sarif_report(&issues, &ReportOptions::default())).unwrap();
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][1]["ruleIndex"], 1);
        assert_eq!(
            run["results"][1]["ruleId"],
            "webprobe/cookie-without-httponly-flag-set"
        );
    }

    #[test]
    fn no_issues_is_still_a_valid_run() {
        let text = sarif_report(&[], &ReportOptions::default());
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["runs"][0]["results"], serde_json::json!([]));
    }
}
