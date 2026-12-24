//! WebProbe's own issue definitions (#1776): what each issue means and how
//! to fix it, from `data/issue_texts.txt`, whose head describes its form.

use std::collections::HashMap;

use super::{EXTENSION_TYPE, KbEntry};
use webprobe_core::util::html_encode;

const TEXTS: &str = include_str!("../../data/issue_texts.txt");

/// Every definition, one for each issue name.
pub(crate) fn entries() -> Vec<KbEntry> {
    let cwes: HashMap<&str, &str> = TEXTS
        .lines()
        .filter_map(|l| l.strip_prefix("cwe ")?.split_once(' '))
        .collect();
    TEXTS
        .split("\n# ")
        .skip(1)
        .flat_map(|block| definition(block, &cwes))
        .collect()
}

/// The definitions of one block: they differ only in name and type.
fn definition(block: &str, cwes: &HashMap<&str, &str>) -> Vec<KbEntry> {
    let mut lines = block.lines();
    let names = lines.next().unwrap_or_default().split(" | ");
    let head = lines.next().unwrap_or_default();
    let mut head = head.trim_start_matches("@ ").split(' ');
    let severity = head.next().unwrap_or_default();
    let numbers = head.next().unwrap_or_default().split(',');
    let classes = numbers.filter_map(|n| {
        let title = format!("CWE-{n}: {}", cwes.get(n)?);
        Some(link(
            &title,
            &format!("https://cwe.mitre.org/data/definitions/{n}.html"),
        ))
    });
    let (fix, about): (Vec<&str>, Vec<&str>) = lines
        .filter(|l| !l.starts_with('%'))
        .partition(|l| l.starts_with('>'));
    let fix: Vec<&str> = fix.iter().map(|l| l[1..].trim()).collect();
    let entry = KbEntry {
        type_index: EXTENSION_TYPE,
        name: String::new(),
        background: paragraphs(&about),
        remediation: paragraphs(&fix),
        references: list(head.filter_map(reference)),
        classifications: list(classes),
        typical_severity: Some(severity.to_string()),
    };
    names
        .flat_map(|name| match name.split_once("*DOM-based") {
            None => vec![name.to_string()],
            Some((base, end)) => ["", "reflected ", "stored "]
                .map(|kind| format!("{base}{kind}DOM-based{end}"))
                .to_vec(),
        })
        .map(|name| KbEntry {
            type_index: match webprobe_core::scan::issue_type_id(&name) {
                0 => EXTENSION_TYPE,
                id => id,
            },
            name,
            ..entry.clone()
        })
        .collect()
}

/// The lines as HTML, a paragraph for each run of lines between blank ones.
fn paragraphs(lines: &[&str]) -> Option<String> {
    let mut out = String::new();
    for run in lines.split(|l| l.is_empty()).filter(|r| !r.is_empty()) {
        out.push_str("<p>");
        // Every other part stands between backticks.
        for (i, part) in run.join(" ").split('`').enumerate() {
            let part = html_encode(part);
            if i % 2 == 1 {
                out.push_str(&format!("<code>{part}</code>"));
            } else {
                out.push_str(&part);
            }
        }
        out.push_str("</p>");
    }
    (!out.is_empty()).then_some(out)
}

fn reference(short: &str) -> Option<String> {
    let spaced = |s: &str| s.replace('_', " ");
    let mdn = "https://developer.mozilla.org/en-US/docs/";
    let (title, url) = match short.split_once(':') {
        Some(("cs", page)) => (
            format!("OWASP Cheat Sheet: {}", spaced(page)),
            format!("https://cheatsheetseries.owasp.org/cheatsheets/{page}_Cheat_Sheet.html"),
        ),
        Some(("hdr", header)) => (
            format!("MDN: {} header", header.replace('/', ": ")),
            format!("{mdn}Web/HTTP/Reference/Headers/{header}"),
        ),
        Some(("mdn", page)) => (
            format!("MDN: {}", spaced(page.rsplit('/').next()?)),
            format!("{mdn}{page}"),
        ),
        Some(("rfc", number)) => (
            format!("RFC {number}"),
            format!("https://www.rfc-editor.org/rfc/rfc{number}"),
        ),
        _ => {
            let (title, url) = short.split_once('=')?;
            (spaced(title), url.to_string())
        }
    };
    Some(link(&title, &url))
}

fn link(title: &str, url: &str) -> String {
    format!(
        "<li><a href=\"{}\">{}</a></li>",
        html_encode(url),
        html_encode(title)
    )
}

fn list(items: impl Iterator<Item = String>) -> Option<String> {
    let items: String = items.collect();
    (!items.is_empty()).then(|| format!("<ul>{items}</ul>"))
}

#[cfg(test)]
mod tests {
    use super::super::{KnowledgeBase, ReportFormat, ReportOptions, build_report_issues};
    use webprobe_core::scan::{KB_ISSUE_TYPES, ScanIssue};

    /// Issues made without a check of the catalogue: parameter guessing,
    /// script mining and the checks that tell several cases apart.
    const OUTSIDE_THE_CATALOGUE: &[&str] = &[
        "Hidden parameter",
        "Hidden request header",
        "Hidden cookie",
        "Endpoints named in script",
        "Subdomains named in script",
        "Cloud storage and API addresses in script",
        "Secret in script",
        "Source map referenced by script",
    ];

    /// #1776: no issue WebProbe can report is without a text.
    #[test]
    fn every_reportable_issue_has_a_background_a_remediation_and_references() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let kb = KnowledgeBase::built_in();
        let catalogue = webprobe_core::scan::check_catalogue();
        let secondary = webprobe_core::scan::SECONDARY_ISSUES;
        let names = (KB_ISSUE_TYPES.iter().map(|(name, _)| *name))
            .chain(catalogue.iter().map(|(_, issue, _)| *issue))
            .chain(secondary.iter().map(|(_, issue)| *issue))
            .chain(OUTSIDE_THE_CATALOGUE.iter().copied());
        let mut missing = Vec::new();
        for name in names {
            let entry = kb.entries.get(&name.to_lowercase());
            // Who made these is all that can be said of them.
            let generic = name.ends_with("generated issue");
            if !entry.is_some_and(|e| {
                e.name == name
                    && e.background.is_some()
                    && e.remediation.is_some()
                    && (generic || (e.references.is_some() && e.classifications.is_some()))
            }) {
                missing.push(name);
            }
        }
        assert!(
            missing.is_empty(),
            "no text in issue_texts.txt: {missing:#?}"
        );
    }

    #[test]
    fn the_texts_are_well_formed() {
        for e in super::entries() {
            let severity = e.typical_severity.as_deref().unwrap_or_default();
            assert!(
                ["High", "Medium", "Low", "Information"].contains(&severity),
                "{}: {severity}",
                e.name
            );
            let all = [
                &e.background,
                &e.remediation,
                &e.references,
                &e.classifications,
            ];
            let all: String = all.into_iter().flatten().cloned().collect();
            assert!(!all.contains('`') && !all.contains("cwe "), "{}", e.name);
            // Every CWE has its name.
            assert!(!all.contains(": </a>"), "{}", e.name);
        }
        let kb = KnowledgeBase::built_in();
        assert_eq!(kb.entries.len(), super::entries().len(), "a name twice");
        let sql = kb.lookup("SQL injection").unwrap();
        assert_eq!(sql.type_index, 0x0010_0200);
        let trace = kb.lookup("HTTP TRACE method is enabled").unwrap();
        assert!(
            trace
                .background
                .as_ref()
                .unwrap()
                .contains("<code>TRACE</code>")
        );
        assert!(kb.lookup("Open redirection (stored DOM-based)").is_some());
    }

    /// The texts reach a report without any file of Burp's, and an entry of
    /// the user's own set replaces WebProbe's.
    #[test]
    fn reports_carry_the_texts_and_a_users_own_set_replaces_them() {
        let issue = ScanIssue {
            name: "SQL injection".into(),
            host: "app.test".into(),
            path: "/".into(),
            sev: "high".into(),
            ..Default::default()
        };
        let mut kb = KnowledgeBase::built_in();
        let render = |kb: &KnowledgeBase, format| {
            let options = ReportOptions {
                format,
                ..Default::default()
            };
            let items = build_report_issues(std::slice::from_ref(&issue), &[], kb);
            let mut text = Vec::new();
            crate::write_to(&items, &options, 0, &mut text).unwrap();
            String::from_utf8(text).unwrap()
        };
        let html = render(&kb, ReportFormat::Html);
        assert!(html.contains("Issue remediation") && html.contains("bound parameter"));
        let xml = render(&kb, ReportFormat::Xml);
        for tag in ["issueBackground", "remediationBackground", "references"] {
            assert!(xml.contains(&format!("<{tag}><![CDATA[<")), "{tag}");
        }
        let own =
            r#"{"typeIndex":1049088,"name":"SQL injection","remediation":"<p>House rule 7.</p>"}"#;
        kb.add(KnowledgeBase::parse_entry(own).unwrap());
        let html = render(&kb, ReportFormat::Html);
        assert!(html.contains("House rule 7.") && !html.contains("bound parameter"));
    }
}
