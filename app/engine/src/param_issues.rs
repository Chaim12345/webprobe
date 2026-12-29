//! Guessed parameters recorded as issues, with the request and response
//! that showed each one. Kept apart from `param_discovery`, which the
//! scanner itself uses, so that module does not depend on the scanner.

use webprobe_support::issues::{ScanEvidence, ScanIssue};

use crate::net::Shared;
use crate::param_discovery::{ParamHit, ParamLocation};

fn issue_name(loc: ParamLocation) -> &'static str {
    match loc {
        ParamLocation::Header => "Hidden request header",
        ParamLocation::Cookie => "Hidden cookie",
        ParamLocation::Query | ParamLocation::Body | ParamLocation::Json => "Hidden parameter",
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The path of `base`'s request line, without its query.
pub fn request_path(base: &[u8]) -> String {
    let line = base.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let line = String::from_utf8_lossy(line);
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    // A request to a proxy names the whole URL.
    let path = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => target,
    };
    path.split('?').next().unwrap_or("/").to_string()
}

/// Add one issue per hit on `host`, skipping a name already reported for the
/// same page and place. Returns how many were added.
pub fn record(shared: &Shared, host: &str, base: &[u8], hits: &[ParamHit]) -> usize {
    let path = request_path(base);
    let issues: Vec<ScanIssue> = {
        let known = shared.issues.lock();
        hits.iter()
            .filter_map(|h| {
                let name = issue_name(h.location);
                let ident = format!("{}:{}", h.location.as_str(), h.name);
                let seen = known.iter().any(|i| {
                    i.name == name && i.host == host && i.path == path && i.ident == ident
                });
                (!seen).then(|| ScanIssue {
                    id: 0,
                    sev: "info".into(),
                    name: name.into(),
                    host: host.to_string(),
                    path: path.clone(),
                    detail: format!(
                        "<p>Parameter guessing found that the {} name <b>{}</b> changes the response: {}.</p>",
                        h.location.as_str(),
                        escape(&h.name),
                        escape(&h.reason)
                    ),
                    false_positive: false,
                    confidence: if h.reason == "reflected" {
                        "Firm"
                    } else {
                        "Tentative"
                    }
                    .into(),
                    ts: webprobe_support::util::now_secs(),
                    type_id: 0,
                    evidence: vec![ScanEvidence::new(&h.request, Some(&h.response))],
                    insertion_point: format!(
                        "{} {}",
                        h.name,
                        match h.location {
                            ParamLocation::Header => "header",
                            ParamLocation::Cookie => "cookie",
                            _ => "parameter",
                        }
                    ),
                    ident,
                    base_url: None,
                })
            })
            .collect()
    };
    let added = issues.len();
    crate::scan::add_issues(shared, issues);
    added
}

/// What a command line prints for one recorded issue: the fields that say
/// what was found and where, without the request and response.
pub fn summary(issue: &ScanIssue) -> serde_json::Value {
    serde_json::json!({
        "issue": issue.name,
        "severity": issue.sev,
        "confidence": issue.confidence,
        "host": issue.host,
        "path": issue.path,
        "ident": issue.ident,
        "insertion_point": issue.insertion_point,
    })
}

/// Record `hits` as issues on `host` and return the summary of each issue
/// now held for that host. Sends nothing.
pub fn record_and_summarize(
    shared: &Shared,
    host: &str,
    base: &[u8],
    hits: &[ParamHit],
) -> Vec<serde_json::Value> {
    record(shared, host, base, hits);
    let known = shared.issues.lock();
    known
        .iter()
        .filter(|i| i.host == host)
        .map(summary)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(name: &str) -> ParamHit {
        ParamHit {
            name: name.into(),
            location: ParamLocation::Cookie,
            reason: "reflected".into(),
            request: b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec(),
            response: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        }
    }

    #[test]
    fn a_hit_is_recorded_once_with_its_evidence() {
        let shared = Shared::in_memory();
        let base = b"GET /a?x=1 HTTP/1.1\r\nHost: h.test\r\n\r\n";
        assert_eq!(record(&shared, "h.test", base, &[hit("debug")]), 1);
        assert_eq!(record(&shared, "h.test", base, &[hit("debug")]), 0);
        let issues = shared.issues.lock();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].name, "Hidden cookie");
        assert_eq!(issues[0].path, "/a");
        assert_eq!(issues[0].evidence.len(), 1);
    }

    #[test]
    fn the_summary_says_what_was_found_and_where() {
        let shared = Shared::in_memory();
        let base = b"GET /a?x=1 HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let mut other = hit("trace");
        other.reason = "status 200 -> 500".into();
        let out = record_and_summarize(&shared, "h.test", base, &[hit("debug"), other]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["issue"], "Hidden cookie");
        assert_eq!(out[0]["severity"], "info");
        assert_eq!(out[0]["confidence"], "Firm");
        assert_eq!(out[0]["host"], "h.test");
        assert_eq!(out[0]["path"], "/a");
        assert_eq!(out[0]["ident"], "cookie:debug");
        assert_eq!(out[1]["confidence"], "Tentative");
        // No hits, no issues.
        let empty = Shared::in_memory();
        assert!(record_and_summarize(&empty, "h.test", base, &[]).is_empty());
    }
}
