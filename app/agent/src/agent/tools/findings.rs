//! `findings.write` (F-22 D1, design 5.3): one ScanIssue per call,
//! agent-marked, confidence Tentative (CEO D2: agent findings are never
//! Firmer than Tentative), evidence limited to exchanges this task's
//! journal touched - a cross-project or foreign id is rejected.

use webprobe_support::issues::ScanIssue;

use crate::net::Shared;

use super::ToolResult;

/// The severities the UI knows (DarkTheme.json ui.issue colors).
pub const SEVERITIES: [&str; 4] = ["high", "medium", "low", "info"];

/// Args: `name`, `severity` (high|medium|low|info), `detail`, `host`,
/// `path`, `evidence` (array of history ids). `owns` answers "did this
/// task's journal touch this history id?"; an id it does not own is
/// rejected, so an agent can never point its finding at somebody else's
/// traffic.
pub fn findings_write(
    shared: &Shared,
    task: u64,
    args: &serde_json::Value,
    owns: impl Fn(u64) -> bool,
) -> ToolResult {
    let get_str = |key: &str| args.get(key).and_then(serde_json::Value::as_str);
    let (Some(name), Some(severity), Some(host), Some(path)) = (
        get_str("name"),
        get_str("severity"),
        get_str("host"),
        get_str("path"),
    ) else {
        return ToolResult {
            result: "rejected:bad_args".into(),
            context: "findings.write needs name, severity, host and path".into(),
            history: vec![],
            sends: None,
        };
    };
    if !SEVERITIES.contains(&severity) {
        return ToolResult {
            result: "rejected:bad_args".into(),
            context: format!("severity {severity:?} is not high, medium, low or info"),
            history: vec![],
            sends: None,
        };
    }
    let detail = get_str("detail").unwrap_or_default();
    let evidence: Vec<u64> = args
        .get("evidence")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_u64).collect())
        .unwrap_or_default();
    if evidence.is_empty() {
        return ToolResult {
            result: "rejected:bad_args".into(),
            context: "findings.write needs at least one evidence exchange id".into(),
            history: vec![],
            sends: None,
        };
    }
    if let Some(foreign) = evidence.iter().find(|id| !owns(**id)) {
        return ToolResult {
            result: "denied:foreign_evidence".into(),
            context: format!(
                "exchange #{foreign} is not in this task's journal; a finding's evidence must be this task's own"
            ),
            history: vec![],
            sends: None,
        };
    }
    // The model's words are untrusted content: the detail goes through
    // the #980 sanitization choke point (CEO D2), and the finding is
    // agent-marked and Tentative, always.
    let sanitized = webprobe_support::issues::untrusted_detail(detail, "");
    let issue = ScanIssue {
        id: 0, // assigned by add_issues
        sev: severity.to_string(),
        name: name.to_string(),
        host: host.to_string(),
        // Burp keys issues by URL path without the query string.
        path: path.split('?').next().unwrap_or("").to_string(),
        detail: format!("{sanitized}<p><i>Reported by agent task {task}.</i></p>"),
        false_positive: false,
        confidence: "Tentative".into(),
        ts: webprobe_support::util::now_secs(),
        type_id: crate::scan::issue_type_id(name),
        base_url: None,
        insertion_point: String::new(),
        evidence: evidence
            .iter()
            .filter_map(|id| {
                shared.history.get(*id).map(|e| {
                    webprobe_support::issues::ScanEvidence::new(&e.req_raw, e.resp_raw.as_deref())
                })
            })
            .collect(),
        ident: String::new(),
    };
    // #1482: an agent task of a replaced project reports nothing into the
    // opened one.
    if !shared.scan.fenced(Some(task)) {
        crate::scan::add_issues(shared, vec![issue]);
    }
    ToolResult {
        result: "ok".into(),
        context: format!(
            "finding filed: {name} ({severity}, Tentative) on {host}{path}, evidence {evidence:?}"
        ),
        history: evidence,
        sends: None,
    }
}
