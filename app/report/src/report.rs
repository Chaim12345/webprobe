//! D-07 Scanner issue reports: Burp's "Report issues" wizard output.
//!
//! Two formats, as in Burp's wizard (burp.Zrag "Generate report (HTML)" /
//! "Export issue data (XML)"):
//!
//! * XML follows Burp's issue export writer (burp.Zb2g, Zpa6, Zxke, Zfkt):
//!   the same prolog, DTD, element names, element order, CRLF line endings,
//!   two-space indentation, CDATA wrapping (split at `]]>`), the control-byte
//!   mapping, and the rule that absent sections are omitted entirely.
//! * HTML follows the layout of Burp's HTML report (burp.Zm3b): title, summary
//!   table by severity x confidence, optional bar chart, a numbered contents
//!   list, then per-issue sections with background, remediation, detail and
//!   request/response evidence. Zm3b's markup strings are encrypted in the
//!   jar, so the exact HTML is our own; the structure and options are Burp's.
//!
//! Option defaults come from burp.Zxcm (the wizard's model): title "Burp
//! Scanner Report", organisation "By type", two table-of-contents levels,
//! every detail section on, requests and responses as "relevant extract"
//! (Zrac mode byte 1), base64 on for XML. Burp's "Summary table" / "Summary
//! bar chart" are severity-threshold drop-downs (burp.Zraz.Zr); here they are
//! on/off checkboxes over the selected severities (inferred simplification).
//! `burpVersion` carries "WebProbe <version>"; the extension-generated type
//! 134217728 (0x08000000) is inferred, not read from the jar.
//!
//! Everything here is pure, so the generators are tested against fixture
//! issues; the options window is in the desktop app (`src/report.rs`).

mod issue_texts;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::ops::Range;
use std::path::Path;
use webprobe_core::body::Body;
use webprobe_core::history::{ProxyHistory, Which};

use webprobe_core::scan::ScanIssue;
use webprobe_core::util::{html_encode, sanitize_issue_html};

/// Report file type (burp.Zwiu HTML / XML).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Html,
    Xml,
    /// SARIF 2.1.0 (not a Burp format): for CI and code-scanning tools.
    Sarif,
}

impl ReportFormat {
    /// The file extension of the format.
    pub fn extension(self) -> &'static str {
        match self {
            ReportFormat::Html => "html",
            ReportFormat::Xml => "xml",
            ReportFormat::Sarif => "sarif",
        }
    }

    /// The format a report path asks for by its extension (HTML otherwise).
    pub fn for_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".xml") {
            ReportFormat::Xml
        } else if lower.ends_with(".sarif") || lower.ends_with(".sarif.json") {
            ReportFormat::Sarif
        } else {
            ReportFormat::Html
        }
    }
}

/// "Issue organization" (burp.Zraz combo: "By type", "By severity", "By URL").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Organization {
    ByType,
    BySeverity,
    ByUrl,
}

impl Organization {
    pub const ALL: [Organization; 3] = [
        Organization::ByType,
        Organization::BySeverity,
        Organization::ByUrl,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Organization::ByType => "By type",
            Organization::BySeverity => "By severity",
            Organization::ByUrl => "By URL",
        }
    }
}

/// How messages appear (burp.Zrac radio groups; Zxcm.ZO / Zxcm.Zg bytes
/// 0 "Do not include", 1 "Include relevant extract", 2 "Include full").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageMode {
    Omit,
    Extract,
    Full,
}

/// The wizard's settings (burp.Zxcm).
#[derive(Clone, Debug, PartialEq)]
pub struct ReportOptions {
    pub format: ReportFormat,
    pub title: String,
    pub organization: Organization,
    /// "Table of contents levels" (1-3).
    pub toc_levels: u8,
    pub summary_table: bool,
    pub bar_chart: bool,
    /// High, Medium, Low, Information.
    pub severities: [bool; 4],
    /// Certain, Firm, Tentative.
    pub confidences: [bool; 3],
    /// burp.Zraq "Include false positives".
    pub include_false_positives: bool,
    pub issue_background: bool,
    pub remediation_background: bool,
    pub issue_detail: bool,
    pub remediation_detail: bool,
    pub references: bool,
    pub classifications: bool,
    pub requests: MessageMode,
    /// "Limit to N bytes" (None = no limit; Zxcm.ZV = Integer.MAX_VALUE).
    pub request_limit: Option<usize>,
    pub responses: MessageMode,
    pub response_limit: Option<usize>,
    /// "Base64-encode requests and responses" (XML; Zxcm.Zl = true).
    pub base64: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            format: ReportFormat::Html,
            title: "WebProbe Scan Report".into(),
            organization: Organization::ByType,
            toc_levels: 2,
            summary_table: true,
            bar_chart: true,
            severities: [true; 4],
            confidences: [true; 3],
            include_false_positives: false,
            issue_background: true,
            remediation_background: true,
            issue_detail: true,
            remediation_detail: true,
            references: true,
            classifications: true,
            requests: MessageMode::Extract,
            request_limit: None,
            responses: MessageMode::Extract,
            response_limit: None,
            base64: true,
        }
    }
}

/// Severity display names, worst first (burp.Ze1r).
pub const SEVERITIES: [&str; 4] = ["High", "Medium", "Low", "Information"];
pub const CONFIDENCES: [&str; 3] = ["Certain", "Firm", "Tentative"];
pub const FALSE_POSITIVE: &str = "False positive";

/// Index into [`SEVERITIES`] of a stored severity (`high|medium|low|info`).
pub fn severity_index(sev: &str) -> usize {
    match sev.to_ascii_lowercase().as_str() {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

/// Index into [`CONFIDENCES`]; unknown values count as Tentative.
pub fn confidence_index(conf: &str) -> usize {
    match conf.to_ascii_lowercase().as_str() {
        "certain" => 0,
        "firm" => 1,
        _ => 2,
    }
}

/// The issues the options let through, in the given order.
pub fn select_issues(issues: &[ScanIssue], o: &ReportOptions) -> Vec<ScanIssue> {
    issues
        .iter()
        .filter(|i| {
            if i.false_positive {
                return o.include_false_positives;
            }
            o.severities[severity_index(&i.sev)] && o.confidences[confidence_index(&i.confidence)]
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Knowledge base (issue background / remediation / references)

/// One issue definition from Burp's KnowledgeBase (resources/KnowledgeBase/
/// Issues/*.json): typeIndex, name, description, remediation, references,
/// vulnerabilityClassifications.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KbEntry {
    pub type_index: u64,
    pub name: String,
    pub background: Option<String>,
    pub remediation: Option<String>,
    pub references: Option<String>,
    pub classifications: Option<String>,
    /// Burp's "Typical severity" (High, Medium, Low, Information), shown in
    /// Target > Issues (#955).
    pub typical_severity: Option<String>,
}

/// Issue definitions keyed by lower-case issue name.
#[derive(Clone, Debug, Default)]
pub struct KnowledgeBase {
    pub entries: HashMap<String, KbEntry>,
}

/// Burp's issue type for anything not in its knowledge base (extension-
/// generated issues: 0x08000000).
pub const EXTENSION_TYPE: u64 = 134_217_728;

fn link_list(v: Option<&serde_json::Value>) -> Option<String> {
    let items = v?.as_array()?;
    if items.is_empty() {
        return None;
    }
    let mut out = String::from("<ul>");
    for it in items {
        let title = it.get("title").and_then(|t| t.as_str()).unwrap_or_default();
        let url = it.get("url").and_then(|t| t.as_str()).unwrap_or_default();
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a></li>",
            html_encode(url),
            html_encode(title)
        ));
    }
    out.push_str("</ul>");
    Some(out)
}

impl KnowledgeBase {
    /// Parse one KnowledgeBase JSON document.
    pub fn parse_entry(text: &str) -> Option<KbEntry> {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        let s = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .filter(|x| !x.trim().is_empty())
        };
        Some(KbEntry {
            type_index: v
                .get("typeIndex")
                .and_then(|x| x.as_u64())
                .unwrap_or(EXTENSION_TYPE),
            name: s("name")?,
            background: s("description"),
            remediation: s("remediation"),
            references: link_list(v.get("references")),
            classifications: link_list(v.get("vulnerabilityClassifications")),
            typical_severity: s("typicalSeverity").map(|sev| {
                match sev.to_ascii_uppercase().as_str() {
                    "HIGH" => "High",
                    "MEDIUM" => "Medium",
                    "LOW" => "Low",
                    "INFO" | "INFORMATION" => "Information",
                    _ => return sev,
                }
                .to_string()
            }),
        })
    }

    /// Load every `*.json` definition in `dir` (missing dir = empty base).
    pub fn load_dir(dir: &Path) -> Self {
        let mut kb = Self::default();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return kb;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            if let Some(entry) = webprobe_core::util::read_text_file_capped(
                &p,
                webprobe_core::util::MAX_TEXT_FILE_BYTES,
            )
            .ok()
            .and_then(|t| Self::parse_entry(&t))
            {
                kb.add(entry);
            }
        }
        kb
    }

    /// WebProbe's own texts, for every issue it can report (#1776).
    pub fn built_in() -> Self {
        let mut kb = Self::default();
        for entry in issue_texts::entries() {
            kb.add(entry);
        }
        kb
    }

    /// Add a definition, in place of the one of that name.
    pub fn add(&mut self, entry: KbEntry) {
        self.entries.insert(entry.name.to_lowercase(), entry);
    }

    /// WebProbe's own texts, with those of the user's set in their place:
    /// JSON files in Burp's form, wherever `paths::knowledge_base` finds
    /// them. The note says that a set the user named was not found.
    pub fn discover_checked() -> (Self, Option<String>) {
        let mut kb = Self::built_in();
        match webprobe_core::paths::knowledge_base() {
            Ok(dir) => {
                kb.entries.extend(Self::load_dir(&dir).entries);
                (kb, None)
            }
            Err(missing) => {
                let named = std::env::var_os("WEBPROBE_KB_DIR").is_some();
                (kb, named.then(|| missing.to_string()))
            }
        }
    }

    /// [`KnowledgeBase::discover_checked`] without its note.
    pub fn discover() -> Self {
        Self::discover_checked().0
    }

    /// The entries as R-15 REST API issue definitions (core carries them
    /// as plain data; webprobe-report is downstream of core, so the
    /// conversion lives here).
    pub fn rest_api_definitions(&self) -> Vec<webprobe_core::rest_api::IssueDefinition> {
        self.entries
            .values()
            .map(|e| webprobe_core::rest_api::IssueDefinition {
                type_index: e.type_index,
                name: e.name.clone(),
                description: e.background.clone(),
                remediation: e.remediation.clone(),
                references: e.references.clone(),
                vulnerability_classifications: e.classifications.clone(),
            })
            .collect()
    }

    /// Definition for an issue name. Names with a qualifier in parentheses
    /// ("External service interaction (DNS)") fall back to the bare name.
    pub fn lookup(&self, name: &str) -> Option<&KbEntry> {
        let key = name.to_lowercase();
        self.entries.get(&key).or_else(|| {
            let base = key.split(" (").next().unwrap_or(&key).trim();
            self.entries.get(base)
        })
    }
}

// ---------------------------------------------------------------------------
// Report model

/// One request/response pair attached to an issue. The messages are handles
/// to the ones the issue or the history has, not copies (#1815).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Evidence {
    pub method: String,
    pub request: Body,
    pub response: Option<Body>,
    pub redirected: bool,
    /// What was selected in the messages when the issue was recorded by hand,
    /// as byte ranges (start, end).
    pub request_marks: Vec<(usize, usize)>,
    pub response_marks: Vec<(usize, usize)>,
}

/// One issue with everything a report needs.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportIssue {
    pub serial: u64,
    pub type_index: u64,
    pub name: String,
    /// `scheme://host[:port]` (Burp's `<host>` text).
    pub origin: String,
    pub ip: String,
    pub path: String,
    pub location: String,
    /// Index into [`SEVERITIES`].
    pub severity: usize,
    pub confidence: usize,
    pub false_positive: bool,
    /// Trusted HTML from the knowledge base.
    pub background: Option<String>,
    pub remediation: Option<String>,
    pub references: Option<String>,
    pub classifications: Option<String>,
    /// Plain text from the scanner (escaped when rendered).
    pub detail: Option<String>,
    pub remediation_detail: Option<String>,
    pub evidence: Vec<Evidence>,
}

impl ReportIssue {
    pub fn severity_label(&self) -> &'static str {
        if self.false_positive {
            FALSE_POSITIVE
        } else {
            SEVERITIES[self.severity.min(3)]
        }
    }
    pub fn confidence_label(&self) -> &'static str {
        CONFIDENCES[self.confidence.min(2)]
    }
    pub fn url(&self) -> String {
        format!("{}{}", self.origin, self.path)
    }
}

/// The port named by the Host header of the issue's first evidence request:
/// `Some(Some(port))` for an explicit port, `Some(None)` for a Host header
/// without one (the scheme's default), `None` when there is no evidence or
/// no Host header for the issue's host.
pub(crate) fn evidence_port(i: &ScanIssue) -> Option<Option<u16>> {
    request_port(&i.evidence.first()?.request, &i.host)
}

/// The port the Host header of `req` names for `host`, as [`evidence_port`]
/// gives it.
pub(crate) fn request_port(req: &[u8], host: &str) -> Option<Option<u16>> {
    let head_end = req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(req.len());
    let head = String::from_utf8_lossy(&req[..head_end]);
    let value = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("host")
            .then(|| v.trim().to_string())
    })?;
    let (h, port) = match value.rsplit_once(':') {
        Some((h, _)) if !h.ends_with(']') && h.contains(':') => (value.as_str(), None),
        Some((h, p)) => match p.parse::<u16>() {
            Ok(n) => (h, Some(n)),
            Err(_) => return None,
        },
        None => (value.as_str(), None),
    };
    h.trim_start_matches('[')
        .trim_end_matches(']')
        .eq_ignore_ascii_case(host.trim_start_matches('[').trim_end_matches(']'))
        .then_some(port)
}

/// Whether a history entry was sent to `port` (`None`: a default port).
fn port_matches(e: &webprobe_core::net::HistEntry, port: Option<u16>) -> bool {
    match port {
        Some(p) => e.port == p || (e.port == 0 && (p == 80 || p == 443)),
        None => e.port == 0 || e.port == 80 || e.port == 443,
    }
}

/// An origin for an issue whose history entry is missing or on another port.
fn origin_with_port(host: &str, port: Option<u16>) -> String {
    match port {
        Some(443) => format!("https://{host}"),
        Some(80) | None => format!("http://{host}"),
        Some(p) => format!("http://{host}:{p}"),
    }
}

/// The rows of `store` that [`build_report_issues`] can look one of `issues`
/// up in: those with an issue's host and path.
pub fn rows_named_by(
    issues: &[ScanIssue],
    store: &ProxyHistory,
    which: Which,
) -> Vec<webprobe_core::net::HistRow> {
    let named: HashSet<(&str, &str)> = (issues.iter())
        .map(|i| (i.host.as_str(), i.path.as_str()))
        .collect();
    store.select(which, |e| {
        let path = e.path().split('?').next().unwrap_or("");
        named.contains(&(e.host(), path))
    })
}

/// Assemble report issues. The evidence is the exchange(s) the scanner stored
/// with the issue (for an active check, the probe that confirmed it). Issues
/// without stored evidence (loaded from a project file) fall back to the most
/// recent history entry with that host and the same path (query string
/// ignored), which for an active issue is the base request, not the probe.
/// Origin and IP still come from that history entry.
pub fn build_report_issues(
    issues: &[ScanIssue],
    history: &[webprobe_core::net::HistRow],
    kb: &KnowledgeBase,
) -> Vec<ReportIssue> {
    issues
        .iter()
        .map(|i| {
            // The issue names its host but not its port, so two services on
            // one host (separate listeners) would share every issue's origin.
            // The evidence request's Host header carries the port: match it
            // first, and fall back to the host alone.
            let want_port = evidence_port(i);
            let same_path = |e: &&webprobe_core::net::HistRow| {
                e.host == i.host && e.path.split('?').next().unwrap_or("") == i.path
            };
            let ev = want_port
                .and_then(|p| {
                    history
                        .iter()
                        .filter(same_path)
                        .filter(|e| port_matches(e, p))
                        .max_by_key(|e| e.id)
                })
                .or_else(|| history.iter().filter(same_path).max_by_key(|e| e.id));
            let origin = match (ev, want_port) {
                (Some(e), Some(p)) if !port_matches(e, p) => origin_with_port(&i.host, p),
                (Some(e), _) => webprobe_core::net::history_host(e),
                (None, Some(p)) => origin_with_port(&i.host, p),
                (None, None) => format!("http://{}", i.host),
            };
            // A manual issue carries the user's name; its type and
            // definition are those of MANUALLY_GENERATED (burp.Zcxr.ZD).
            let manual = webprobe_core::scan::is_manual_issue(i);
            let k = if manual {
                kb.lookup(webprobe_core::scan::MANUAL_ISSUE_TYPE)
            } else {
                kb.lookup(&i.name)
            };
            ReportIssue {
                serial: i.id,
                type_index: if manual {
                    i.type_id
                } else {
                    // Preserve a stored type the KB cannot name (BCheck
                    // issues carry the check's display name under the
                    // BCheck generated type) instead of misclassifying
                    // the export as an extension issue.
                    // So does a check of WebProbe's own that is not Burp's.
                    k.map(|k| k.type_index)
                        .filter(|t| *t != EXTENSION_TYPE)
                        .unwrap_or(if i.type_id != 0 {
                            i.type_id
                        } else {
                            EXTENSION_TYPE
                        })
                },
                name: i.name.clone(),
                origin,
                ip: ev.map(|e| e.ip.clone()).unwrap_or_default(),
                path: i.path.clone(),
                // As Burp writes it: `/search [q parameter]`.
                location: if i.insertion_point.is_empty() {
                    i.path.clone()
                } else {
                    format!("{} [{}]", i.path, i.insertion_point)
                },
                severity: severity_index(&i.sev),
                confidence: confidence_index(&i.confidence),
                false_positive: i.false_positive,
                background: k.and_then(|k| k.background.clone()),
                remediation: k.and_then(|k| k.remediation.clone()),
                references: k.and_then(|k| k.references.clone()),
                classifications: k.and_then(|k| k.classifications.clone()),
                detail: Some(i.detail.clone()).filter(|d| !d.trim().is_empty()),
                remediation_detail: None,
                // The exchanges the scanner stored with the issue (the probe
                // that proved it); issues without them (project files, older
                // checks) fall back to the history entry.
                evidence: if !i.evidence.is_empty() {
                    i.evidence
                        .iter()
                        .map(|x| Evidence {
                            method: String::from_utf8_lossy(
                                x.request.split(|b| *b == b' ').next().unwrap_or_default(),
                            )
                            .into_owned(),
                            request: x.request.clone().into(),
                            response: x.response.clone().map(Body::from),
                            redirected: false,
                            request_marks: x.request_marks.clone(),
                            response_marks: x.response_marks.clone(),
                        })
                        .collect()
                } else {
                    ev.map(|e| {
                        vec![Evidence {
                            method: e.method.clone(),
                            // One in a project file is read when it is written.
                            request: e.req_raw.unread(),
                            response: e.resp_raw.as_ref().map(Body::unread),
                            ..Default::default()
                        }]
                    })
                    .unwrap_or_default()
                },
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Output

/// Report text on its way to a file. It goes there a part at a time, so a
/// report with many large messages is never in memory as a whole (#1815).
struct Out<'a> {
    text: String,
    to: &'a mut dyn io::Write,
    bytes: u64,
    /// The first error; nothing is written after it.
    failed: io::Result<()>,
}

impl<'a> Out<'a> {
    const PART: usize = 64 * 1024;

    fn new(to: &'a mut dyn io::Write) -> Self {
        Out {
            text: String::new(),
            to,
            bytes: 0,
            failed: Ok(()),
        }
    }

    fn push_str(&mut self, s: &str) {
        self.text.push_str(s);
        if self.text.len() >= Self::PART {
            self.pass_on();
        }
    }

    fn push(&mut self, c: char) {
        self.text.push(c);
    }

    fn pass_on(&mut self) {
        if self.failed.is_ok() {
            self.failed = self.to.write_all(self.text.as_bytes());
            self.bytes += self.text.len() as u64;
        }
        self.text.clear();
    }

    /// The number of bytes written, all of them.
    fn finish(mut self) -> io::Result<u64> {
        self.pass_on();
        self.failed?;
        self.to.flush()?;
        Ok(self.bytes)
    }
}

/// What `write` writes, as text.
fn as_text(write: impl FnOnce(&mut Out<'_>)) -> String {
    let mut bytes = Vec::new();
    let mut out = Out::new(&mut bytes);
    write(&mut out);
    // Writing to memory does not fail.
    let _ = out.finish();
    String::from_utf8(bytes).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// XML (burp.Zb2g)

const XML_NULL_NOTE: &str = "<!-- NOTE: Any NULL bytes in requests and responses are preserved within this output, even though this strictly breaks the XML syntax. If your XML parser rejects the NULL bytes then you will need to remove or replace these bytes before parsing. Alternatively, you can use the option to base64-encode requests and responses. -->";

/// The issue-export DTD, element for element as Burp declares it.
const XML_DTD: &[&str] = &[
    "<!DOCTYPE issues [",
    "<!ELEMENT issues (issue*)>",
    "<!ATTLIST issues burpVersion CDATA \"\">",
    "<!ATTLIST issues exportTime CDATA \"\">",
    "<!ELEMENT issue (serialNumber, type, name, host, path, location, severity, confidence, issueBackground?, remediationBackground?, references?, vulnerabilityClassifications?, issueDetail?, issueDetailItems?, remediationDetail?, requestresponse*, collaboratorEvent*, infiltratorEvent*, staticAnalysis*, dynamicAnalysis*, prototypePollution*)>",
    "<!ELEMENT serialNumber (#PCDATA)>",
    "<!ELEMENT type (#PCDATA)>",
    "<!ELEMENT name (#PCDATA)>",
    "<!ELEMENT host (#PCDATA)>",
    "<!ATTLIST host ip CDATA \"\">",
    "<!ELEMENT path (#PCDATA)>",
    "<!ELEMENT location (#PCDATA)>",
    "<!ELEMENT severity (#PCDATA)>",
    "<!ELEMENT confidence (#PCDATA)>",
    "<!ELEMENT issueBackground (#PCDATA)>",
    "<!ELEMENT remediationBackground (#PCDATA)>",
    "<!ELEMENT references (#PCDATA)>",
    "<!ELEMENT vulnerabilityClassifications (#PCDATA)>",
    "<!ELEMENT issueDetail (#PCDATA)>",
    "<!ELEMENT issueDetailItems (issueDetailItem*)>",
    "<!ELEMENT issueDetailItem (#PCDATA)>",
    "<!ELEMENT remediationDetail (#PCDATA)>",
    "<!ELEMENT requestresponse (request?, response?, responseRedirected?)>",
    "<!ELEMENT request (#PCDATA)>",
    "<!ATTLIST request method CDATA \"\">",
    "<!ATTLIST request base64 (true|false) \"false\">",
    "<!ELEMENT response (#PCDATA)>",
    "<!ATTLIST response base64 (true|false) \"false\">",
    "<!ELEMENT responseRedirected (#PCDATA)>",
    "<!ELEMENT sender (#PCDATA)>",
    "<!ELEMENT message (#PCDATA)>",
    "<!ELEMENT conversation (#PCDATA)>",
    "<!ELEMENT recipient (#PCDATA)>",
    "<!ELEMENT recipients (recipient*)>",
    "<!ELEMENT smtp (sender, recipients, message, conversation)>",
    "<!ELEMENT collaboratorEvent (interactionType, originIp, time, lookupType?, lookupHost?, requestresponse?, smtp?)>",
    "<!ELEMENT interactionType (#PCDATA)>",
    "<!ELEMENT originIp (#PCDATA)>",
    "<!ELEMENT time (#PCDATA)>",
    "<!ELEMENT lookupType (#PCDATA)>",
    "<!ELEMENT lookupHost (#PCDATA)>",
    "<!ELEMENT infiltratorEvent (parameterName, platform, signature, stackTrace?, parameterValue?, collaboratorEvent)>",
    "<!ELEMENT parameterName (#PCDATA)>",
    "<!ELEMENT platform (#PCDATA)>",
    "<!ELEMENT signature (#PCDATA)>",
    "<!ELEMENT stackTrace (#PCDATA)>",
    "<!ELEMENT parameterValue (#PCDATA)>",
    "<!ELEMENT dynamicAnalysis (source, sink, sourceStackTrace, sinkStackTrace, eventListenerStackTrace, sourceValue, sinkValue, eventHandlerData, eventHandlerDataType, eventHandlerManipulatedData, poc, origin, isOriginChecked, sourceElementId, sourceElementName, eventFiredEventName, eventFiredElementId, eventFiredElementName, eventFiredOuterHtml)>",
    "<!ELEMENT prototypePollution (poc, pollutionTechnique, pollutionType)>",
    "<!ELEMENT staticAnalysis (source, sink, codeSnippets)>",
    "<!ELEMENT source (#PCDATA)>",
    "<!ELEMENT sink (#PCDATA)>",
    "<!ELEMENT sourceStackTrace (#PCDATA)>",
    "<!ELEMENT sinkStackTrace (#PCDATA)>",
    "<!ELEMENT eventListenerStackTrace (#PCDATA)>",
    "<!ELEMENT sourceValue (#PCDATA)>",
    "<!ELEMENT sinkValue (#PCDATA)>",
    "<!ELEMENT eventHandlerData (#PCDATA)>",
    "<!ELEMENT eventHandlerDataType (#PCDATA)>",
    "<!ELEMENT sourceElementId (#PCDATA)>",
    "<!ELEMENT sourceElementName (#PCDATA)>",
    "<!ELEMENT eventFiredEventName (#PCDATA)>",
    "<!ELEMENT eventFiredElementId (#PCDATA)>",
    "<!ELEMENT eventFiredElementName (#PCDATA)>",
    "<!ELEMENT eventFiredOuterHtml (#PCDATA)>",
    "<!ELEMENT eventHandlerManipulatedData (#PCDATA)>",
    "<!ELEMENT poc (#PCDATA)>",
    "<!ELEMENT origin (#PCDATA)>",
    "<!ELEMENT isOriginChecked (#PCDATA)>",
    "<!ELEMENT codeSnippets (codeSnippet*)>",
    "<!ELEMENT codeSnippet (#PCDATA)>",
    "<!ELEMENT pollutionTechnique (#PCDATA)>",
    "<!ELEMENT pollutionType (#PCDATA)>",
    "]>",
];

/// Burp's character filter for messages in CDATA (Zfkt.ZG): bytes below 0x20
/// other than TAB/LF/CR, and every byte >= 0x80 (negative as a Java byte),
/// become '.'. Burp runs all text through it. The document is UTF-8, so
/// WebProbe's names, paths and details keep their characters ([`xml_chars`]).
fn xml_byte(b: u8) -> char {
    match b {
        9 | 10 | 13 => b as char,
        0x20..=0x7f => b as char,
        _ => '.',
    }
}

/// Text without the characters an XML document cannot hold, which are '.'.
pub(crate) fn xml_chars(s: &str) -> String {
    let allowed = |c: char| match c {
        '\t' | '\n' | '\r' => true,
        '\u{fffe}' | '\u{ffff}' => false,
        c => !c.is_control(),
    };
    s.chars()
        .map(|c| if allowed(c) { c } else { '.' })
        .collect()
}

/// An element with text of WebProbe's own in CDATA.
fn xml_text_element(out: &mut Out<'_>, indent: &str, tag: &str, text: &str) {
    xml_cdata(out, indent, tag, None, &xml_chars(text));
}

/// An element with a message in CDATA.
fn xml_message_element(
    out: &mut Out<'_>,
    indent: &str,
    tag: &str,
    attrs: Option<&str>,
    data: &[u8],
) {
    let text: String = data.iter().map(|&b| xml_byte(b)).collect();
    xml_cdata(out, indent, tag, attrs, &text);
}

/// Zfkt.Zn: `indent<tag attrs>` + CDATA sections + `</tag>\r\n`. A section is
/// closed after every `]]>` occurrence's first `]`, so the terminator never
/// appears inside one section. Empty data writes no CDATA at all.
fn xml_cdata(out: &mut Out<'_>, indent: &str, tag: &str, attrs: Option<&str>, text: &str) {
    out.push_str(indent);
    out.push('<');
    out.push_str(tag);
    if let Some(a) = attrs {
        out.push(' ');
        out.push_str(a);
    }
    out.push('>');
    let mut start = 0;
    while start < text.len() {
        let end = text[start..]
            .find("]]>")
            .map(|p| start + p + 1)
            .unwrap_or(text.len());
        out.push_str("<![CDATA[");
        out.push_str(&text[start..end]);
        out.push_str("]]>");
        start = end;
    }
    out.push_str("</");
    out.push_str(tag);
    out.push_str(">\r\n");
}

/// Attribute/text escaping for the few raw (non-CDATA) values Burp writes
/// (host, ip). Burp writes them unescaped; escaping is a no-op for normal
/// hostnames and keeps the document well-formed for hostile ones.
fn xml_text(s: &str) -> String {
    xml_chars(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn limited(data: &[u8], limit: Option<usize>) -> &[u8] {
    match limit {
        Some(n) if n >= 1 && data.len() > n => &data[..n],
        _ => data,
    }
}

/// Java's `Date.toString()` in UTC ("Mon Nov 16 21:00:00 UTC 2026"), Burp's
/// exportTime format.
pub fn export_time(secs: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(secs as i64) {
        Ok(t) => {
            const D: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            const M: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            format!(
                "{} {} {:02} {:02}:{:02}:{:02} UTC {}",
                D[t.weekday().number_days_from_monday() as usize],
                M[(u8::from(t.month()) - 1) as usize],
                t.day(),
                t.hour(),
                t.minute(),
                t.second(),
                t.year()
            )
        }
        Err(_) => secs.to_string(),
    }
}

/// Burp's issue export (Zb2g.Zm). `export_time` is the exportTime attribute.
pub fn xml_report(issues: &[ReportIssue], o: &ReportOptions, export_time: &str) -> String {
    as_text(|out| write_xml(issues, o, export_time, out))
}

fn write_xml(issues: &[ReportIssue], o: &ReportOptions, export_time: &str, out: &mut Out<'_>) {
    if o.base64 {
        out.push_str("<?xml version=\"1.0\"?>\r\n");
    } else {
        out.push_str("<?xml version=\"1.1\"?>\r\n");
        out.push_str(XML_NULL_NOTE);
        out.push_str("\r\n");
    }
    for line in XML_DTD {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!(
        "<issues burpVersion=\"{}\" exportTime=\"{}\">\r\n",
        xml_text(&format!("WebProbe {}", env!("CARGO_PKG_VERSION"))),
        xml_text(export_time)
    ));
    let i1 = "  ";
    let i2 = "    ";
    let i3 = "      ";
    for is in issues {
        out.push_str(i1);
        out.push_str("<issue>\r\n");
        out.push_str(&format!(
            "{i2}<serialNumber>{}</serialNumber>\r\n",
            is.serial
        ));
        out.push_str(&format!("{i2}<type>{}</type>\r\n", is.type_index));
        xml_text_element(out, i2, "name", &is.name);
        out.push_str(&format!(
            "{i2}<host ip=\"{}\">{}</host>\r\n",
            xml_text(&is.ip),
            xml_text(&is.origin)
        ));
        xml_text_element(out, i2, "path", &is.path);
        xml_text_element(out, i2, "location", &is.location);
        out.push_str(&format!(
            "{i2}<severity>{}</severity>\r\n",
            is.severity_label()
        ));
        out.push_str(&format!(
            "{i2}<confidence>{}</confidence>\r\n",
            is.confidence_label()
        ));
        let sections: [(bool, &str, &Option<String>); 4] = [
            (o.issue_background, "issueBackground", &is.background),
            (
                o.remediation_background,
                "remediationBackground",
                &is.remediation,
            ),
            (o.references, "references", &is.references),
            (
                o.classifications,
                "vulnerabilityClassifications",
                &is.classifications,
            ),
        ];
        for (on, tag, val) in sections {
            if let (true, Some(v)) = (on, val) {
                xml_text_element(out, i2, tag, v);
            }
        }
        if let (true, Some(d)) = (o.issue_detail, &is.detail) {
            xml_text_element(out, i2, "issueDetail", &sanitize_issue_html(d));
        }
        if let (true, Some(d)) = (o.remediation_detail, &is.remediation_detail) {
            xml_text_element(out, i2, "remediationDetail", &sanitize_issue_html(d));
        }
        // Zpa6.Zc: one requestresponse per message pair, when either side is
        // included and present. XML has no "relevant extract": Burp's wizard
        // switches it to full (Zrac.ZX), so any non-Omit mode writes it all.
        for ev in &is.evidence {
            let req = (o.requests != MessageMode::Omit).then(|| ev.request.unread());
            let resp = if o.responses != MessageMode::Omit {
                ev.response.as_ref().map(Body::unread)
            } else {
                None
            };
            if req.is_none() && resp.is_none() {
                continue;
            }
            out.push_str(i2);
            out.push_str("<requestresponse>\r\n");
            if let Some(r) = req {
                let r = limited(&r, o.request_limit);
                let method = xml_text(&ev.method);
                if o.base64 {
                    let b = webprobe_core::util::b64_encode(r);
                    xml_message_element(
                        out,
                        i3,
                        "request",
                        Some(&format!("method=\"{method}\" base64=\"true\"")),
                        b.as_bytes(),
                    );
                } else {
                    xml_message_element(
                        out,
                        i3,
                        "request",
                        Some(&format!("method=\"{method}\" base64=\"false\"")),
                        r,
                    );
                }
            }
            if let Some(r) = resp {
                let r = limited(&r, o.response_limit);
                if o.base64 {
                    let b = webprobe_core::util::b64_encode(r);
                    xml_message_element(out, i3, "response", Some("base64=\"true\""), b.as_bytes());
                } else {
                    xml_message_element(out, i3, "response", Some("base64=\"false\""), r);
                }
                out.push_str(&format!(
                    "{i3}<responseRedirected>{}</responseRedirected>\r\n",
                    ev.redirected
                ));
            }
            out.push_str(i2);
            out.push_str("</requestresponse>\r\n");
        }
        out.push_str(i1);
        out.push_str("</issue>\r\n");
    }
    out.push_str("</issues>\r\n");
}

// ---------------------------------------------------------------------------
// HTML

/// A node of the report outline.
struct Section {
    title: String,
    /// Issue rendered at this node (a leaf, or a type group of one).
    issue: Option<usize>,
    /// Issue whose type-level background/remediation is shown here.
    type_rep: Option<usize>,
    /// Number of instances when this node is a type group.
    instances: usize,
    children: Vec<Section>,
}

fn sort_key(i: &ReportIssue) -> (bool, usize, String, String) {
    (i.false_positive, i.severity, i.name.to_lowercase(), i.url())
}

/// Group issue indices by type, worst severity first.
fn type_groups(issues: &[ReportIssue], idx: &[usize]) -> Vec<Section> {
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for &i in idx {
        by_name.entry(issues[i].name.clone()).or_default().push(i);
    }
    let mut groups: Vec<Vec<usize>> = by_name.into_values().collect();
    for g in &mut groups {
        g.sort_by_key(|&i| sort_key(&issues[i]));
    }
    groups.sort_by_key(|g| sort_key(&issues[g[0]]));
    groups
        .into_iter()
        .map(|g| {
            let rep = g[0];
            if g.len() == 1 {
                Section {
                    title: issues[rep].name.clone(),
                    issue: Some(rep),
                    type_rep: Some(rep),
                    instances: 1,
                    children: Vec::new(),
                }
            } else {
                Section {
                    title: issues[rep].name.clone(),
                    issue: None,
                    type_rep: Some(rep),
                    instances: g.len(),
                    children: g
                        .iter()
                        .map(|&i| Section {
                            title: issues[i].url(),
                            issue: Some(i),
                            type_rep: None,
                            instances: 0,
                            children: Vec::new(),
                        })
                        .collect(),
                }
            }
        })
        .collect()
}

fn outline(issues: &[ReportIssue], org: Organization) -> Vec<Section> {
    let all: Vec<usize> = (0..issues.len()).collect();
    match org {
        Organization::ByType => type_groups(issues, &all),
        Organization::BySeverity => {
            let mut out = Vec::new();
            for (s, label) in SEVERITIES.iter().enumerate() {
                let idx: Vec<usize> = all
                    .iter()
                    .copied()
                    .filter(|&i| !issues[i].false_positive && issues[i].severity == s)
                    .collect();
                if !idx.is_empty() {
                    out.push(Section {
                        title: format!("{label} issues"),
                        issue: None,
                        type_rep: None,
                        instances: 0,
                        children: type_groups(issues, &idx),
                    });
                }
            }
            let fp: Vec<usize> = all
                .iter()
                .copied()
                .filter(|&i| issues[i].false_positive)
                .collect();
            if !fp.is_empty() {
                out.push(Section {
                    title: format!("{FALSE_POSITIVE} issues"),
                    issue: None,
                    type_rep: None,
                    instances: 0,
                    children: type_groups(issues, &fp),
                });
            }
            out
        }
        Organization::ByUrl => {
            let mut by_url: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for i in all {
                by_url.entry(issues[i].url()).or_default().push(i);
            }
            by_url
                .into_iter()
                .map(|(url, mut idx)| {
                    idx.sort_by_key(|&i| sort_key(&issues[i]));
                    Section {
                        title: url,
                        issue: None,
                        type_rep: None,
                        instances: 0,
                        children: idx
                            .into_iter()
                            .map(|i| Section {
                                title: issues[i].name.clone(),
                                issue: Some(i),
                                type_rep: Some(i),
                                instances: 1,
                                children: Vec::new(),
                            })
                            .collect(),
                    }
                })
                .collect()
        }
    }
}

const HTML_STYLE: &str = "body{background:#dedede;font-family:Arial,sans-serif;color:#404042;-webkit-font-smoothing:antialiased}\n\
#container{width:930px;margin:20px auto;padding:20px 30px;background:#fff;border:1px solid #c4c4c4}\n\
.title h1{font-size:26px;color:#e8692c}\n\
h1{font-size:20px;margin:24px 0 10px}\n\
h2{font-size:15px;margin:18px 0 6px}\n\
.TEXT{font-size:13px;line-height:1.5}\n\
.rule{height:1px;background:#c4c4c4;margin:22px 0}\n\
.overview_table{border-collapse:collapse;font-size:13px}\n\
.overview_table td{border:1px solid #c4c4c4;padding:4px 10px;text-align:center}\n\
.overview_table td.label{font-weight:bold;text-align:left;background:#f5f5f5}\n\
.sev_high{background:#f32a4c;color:#fff}.sev_medium{background:#ff6633;color:#fff}.sev_low{background:#0094ff;color:#fff}.sev_information{background:#7e8993;color:#fff}.sev_false_positive{background:#c4c4c4}\n\
.bar_row td{font-size:13px;padding:2px 6px}\n\
.bar{display:inline-block;height:14px}\n\
.TOCH0{font-size:14px;margin:6px 0 2px}.TOCH1{font-size:13px;margin:2px 0 2px 24px}.TOCH2{font-size:12px;margin:2px 0 2px 48px}\n\
.BODH0{display:block;font-size:19px;font-weight:bold;margin-top:20px}.BODH1{display:block;font-size:16px;font-weight:bold;margin-top:16px}.BODH2{display:block;font-size:14px;font-weight:bold;margin-top:12px}\n\
.summary_table{font-size:13px}.summary_table td{padding:2px 4px}\n\
.rr_div{border:1px solid #c4c4c4;background:#f9f9f9;padding:8px;font-family:Consolas,Courier,monospace;font-size:12px;white-space:pre-wrap;word-break:break-all;max-height:600px;overflow:auto}\n\
.rr_div mark{background:#ffd54a;color:inherit}\n\
.PREVNEXT{font-size:12px}\n\
a{color:#0d6eb8}\n\
.brand{font-size:12px;font-weight:bold;letter-spacing:3px;color:#e8692c}\n\
@media print{\n\
body{background:#fff}\n\
#container{width:auto;margin:0;padding:0;border:0}\n\
.brand,.title h1,.sev_high,.sev_medium,.sev_low,.sev_information,.sev_false_positive,.bar,.rr_div mark{-webkit-print-color-adjust:exact;print-color-adjust:exact}\n\
h1,h2,.BODH0,.BODH1,.BODH2{page-break-after:avoid}\n\
tr{page-break-inside:avoid}\n\
.rr_div{max-height:none;overflow:visible;page-break-inside:avoid}\n\
a{color:#404042;text-decoration:none}\n\
}";

fn sev_class(label: &str) -> String {
    format!("sev_{}", label.to_ascii_lowercase().replace(' ', "_"))
}

/// How much of a body a "relevant extract" shows when nothing in it is known
/// to be the proof, and how much around each place that is.
const EXTRACT_BODY: usize = 1024;
const EXTRACT_AROUND: usize = 240;
/// Places shown of one message.
const EXTRACT_PLACES: usize = 4;

/// Places highlighted in one message.
const HIGHLIGHTS: usize = 50;

/// The message as it appears in the report: HTML of the lossy text, limited,
/// with the parts in `marks` highlighted. A "relevant extract" is the head and
/// the parts of the body around `proof` (#1815), or the start of the body.
fn message_html(
    data: &[u8],
    mode: MessageMode,
    limit: Option<usize>,
    marks: &[Range<usize>],
    proof: impl FnOnce(&[u8]) -> Vec<Range<usize>>,
) -> Option<String> {
    match mode {
        MessageMode::Omit => None,
        MessageMode::Full => Some(marked_html(data, 0..limited(data, limit).len(), marks)),
        MessageMode::Extract => {
            let mut left = limit.filter(|n| *n > 0).unwrap_or(usize::MAX);
            let mut s = String::new();
            let mut at = 0;
            let more = |n: usize| format!("\n...[{n} more bytes]...");
            for part in extract(data, &proof(data)) {
                if left == 0 {
                    break;
                }
                if part.start > at {
                    s.push_str(&more(part.start - at));
                    s.push('\n');
                }
                at = part.end.min(part.start.saturating_add(left));
                left -= at - part.start;
                s.push_str(&marked_html(data, part.start..at, marks));
            }
            if at < data.len() {
                s.push_str(&more(data.len() - at));
            }
            Some(s)
        }
    }
}

/// `data[part]` as HTML, with `marks` (in order and apart) highlighted.
fn marked_html(data: &[u8], part: Range<usize>, marks: &[Range<usize>]) -> String {
    let html = |r: Range<usize>| html_encode(&String::from_utf8_lossy(&data[r]));
    let mut out = String::new();
    let mut at = part.start;
    for mark in marks {
        let (from, to) = (mark.start.max(at), mark.end.min(part.end));
        if from < to {
            out.push_str(&html(at..from));
            out.push_str(&format!("<mark>{}</mark>", html(from..to)));
            at = to;
        }
    }
    out.push_str(&html(at..part.end));
    out
}

/// What to highlight in a message: the parts marked by hand, or every place of
/// the best words that are in it. In a request (`encoded`) a word is also found
/// in its URL-encoded form. In order, none touching another.
fn highlights(
    data: &[u8],
    marks: &[(usize, usize)],
    words: &[Vec<String>],
    encoded: bool,
) -> Vec<Range<usize>> {
    let mut found: Vec<Range<usize>> = (marks.iter())
        .filter(|(a, b)| a < b && *b <= data.len())
        .map(|&(a, b)| a..b)
        .collect();
    let decoded = (encoded && found.is_empty()).then(|| url_decoded(data));
    for list in words {
        if !found.is_empty() {
            break;
        }
        for word in list {
            let plain = places(data, word.as_bytes());
            match &decoded {
                Some((text, at)) if plain.is_empty() => found.extend(
                    places(text, word.as_bytes())
                        .into_iter()
                        .map(|r| at[r.start]..at[r.end]),
                ),
                _ => found.extend(plain),
            }
        }
    }
    found.sort_by_key(|r| r.start);
    let mut out: Vec<Range<usize>> = Vec::new();
    for r in found {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// The first places of `word` in `data`.
fn places(data: &[u8], word: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut from = 0;
    while !word.is_empty()
        && out.len() < HIGHLIGHTS
        && let Some(at) = webprobe_core::util::find_sub(&data[from..], word)
    {
        out.push(from + at..from + at + word.len());
        from += at + word.len();
    }
    out
}

/// `data` with `%XX` and `+` decoded, and where each byte of it began in
/// `data`, with the end as a last entry.
fn url_decoded(data: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let (mut text, mut from) = (Vec::with_capacity(data.len()), Vec::new());
    let mut at = 0;
    while at < data.len() {
        from.push(at);
        let pair = (hex(data.get(at + 1)), hex(data.get(at + 2)));
        match (data[at], pair) {
            (b'%', (Some(high), Some(low))) => {
                text.push((high * 16 + low) as u8);
                at += 2;
            }
            (b'+', _) => text.push(b' '),
            (b, _) => text.push(b),
        }
        at += 1;
    }
    from.push(data.len());
    (text, from)
}

/// The parts of a message an extract shows, in order.
fn extract(data: &[u8], proof: &[Range<usize>]) -> Vec<Range<usize>> {
    let head = webprobe_core::util::find_head_end(data)
        .unwrap_or(data.len())
        .min(data.len());
    // Not in the middle of a character.
    let inside = |at: usize| at < data.len() && data[at] & 0xc0 == 0x80;
    let mut start = (head + EXTRACT_BODY).min(data.len());
    while inside(start) {
        start += 1;
    }
    if data.len() == start || proof.iter().all(|p| p.end <= start) {
        return std::iter::once(0..start).collect();
    }
    let mut places: Vec<&Range<usize>> = proof.iter().filter(|p| p.end > head).collect();
    places.sort_by_key(|p| p.start);
    let mut parts: Vec<Range<usize>> = std::iter::once(0..head).collect();
    for place in places.into_iter().take(EXTRACT_PLACES) {
        let mut from = place.start.saturating_sub(EXTRACT_AROUND).max(head);
        let mut to = place.end.min(place.start + EXTRACT_BODY) + EXTRACT_AROUND;
        while from > head && inside(from) {
            from -= 1;
        }
        while inside(to) {
            to += 1;
        }
        let to = to.min(data.len());
        match parts.last_mut() {
            Some(last) if from <= last.end => last.end = last.end.max(to),
            _ => parts.push(from..to),
        }
    }
    parts
}

/// What to look for in the messages of an issue, best first: what its detail
/// names in bold (the payload, the text that was matched), and then the values
/// that were sent.
fn proof_words(detail: Option<&str>, request: &[u8]) -> [Vec<String>; 2] {
    use webprobe_core::inspector::{Section, sections};
    let named = detail
        .unwrap_or_default()
        .split("<b>")
        .skip(1)
        .filter_map(|s| Some(webprobe_core::util::html_decode(s.split_once("</b>")?.0)))
        .filter(|word| word.len() >= 4)
        .collect();
    // A plain short word is in many pages.
    let telling = |v: &String| {
        v.len() >= 8 || (v.len() >= 4 && !v.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    let sent = sections(request, None)
        .into_iter()
        .filter(|(section, _)| matches!(section, Section::Query | Section::Body))
        .flat_map(|(_, items)| items)
        .map(|(_, value)| value)
        .filter(telling)
        .collect();
    let mut words: [Vec<String>; 2] = [named, sent];
    for list in &mut words {
        list.sort_by_key(|word| std::cmp::Reverse(word.len()));
    }
    words
}

/// Where the proof of the issue is in `data`: the parts marked by hand, or
/// the places of the best words that are in the body.
fn proof_in(data: &[u8], marks: &[(usize, usize)], words: &[Vec<String>; 2]) -> Vec<Range<usize>> {
    if !marks.is_empty() {
        let inside = |&(a, b): &(usize, usize)| (a < b && b <= data.len()).then_some(a..b);
        return marks.iter().filter_map(inside).collect();
    }
    let head = webprobe_core::util::find_head_end(data)
        .unwrap_or(data.len())
        .min(data.len());
    let mut found: Vec<Range<usize>> = Vec::new();
    for list in words {
        for word in list {
            let mut from = head;
            while found.len() < EXTRACT_PLACES
                && let Some(at) = webprobe_core::util::find_sub(&data[from..], word.as_bytes())
            {
                let place = from + at..from + at + word.len();
                from = place.end;
                found.push(place);
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    found
}

fn summary_table_html(issues: &[ReportIssue], o: &ReportOptions, out: &mut Out<'_>) {
    let mut counts = [[0usize; 3]; 5];
    for i in issues {
        let row = if i.false_positive {
            4
        } else {
            i.severity.min(3)
        };
        counts[row][i.confidence.min(2)] += 1;
    }
    out.push_str("<h1>Summary</h1>\n<span class=\"TEXT\">The table below shows the numbers of issues identified in different categories. Issues are classified according to severity as High, Medium, Low or Information, which reflects the likely impact of each issue for a typical organization, and according to confidence as Certain, Firm or Tentative, which reflects the inherent reliability of the technique used to identify the issue.</span><br><br>\n");
    out.push_str("<table class=\"overview_table\">\n<tr><td class=\"label\" colspan=\"2\" rowspan=\"2\"></td><td class=\"label\" colspan=\"4\">Confidence</td></tr>\n<tr>");
    for c in CONFIDENCES {
        out.push_str(&format!("<td class=\"label\">{c}</td>"));
    }
    out.push_str("<td class=\"label\">Total</td></tr>\n");
    let mut rows: Vec<(usize, &str)> = SEVERITIES
        .iter()
        .enumerate()
        .filter(|(s, _)| o.severities[*s])
        .map(|(s, l)| (s, *l))
        .collect();
    if o.include_false_positives {
        rows.push((4, FALSE_POSITIVE));
    }
    for (n, (row, label)) in rows.iter().enumerate() {
        out.push_str("<tr>");
        if n == 0 {
            out.push_str(&format!(
                "<td class=\"label\" rowspan=\"{}\">Severity</td>",
                rows.len()
            ));
        }
        out.push_str(&format!(
            "<td class=\"label {}\">{label}</td>",
            sev_class(label)
        ));
        let mut total = 0;
        for (c, on) in o.confidences.iter().enumerate() {
            let v = counts[*row][c];
            total += v;
            if *on || *row == 4 {
                out.push_str(&format!("<td>{v}</td>"));
            } else {
                out.push_str("<td>-</td>");
            }
        }
        out.push_str(&format!("<td><b>{total}</b></td></tr>\n"));
    }
    out.push_str("</table>\n");
}

fn bar_chart_html(issues: &[ReportIssue], o: &ReportOptions, out: &mut Out<'_>) {
    let mut counts = [0usize; 5];
    for i in issues {
        counts[if i.false_positive {
            4
        } else {
            i.severity.min(3)
        }] += 1;
    }
    let max = counts.iter().copied().max().unwrap_or(0).max(1);
    out.push_str("<br><span class=\"TEXT\">The chart below shows the aggregated numbers of issues identified in each severity category.</span><br><br>\n<table class=\"bar_chart\">\n");
    for (s, label) in SEVERITIES
        .iter()
        .chain(std::iter::once(&FALSE_POSITIVE))
        .enumerate()
    {
        if (s < 4 && !o.severities[s]) || (s == 4 && !o.include_false_positives) {
            continue;
        }
        let w = counts[s] * 400 / max;
        out.push_str(&format!(
            "<tr class=\"bar_row\"><td>{label}</td><td><span class=\"bar {}\" style=\"width:{w}px\"></span> {}</td></tr>\n",
            sev_class(label),
            counts[s]
        ));
    }
    out.push_str("</table>\n");
}

fn number(path: &[usize]) -> String {
    path.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn toc_html(sections: &[Section], prefix: &mut Vec<usize>, levels: u8, out: &mut Out<'_>) {
    for (n, s) in sections.iter().enumerate() {
        prefix.push(n + 1);
        let depth = prefix.len() - 1;
        if depth < levels as usize {
            let num = number(prefix);
            out.push_str(&format!(
                "<p class=\"TOCH{}\"><a href=\"#{num}\">{num}.&nbsp;{}</a></p>\n",
                depth.min(2),
                html_encode(&s.title)
            ));
            toc_html(&s.children, prefix, levels, out);
        }
        prefix.pop();
    }
}

/// An issue's own text: HTML in which only plain formatting tags count, as in
/// the issue view (#1786).
fn detail_html(text: &str) -> String {
    sanitize_issue_html(text).replace('\n', "<br>")
}

fn issue_body_html(is: &ReportIssue, o: &ReportOptions, out: &mut Out<'_>) {
    out.push_str("<h2>Summary</h2>\n<table class=\"summary_table\">\n");
    out.push_str(&format!(
        "<tr><td>Severity:&nbsp;&nbsp;</td><td><b class=\"{}\">&nbsp;{}&nbsp;</b></td></tr>\n",
        sev_class(is.severity_label()),
        is.severity_label()
    ));
    out.push_str(&format!(
        "<tr><td>Confidence:&nbsp;&nbsp;</td><td><b>{}</b></td></tr>\n",
        is.confidence_label()
    ));
    // Roadmap F-24: a built-in issue type's CVSS vector with its computed
    // base score. Types with no vector (hygiene notes, extension and
    // BCheck issues) show no row.
    if let Some(vector) = crate::cvss::vector_for(&is.name) {
        let score = crate::cvss::base_score(vector)
            .map(|s| format!("{s:.1}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "<tr><td>CVSS:&nbsp;&nbsp;</td><td><b>{score}</b> ({})</td></tr>\n",
            html_encode(vector)
        ));
    }
    out.push_str(&format!(
        "<tr><td>Host:&nbsp;&nbsp;</td><td><b>{}</b></td></tr>\n",
        html_encode(&is.origin)
    ));
    out.push_str(&format!(
        "<tr><td>Path:&nbsp;&nbsp;</td><td><b>{}</b></td></tr>\n</table>\n",
        html_encode(&is.path)
    ));
    if let (true, Some(d)) = (o.issue_detail, &is.detail) {
        out.push_str(&format!(
            "<h2>Issue detail</h2>\n<span class=\"TEXT\">{}</span>\n",
            detail_html(d)
        ));
    }
    if let (true, Some(d)) = (o.remediation_detail, &is.remediation_detail) {
        out.push_str(&format!(
            "<h2>Remediation detail</h2>\n<span class=\"TEXT\">{}</span>\n",
            detail_html(d)
        ));
    }
    let many = is.evidence.len() > 1;
    for (n, ev) in is.evidence.iter().enumerate() {
        // Handles of its own: a message read from a project file goes again.
        let request = ev.request.unread();
        let words = proof_words(is.detail.as_deref(), &request);
        let suffix = if many {
            format!(" {}", n + 1)
        } else {
            String::new()
        };
        // Every value that was sent is in the request: only what the detail
        // names stands out there.
        let marks = highlights(&request, &ev.request_marks, &words[..1], true);
        if let Some(t) = message_html(&request, o.requests, o.request_limit, &marks, |data| {
            proof_in(data, &ev.request_marks, &words)
        }) {
            out.push_str(&format!(
                "<h2>Request{suffix}</h2>\n<div class=\"rr_div\">{t}</div>\n"
            ));
        }
        if let Some(t) = ev.response.as_ref().and_then(|r| {
            let data = r.unread();
            let marks = highlights(&data, &ev.response_marks, &words, false);
            message_html(&data, o.responses, o.response_limit, &marks, |data| {
                proof_in(data, &ev.response_marks, &words)
            })
        }) {
            out.push_str(&format!(
                "<h2>Response{suffix}</h2>\n<div class=\"rr_div\">{t}</div>\n"
            ));
        }
    }
}

fn type_info_html(is: &ReportIssue, o: &ReportOptions, out: &mut Out<'_>) {
    // Knowledge-base text is trusted HTML (as Burp embeds it).
    let parts: [(bool, &str, &Option<String>); 4] = [
        (o.issue_background, "Issue background", &is.background),
        (
            o.remediation_background,
            "Issue remediation",
            &is.remediation,
        ),
        (o.references, "References", &is.references),
        (
            o.classifications,
            "Vulnerability classifications",
            &is.classifications,
        ),
    ];
    for (on, heading, val) in parts {
        if let (true, Some(v)) = (on, val) {
            out.push_str(&format!(
                "<h2>{heading}</h2>\n<span class=\"TEXT\">{v}</span>\n"
            ));
        }
    }
}

fn body_html(
    sections: &[Section],
    issues: &[ReportIssue],
    o: &ReportOptions,
    prefix: &mut Vec<usize>,
    out: &mut Out<'_>,
) {
    for (n, s) in sections.iter().enumerate() {
        prefix.push(n + 1);
        let depth = prefix.len() - 1;
        let num = number(prefix);
        if depth == 0 {
            out.push_str("<div class=\"rule\"></div>\n");
        }
        out.push_str(&format!(
            "<span class=\"BODH{}\" id=\"{num}\">{num}.&nbsp;{}</span>\n",
            depth.min(2),
            html_encode(&s.title)
        ));
        let mut link = |to: usize, text: &str| {
            prefix[depth] = to;
            let to = number(prefix);
            out.push_str(&format!(
                "<a class=\"PREVNEXT\" href=\"#{to}\">{text}</a>\n"
            ));
        };
        if n > 0 {
            link(n, "Previous");
        }
        if n + 1 < sections.len() {
            link(n + 2, "Next");
        }
        prefix[depth] = n + 1;
        if s.instances > 1 {
            out.push_str(&format!(
                "<span class=\"TEXT\">There are {} instances of this issue:<ul>\n",
                s.instances
            ));
            for (k, c) in s.children.iter().enumerate() {
                out.push_str(&format!(
                    "<li><a href=\"#{num}.{}\">{}</a></li>\n",
                    k + 1,
                    html_encode(&c.title)
                ));
            }
            out.push_str("</ul></span>\n");
        }
        if let Some(t) = s.type_rep {
            type_info_html(&issues[t], o, out);
        }
        if let Some(i) = s.issue {
            issue_body_html(&issues[i], o, out);
        }
        body_html(&s.children, issues, o, prefix, out);
        prefix.pop();
    }
}

/// Burp-style HTML report. `generated` is shown in the footer.
pub fn html_report(issues: &[ReportIssue], o: &ReportOptions, generated: &str) -> String {
    as_text(|out| write_html(issues, o, generated, out))
}

fn write_html(issues: &[ReportIssue], o: &ReportOptions, generated: &str, out: &mut Out<'_>) {
    let title = html_encode(&o.title);
    out.push_str(&format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">\n<title>{title}</title>\n<style type=\"text/css\">\n{HTML_STYLE}\n</style>\n</head>\n<body>\n<div id=\"container\">\n<div class=\"title\"><div class=\"brand\">WebProbe</div>\n<h1>{title}</h1></div>\n"
    ));
    if o.summary_table {
        summary_table_html(issues, o, out);
    }
    if o.bar_chart {
        bar_chart_html(issues, o, out);
    }
    let sections = outline(issues, o.organization);
    out.push_str("<div class=\"rule\"></div>\n<h1>Contents</h1>\n");
    if sections.is_empty() {
        out.push_str("<span class=\"TEXT\">No issues match the selected report options.</span>\n");
    }
    toc_html(&sections, &mut Vec::new(), o.toc_levels.clamp(1, 3), out);
    body_html(&sections, issues, o, &mut Vec::new(), out);
    out.push_str(&format!(
        "<div class=\"rule\"></div>\n<span class=\"TEXT\">Report generated by WebProbe at {}.</span>\n</div>\n</body>\n</html>\n",
        html_encode(generated)
    ));
}

/// Write the HTML or XML report to `to` and return its size, or `None` for
/// SARIF: the SARIF module writes that one and the crate root picks the
/// format, so this module does not depend on the SARIF module (which uses the
/// types here).
pub fn write_markup(
    issues: &[ReportIssue],
    o: &ReportOptions,
    now_secs: u64,
    to: &mut dyn io::Write,
) -> Option<io::Result<u64>> {
    let when = export_time(now_secs);
    let mut out = Out::new(to);
    match o.format {
        ReportFormat::Html => write_html(issues, o, &when, &mut out),
        ReportFormat::Xml => write_xml(issues, o, &when, &mut out),
        ReportFormat::Sarif => return None,
    }
    Some(out.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #955: Target > Issues shows Burp's typical severity in its own words.
    #[test]
    fn parse_entry_reads_typical_severity() {
        let e = KnowledgeBase::parse_entry(
            r#"{"typeIndex":1048832,"name":"OS command injection","typicalSeverity":"HIGH"}"#,
        )
        .unwrap();
        assert_eq!(
            (e.type_index, e.typical_severity.as_deref()),
            (1_048_832, Some("High"))
        );
        let info =
            KnowledgeBase::parse_entry(r#"{"typeIndex":1,"name":"x","typicalSeverity":"INFO"}"#)
                .unwrap();
        assert_eq!(info.typical_severity.as_deref(), Some("Information"));
        let none = KnowledgeBase::parse_entry(r#"{"typeIndex":1,"name":"x"}"#).unwrap();
        assert_eq!(none.typical_severity, None);
    }

    #[test]
    fn stored_evidence_is_preferred_over_the_history_lookup() {
        use webprobe_core::scan::{ScanEvidence, ScanIssue};
        let e = webprobe_core::net::HistEntry {
            id: 1,
            host: "example.com".into(),
            port: 80,
            path: "/page".into(),
            method: "GET".into(),
            req_raw: b"GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec().into()),
            ..Default::default()
        };
        let issue = |evidence: Vec<ScanEvidence>| ScanIssue {
            sev: "high".into(),
            name: "SQL injection".into(),
            host: "example.com".into(),
            path: "/page".into(),
            confidence: "Firm".into(),
            evidence,
            ..Default::default()
        };
        let probe = b"GET /page?q=%27 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let with = issue(vec![ScanEvidence::new(
            probe,
            Some(&b"HTTP/1.1 500 Oops\r\n\r\n"[..]),
        )]);
        let without = issue(Vec::new());
        let r = build_report_issues(
            &[with, without],
            &[e.clone().into()],
            &KnowledgeBase::default(),
        );
        assert_eq!(r[0].evidence.len(), 1);
        assert_eq!(r[0].evidence[0].request, probe.to_vec());
        assert_eq!(r[0].evidence[0].method, "GET");
        assert_eq!(r[1].evidence[0].request, e.req_raw);
    }

    #[test]
    fn origin_follows_the_evidence_port_when_one_host_serves_several() {
        use webprobe_core::scan::{ScanEvidence, ScanIssue};
        let entry = |id, port| webprobe_core::net::HistEntry {
            id,
            host: "127.0.0.1".into(),
            port,
            path: "/robots.txt".into(),
            method: "GET".into(),
            ip: format!("ip-{port}"),
            ..Default::default()
        };
        // The later entry is on the other listener.
        let history = [entry(1, 45637).into(), entry(2, 44435).into()];
        let issue = |req: &[u8]| ScanIssue {
            sev: "high".into(),
            name: "HTTP request smuggling".into(),
            host: "127.0.0.1".into(),
            path: "/robots.txt".into(),
            confidence: "Firm".into(),
            evidence: vec![ScanEvidence::new(req, None)],
            ..Default::default()
        };
        let a = issue(b"POST /robots.txt HTTP/1.1\r\nHost: 127.0.0.1:45637\r\n\r\n");
        let b = issue(b"POST /robots.txt HTTP/1.1\r\nhost: 127.0.0.1:9999\r\n\r\n");
        let c = ScanIssue {
            evidence: Vec::new(),
            ..issue(b"")
        };
        let r = build_report_issues(&[a, b, c], &history, &KnowledgeBase::default());
        assert_eq!(r[0].origin, "http://127.0.0.1:45637");
        assert_eq!(r[0].ip, "ip-45637");
        // No history on the evidence port: the origin still names it.
        assert_eq!(r[1].origin, "http://127.0.0.1:9999");
        // No evidence: the newest entry for the host and path, as before.
        assert_eq!(r[2].origin, "http://127.0.0.1:44435");
    }

    fn issue(id: u64, sev: &str, conf: &str, name: &str, host: &str, path: &str) -> ScanIssue {
        ScanIssue {
            id,
            sev: sev.into(),
            name: name.into(),
            host: host.into(),
            path: path.into(),
            detail: format!("detail of {id}"),
            false_positive: false,
            confidence: conf.into(),
            ts: 0,
            ..Default::default()
        }
    }

    fn rissue(serial: u64, sev: usize, conf: usize, name: &str, path: &str) -> ReportIssue {
        ReportIssue {
            serial,
            type_index: 1049088,
            name: name.into(),
            origin: "http://127.0.0.1:3000".into(),
            ip: "127.0.0.1".into(),
            path: path.into(),
            location: path.into(),
            severity: sev,
            confidence: conf,
            false_positive: false,
            background: Some("<p>Background.</p>".into()),
            remediation: Some("<p>Fix it.</p>".into()),
            references: None,
            classifications: Some("<ul><li><a href=\"https://cwe.mitre.org/data/definitions/89.html\">CWE-89</a></li></ul>".into()),
            detail: Some("The parameter q is vulnerable.".into()),
            remediation_detail: None,
            evidence: vec![Evidence {
                method: "GET".into(),
                request: b"GET /search?q=1 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n".into(),
                response: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>]]>tail".into()),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn defaults_match_burp_wizard_model() {
        let o = ReportOptions::default();
        assert_eq!(o.title, "WebProbe Scan Report");
        assert_eq!(o.organization, Organization::ByType);
        assert_eq!(o.toc_levels, 2);
        assert_eq!(o.requests, MessageMode::Extract);
        assert_eq!(o.responses, MessageMode::Extract);
        assert!(
            o.base64
                && o.issue_background
                && o.remediation_background
                && o.issue_detail
                && o.remediation_detail
                && o.references
                && o.classifications
        );
        assert!(!o.include_false_positives);
    }

    #[test]
    fn select_filters_severity_confidence_and_false_positives() {
        let mut fp = issue(4, "high", "Certain", "X", "h", "/");
        fp.false_positive = true;
        let all = vec![
            issue(1, "high", "Certain", "A", "h", "/a"),
            issue(2, "info", "Firm", "B", "h", "/b"),
            issue(3, "medium", "Tentative", "C", "h", "/c"),
            fp,
        ];
        let mut o = ReportOptions::default();
        assert_eq!(
            select_issues(&all, &o)
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        o.severities[3] = false;
        o.confidences[2] = false;
        assert_eq!(
            select_issues(&all, &o)
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            vec![1]
        );
        o.include_false_positives = true;
        assert_eq!(
            select_issues(&all, &o)
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            vec![1, 4]
        );
    }

    #[test]
    fn xml_matches_burp_writer_layout() {
        let o = ReportOptions {
            format: ReportFormat::Xml,
            ..Default::default()
        };
        let x = xml_report(
            &[rissue(7, 0, 0, "SQL injection", "/search")],
            &o,
            "Mon Nov 16 21:00:00 UTC 2026",
        );
        assert!(x.starts_with(
            "<?xml version=\"1.0\"?>\r\n<!DOCTYPE issues [\r\n<!ELEMENT issues (issue*)>\r\n"
        ));
        assert!(!x.contains("NULL bytes"));
        assert!(x.contains("]>\r\n<issues burpVersion=\""));
        assert!(x.contains("exportTime=\"Mon Nov 16 21:00:00 UTC 2026\">\r\n  <issue>\r\n    <serialNumber>7</serialNumber>\r\n    <type>1049088</type>\r\n    <name><![CDATA[SQL injection]]></name>\r\n    <host ip=\"127.0.0.1\">http://127.0.0.1:3000</host>\r\n    <path><![CDATA[/search]]></path>\r\n    <location><![CDATA[/search]]></location>\r\n    <severity>High</severity>\r\n    <confidence>Certain</confidence>\r\n    <issueBackground><![CDATA[<p>Background.</p>]]></issueBackground>\r\n    <remediationBackground><![CDATA[<p>Fix it.</p>]]></remediationBackground>\r\n    <vulnerabilityClassifications>"));
        // Absent sections are omitted, not written empty.
        assert!(!x.contains("<references>"));
        assert!(!x.contains("<remediationDetail>"));
        let req_b64 = webprobe_core::util::b64_encode(
            b"GET /search?q=1 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n",
        );
        assert!(x.contains(&format!("    <requestresponse>\r\n      <request method=\"GET\" base64=\"true\"><![CDATA[{req_b64}]]></request>\r\n      <response base64=\"true\"><![CDATA[")));
        assert!(x.contains("      <responseRedirected>false</responseRedirected>\r\n    </requestresponse>\r\n  </issue>\r\n</issues>\r\n"));
        // Element order follows the DTD.
        let pos = |s: &str| x.find(s).unwrap();
        assert!(pos("<issueBackground>") < pos("<remediationBackground>"));
        assert!(pos("<vulnerabilityClassifications>") < pos("<issueDetail>"));
        assert!(pos("<issueDetail>") < pos("<requestresponse>"));
    }

    #[test]
    fn xml_without_base64_splits_cdata_and_maps_bytes() {
        let mut is = rissue(1, 1, 1, "N", "/");
        is.evidence[0].response = Some(b"HTTP/1.1 200 OK\r\n\r\na]]>b\x00\x01\xff\tz".into());
        let o = ReportOptions {
            format: ReportFormat::Xml,
            base64: false,
            ..Default::default()
        };
        let x = xml_report(&[is], &o, "t");
        assert!(x.starts_with("<?xml version=\"1.1\"?>\r\n<!-- NOTE: Any NULL bytes"));
        assert!(x.contains("<response base64=\"false\"><![CDATA[HTTP/1.1 200 OK\r\n\r\na]]]><![CDATA[]>b...\tz]]></response>"));
        // Every CDATA section is closed exactly where it should be: removing
        // the section markers gives back the (mapped) bytes.
        let start =
            x.find("<response base64=\"false\">").unwrap() + "<response base64=\"false\">".len();
        let end = x[start..].find("</response>").unwrap() + start;
        let inner = x[start..end].replace("]]><![CDATA[", "");
        assert_eq!(inner, "<![CDATA[HTTP/1.1 200 OK\r\n\r\na]]>b...\tz]]>");
    }

    #[test]
    fn xml_respects_detail_and_message_options() {
        let o = ReportOptions {
            format: ReportFormat::Xml,
            issue_background: false,
            classifications: false,
            requests: MessageMode::Omit,
            responses: MessageMode::Full,
            response_limit: Some(15),
            base64: false,
            ..Default::default()
        };
        let x = xml_report(&[rissue(1, 2, 2, "N", "/")], &o, "t");
        assert!(!x.contains("<issueBackground>"));
        assert!(!x.contains("<vulnerabilityClassifications>"));
        assert!(!x.contains("<request "));
        assert!(x.contains("<response base64=\"false\"><![CDATA[HTTP/1.1 200 OK]]></response>"));
        assert!(x.contains("<severity>Low</severity>"));
        assert!(x.contains("<confidence>Tentative</confidence>"));
    }

    #[test]
    fn html_has_summary_contents_and_escaped_evidence() {
        let issues = vec![
            rissue(1, 0, 0, "SQL injection", "/a"),
            rissue(2, 0, 1, "SQL injection", "/b"),
            rissue(3, 3, 0, "Cookie without HttpOnly flag set", "/"),
        ];
        let o = ReportOptions {
            requests: MessageMode::Full,
            responses: MessageMode::Full,
            ..Default::default()
        };
        let h = html_report(&issues, &o, "now");
        assert!(h.contains("<title>WebProbe Scan Report</title>"));
        // F-24: the WebProbe wordmark heads the report, and the print rules
        // keep the severity colors and unroll the request/response boxes.
        assert!(h.contains(r#"<div class="brand">WebProbe</div>"#));
        assert!(h.contains("@media print"));
        assert!(h.contains(".rr_div{max-height:none"));
        assert!(h.contains("<h1>Summary</h1>"));
        assert!(h.contains("<h1>Contents</h1>"));
        // By type: the SQL injection group has two instances numbered 1.1, 1.2.
        assert!(h.contains("<a href=\"#1\">1.&nbsp;SQL injection</a>"));
        assert!(h.contains("<a href=\"#1.2\">1.2.&nbsp;http://127.0.0.1:3000/b</a>"));
        assert!(h.contains("There are 2 instances of this issue"));
        assert!(h.contains("<a href=\"#2\">2.&nbsp;Cookie without HttpOnly flag set</a>"));
        // Hostile response bodies are escaped, KB HTML is not.
        assert!(!h.contains("<script>alert(1)</script>"));
        assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(h.contains("<p>Background.</p>"));
        // Summary counts: High row has Certain 1, Firm 1, total 2.
        assert!(h.contains(
            "<td class=\"label sev_high\">High</td><td>1</td><td>1</td><td>0</td><td><b>2</b></td>"
        ));
    }

    /// #1786: the tags WebProbe writes in a detail are formatting, and what it
    /// encoded there is shown as it was sent.
    #[test]
    fn html_detail_keeps_plain_formatting() {
        let mut issue = rissue(1, 0, 0, "External service interaction (HTTP)", "/a");
        issue.detail = Some(
            "Induced.<br><br>The payload <b>x.oast.test</b> was submitted.\n\
             Seen: GET /&lt;b&gt; <img src=x>"
                .into(),
        );
        issue.remediation_detail = Some("Use <code>deny</code>.".into());
        let h = html_report(&[issue], &ReportOptions::default(), "now");
        assert!(
            h.contains(
                "Induced.<br><br>The payload <b>x.oast.test</b> was submitted.<br>\
                 Seen: GET /&lt;b&gt; &lt;img src=x&gt;</span>"
            ),
            "{h}"
        );
        assert!(h.contains("Use <code>deny</code>.</span>"), "{h}");
    }

    #[test]
    fn html_toc_levels_and_organization() {
        let issues = vec![rissue(1, 1, 0, "A", "/x"), rissue(2, 1, 0, "A", "/y")];
        let o = ReportOptions {
            toc_levels: 1,
            ..Default::default()
        };
        let h = html_report(&issues, &o, "now");
        assert!(h.contains("<a href=\"#1\">1.&nbsp;"));
        // The contents only: "Next" links to the part as well.
        assert!(!h.contains("<a href=\"#1.1\">1.1.&nbsp;"));
        let o = ReportOptions {
            organization: Organization::BySeverity,
            toc_levels: 3,
            ..Default::default()
        };
        let h = html_report(&issues, &o, "now");
        assert!(h.contains("1.&nbsp;Medium issues"));
        assert!(h.contains("href=\"#1.1.2\""));
        let o = ReportOptions {
            organization: Organization::ByUrl,
            ..Default::default()
        };
        let h = html_report(&issues, &o, "now");
        assert!(h.contains("1.&nbsp;http://127.0.0.1:3000/x"));
        assert!(h.contains("1.1.&nbsp;A"));
    }

    #[test]
    fn html_extract_truncates_long_bodies_and_omit_hides_messages() {
        let mut is = rissue(1, 0, 0, "A", "/");
        let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        resp.extend(std::iter::repeat_n(b'x', 3000));
        is.evidence[0].response = Some(resp.into());
        let h = html_report(&[is.clone()], &ReportOptions::default(), "now");
        assert!(h.contains("...[1976 more bytes]..."));
        let o = ReportOptions {
            requests: MessageMode::Omit,
            responses: MessageMode::Omit,
            ..Default::default()
        };
        let h = html_report(&[is], &o, "now");
        assert!(!h.contains("<h2>Request"));
        assert!(!h.contains("<h2>Response"));
    }

    /// #1815: an extract shows the proof, wherever in the body it is.
    #[test]
    fn html_extract_is_around_the_proof() {
        let filler = |n: usize| "é".repeat(n);
        let response = |middle: &str| -> Body {
            let (a, b) = (filler(3000), filler(2001));
            format!("HTTP/1.1 200 OK\r\n\r\nSTART{a}{middle}{b}END").into()
        };
        let extract = |is: ReportIssue| {
            let h = html_report(&[is], &ReportOptions::default(), "now");
            let shown = h.split("<h2>Response</h2>").nth(1).unwrap();
            let shown = shown.split("</div>").next().unwrap().to_string();
            assert!(
                !shown.contains("&#65533;"),
                "cut inside a character: {shown}"
            );
            assert!(shown.len() < 8 * 1024, "{}", shown.len());
            shown
        };
        // The payload the detail names.
        let mut is = rissue(1, 0, 0, "A", "/");
        is.detail = Some("The payload <b>&lt;zq9&gt;</b> was submitted in <b>q</b>.".into());
        is.evidence[0].response = Some(response("<zq9>"));
        let shown = extract(is.clone());
        assert!(
            shown.contains("&lt;zq9&gt;") && !shown.contains("START"),
            "{shown}"
        );
        assert_eq!(shown.matches("more bytes]...").count(), 2, "{shown}");
        // A value that was sent, when the detail names nothing that is there.
        is.detail = Some("The value was returned.".into());
        is.evidence[0].request = b"GET /?q=%3Czq9%3E&page=1 HTTP/1.1\r\n\r\n".into();
        assert!(extract(is.clone()).contains("&lt;zq9&gt;"));
        // What the user selected goes before both.
        is.evidence[0].response = Some(response("<zq9>"));
        let end = is.evidence[0].response.as_ref().unwrap().len();
        is.evidence[0].response_marks = vec![(end - 3, end)];
        let shown = extract(is.clone());
        assert!(shown.contains("END") && !shown.contains("zq9"), "{shown}");
        // Nothing found: the start, as before.
        is.evidence[0].response_marks.clear();
        is.evidence[0].response = Some(response("other"));
        assert!(extract(is).contains("START"));
    }

    #[test]
    fn the_proof_is_highlighted_in_the_messages() {
        let mut is = rissue(1, 0, 0, "A", "/");
        is.detail = Some("The payload <b>&lt;zq9 a+b&gt;</b> was submitted.".into());
        is.evidence[0].request =
            b"GET /?q=x%3czq9+a%2Bb%3Ey&token=abcdefgh1 HTTP/1.1\r\nHost: h\r\n\r\n".into();
        is.evidence[0].response =
            Some(b"HTTP/1.1 200 OK\r\nX: <zq9 a+b>\r\n\r\nabcdefgh1 <zq9 a+b>".into());
        let page = |is: &ReportIssue, mode| {
            let o = ReportOptions {
                requests: mode,
                responses: mode,
                ..Default::default()
            };
            html_report(std::slice::from_ref(is), &o, "now")
        };
        for mode in [MessageMode::Extract, MessageMode::Full] {
            let h = page(&is, mode);
            assert!(h.contains("q=x<mark>%3czq9+a%2Bb%3E</mark>y"), "{h}");
            assert!(h.contains("X: <mark>&lt;zq9 a+b&gt;</mark>"), "{h}");
            assert!(h.contains("abcdefgh1 <mark>&lt;zq9 a+b&gt;</mark>"), "{h}");
            assert_eq!(h.matches("<mark>").count(), 3, "{h}");
        }
        // Nothing the detail names is there: a value that came back.
        is.detail = None;
        let h = page(&is, MessageMode::Full);
        assert!(h.contains("<mark>abcdefgh1</mark> &lt;zq9"), "{h}");
        // What the user selected goes before both.
        is.evidence[0].response_marks = vec![(9, 12), (12, 15), (4, 4), (0, 9999)];
        let h = page(&is, MessageMode::Full);
        assert!(h.contains("HTTP/1.1 <mark>200 OK</mark>"), "{h}");
        assert_eq!(h.matches("<mark>").count(), 1, "{h}");
    }

    #[test]
    fn instances_and_neighbours_are_linked() {
        let issues = [
            rissue(1, 0, 0, "A", "/1"),
            rissue(2, 0, 0, "A", "/2"),
            rissue(3, 1, 0, "B", "/3"),
        ];
        let h = html_report(&issues, &ReportOptions::default(), "now");
        for link in [
            "<li><a href=\"#1.2\">",
            "href=\"#1.2\">Next",
            "href=\"#1.1\">Previous",
            "href=\"#2\">Next",
            "href=\"#1\">Previous",
        ] {
            assert!(h.contains(link), "{link} is missing: {h}");
        }
        for at in ["1", "1.1", "1.2", "2"] {
            assert!(h.contains(&format!("id=\"{at}\"")), "{at}: {h}");
        }
        assert_eq!(h.matches("PREVNEXT\"").count(), 4, "{h}");
    }

    #[test]
    fn a_limit_holds_for_what_an_extract_shows() {
        let data = [b"H: 1\r\n\r\n".as_slice(), &[b'x'; 5000]].concat();
        let place = 4000..4010;
        let text = |limit| {
            message_html(&data, MessageMode::Extract, Some(limit), &[], |_| {
                std::iter::once(place.clone()).collect()
            })
        };
        assert_eq!(
            text(6).as_deref(),
            Some("H: 1\r\n\n...[5002 more bytes]...")
        );
        let shown = text(18).unwrap();
        assert_eq!(shown.matches('x').count(), 10, "{shown}");
    }

    /// #1815: the document is UTF-8, so only messages go through Burp's filter.
    #[test]
    fn xml_text_keeps_its_characters() {
        let mut is = rissue(1, 0, 0, "Émigré <b>", "/caf\u{e9}\u{0}");
        is.detail = Some("The value <b>naïve</b> <script>".into());
        is.evidence[0].response = Some("HTTP/1.1 200 OK\r\n\r\né".into());
        let o = ReportOptions {
            format: ReportFormat::Xml,
            base64: false,
            ..Default::default()
        };
        let x = xml_report(&[is], &o, "t");
        assert!(x.contains("<name><![CDATA[Émigré <b>]]></name>"), "{x}");
        assert!(x.contains("<path><![CDATA[/café.]]></path>"), "{x}");
        assert!(
            x.contains("<issueDetail><![CDATA[The value <b>naïve</b> &lt;script&gt;]]>"),
            "{x}"
        );
        assert!(x.contains("\r\n\r\n..]]></response>"), "{x}");
    }

    /// #1815: a report goes out in parts, and an error of the disk comes back.
    #[test]
    fn a_large_report_is_written_in_parts() {
        struct Disk {
            parts: Vec<usize>,
            room: usize,
        }
        impl io::Write for Disk {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if self.parts.iter().sum::<usize>() + b.len() > self.room {
                    return Err(io::Error::other("full"));
                }
                self.parts.push(b.len());
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let issues: Vec<ReportIssue> = (0..40)
            .map(|n| {
                let mut is = rissue(n, 0, 0, "A", "/");
                is.evidence[0].response = Some(vec![b'x'; 50_000].into());
                is
            })
            .collect();
        for format in [ReportFormat::Html, ReportFormat::Xml] {
            let o = ReportOptions {
                format,
                responses: MessageMode::Full,
                ..Default::default()
            };
            let mut disk = Disk {
                parts: Vec::new(),
                room: usize::MAX,
            };
            let bytes = write_markup(&issues, &o, 0, &mut disk).unwrap().unwrap();
            assert_eq!(bytes, disk.parts.iter().sum::<usize>() as u64);
            assert!(bytes > 40 * 50_000, "{bytes}");
            assert!(disk.parts.iter().all(|n| *n < 200_000), "{:?}", disk.parts);
            let mut full = Disk {
                parts: Vec::new(),
                room: 300_000,
            };
            assert!(write_markup(&issues, &o, 0, &mut full).unwrap().is_err());
        }
    }

    #[test]
    fn knowledge_base_parses_burp_entries_and_falls_back() {
        let dir = std::env::temp_dir().join(format!(
            "wp-kb-{}-{}",
            std::process::id(),
            webprobe_core::util::now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("1_External.json"),
            r#"{"typeIndex":3146240,"name":"External service interaction (DNS)","description":"<p>d</p>","remediation":"<p>r</p>","references":[{"title":"T","url":"https://x/"}],"vulnerabilityClassifications":[]}"#,
        )
        .unwrap();
        std::fs::write(dir.join("ignore.txt"), "x").unwrap();
        let kb = KnowledgeBase::load_dir(&dir);
        std::fs::remove_dir_all(&dir).ok();
        let e = kb.lookup("external service interaction (dns)").unwrap();
        assert_eq!(e.type_index, 3146240);
        assert_eq!(
            e.references.as_deref(),
            Some("<ul><li><a href=\"https://x/\">T</a></li></ul>")
        );
        assert_eq!(e.classifications, None);
        assert!(kb.lookup("Unknown thing").is_none());
        // Missing directory = empty KB, no panic.
        assert!(
            KnowledgeBase::load_dir(Path::new("/nonexistent/wp-kb"))
                .entries
                .is_empty()
        );
    }

    #[test]
    fn build_attaches_latest_matching_history_entry() {
        let a = webprobe_core::net::HistEntry {
            id: 5,
            host: "shop.local".into(),
            port: 8443,
            https: true,
            path: "/login?x=1".into(),
            method: "POST".into(),
            req_raw: b"POST /login?x=1 HTTP/1.1\r\n\r\n".to_vec().into(),
            ip: "10.0.0.2".into(),
            ..Default::default()
        };
        let mut b = a.clone();
        b.id = 3;
        b.method = "GET".into();
        let issues = vec![issue(
            9,
            "medium",
            "Firm",
            "Password field with autocomplete enabled",
            "shop.local",
            "/login",
        )];
        let r = build_report_issues(&issues, &[b.into(), a.into()], &KnowledgeBase::default());
        assert_eq!(r[0].origin, "https://shop.local:8443");
        assert_eq!(r[0].ip, "10.0.0.2");
        assert_eq!(r[0].evidence[0].method, "POST");
        assert_eq!(r[0].type_index, EXTENSION_TYPE);
        assert_eq!(r[0].severity_label(), "Medium");
        // A manually generated issue keeps its type whatever it is called.
        let mut manual = issue(10, "low", "Certain", "SQL injection", "shop.local", "/");
        manual.type_id = webprobe_core::scan::issue_type_id("Manually generated issue");
        let r = build_report_issues(&[manual], &[], &KnowledgeBase::default());
        assert_eq!(r[0].type_index, 0x0800_8000);
        // No history: plain http origin, no evidence.
        let r = build_report_issues(&issues, &[], &KnowledgeBase::default());
        assert_eq!(r[0].origin, "http://shop.local");
        assert!(r[0].evidence.is_empty());
    }

    #[test]
    fn export_time_is_java_date_style() {
        assert_eq!(export_time(0), "Thu Jan 01 00:00:00 UTC 1970");
    }
}
