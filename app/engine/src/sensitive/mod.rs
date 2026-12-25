//! Sensitive data rules: a list of regular expressions the user keeps with
//! the project, run over the history on demand and over new traffic, in the
//! manner of the Sensitive Discoverer BApp. What a rule finds is listed
//! with the rule's name and where it was, recorded as an issue, and hidden
//! in reports.
//!
//! The list starts as WebProbe's own secret patterns (the ones the
//! JavaScript recon uses) and is the user's from the first edit on.
//!
//! Patterns come from the user and from imported files, so they are not
//! trusted to be cheap:
//! - a pattern longer than [`MAX_PATTERN_BYTES`], or whose compiled form
//!   is larger than [`COMPILED_LIMIT`], is refused with a reason;
//! - the regex engine does not backtrack, so a search takes time in
//!   proportion to the text, of which at most [`SCAN_MAX_BYTES`] of each
//!   part of a message are read;
//! - a rule that still takes longer than [`SLOW`] on one message is left
//!   out for the rest of the run, and the run says so.
//!
//! Nothing here runs on the thread that draws the window: compiling,
//! history runs and the follower of new traffic are all on workers.

mod run;

#[cfg(test)]
mod tests;

pub use run::{
    MATCHES_MAX, Match, RunControl, RunSummary, apply_file, clear, follow_new_traffic,
    left_out_live, matches, run_history, run_history_with, settle,
};

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use webprobe_support::sync::Mutex;

use crate::net::{Shared, tool_slot};

/// Most rules in a list.
pub const MAX_RULES: usize = 500;
/// The longest pattern taken.
pub const MAX_PATTERN_BYTES: usize = 4_096;
/// The largest compiled form of one pattern.
pub const COMPILED_LIMIT: usize = 1 << 20;
/// Most bytes of each part of a message a rule reads.
pub const SCAN_MAX_BYTES: usize = 2 << 20;
/// Most finds of one rule in one message.
pub const PER_MESSAGE_MAX: usize = 20;
/// Most characters of a find that are kept.
pub const VALUE_MAX: usize = 256;
/// A rule that takes longer than this on one message is left out of the
/// rest of the run.
pub const SLOW: Duration = Duration::from_secs(1);

/// A part of an exchange a rule can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    RequestLine,
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
}

impl Part {
    pub const ALL: [Part; 5] = [
        Part::RequestLine,
        Part::RequestHeaders,
        Part::RequestBody,
        Part::ResponseHeaders,
        Part::ResponseBody,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Part::RequestLine => "Request URL",
            Part::RequestHeaders => "Request headers",
            Part::RequestBody => "Request body",
            Part::ResponseHeaders => "Response headers",
            Part::ResponseBody => "Response body",
        }
    }
}

/// The parts of an exchange a rule reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sections {
    pub request_line: bool,
    pub request_headers: bool,
    pub request_body: bool,
    pub response_headers: bool,
    pub response_body: bool,
}

impl Default for Sections {
    /// Responses: what a server gives away.
    fn default() -> Self {
        Sections {
            request_line: false,
            request_headers: false,
            request_body: false,
            response_headers: true,
            response_body: true,
        }
    }
}

impl Sections {
    pub const EVERYTHING: Sections = Sections {
        request_line: true,
        request_headers: true,
        request_body: true,
        response_headers: true,
        response_body: true,
    };

    pub fn has(&self, part: Part) -> bool {
        match part {
            Part::RequestLine => self.request_line,
            Part::RequestHeaders => self.request_headers,
            Part::RequestBody => self.request_body,
            Part::ResponseHeaders => self.response_headers,
            Part::ResponseBody => self.response_body,
        }
    }

    pub fn flag(&mut self, part: Part) -> &mut bool {
        match part {
            Part::RequestLine => &mut self.request_line,
            Part::RequestHeaders => &mut self.request_headers,
            Part::RequestBody => &mut self.request_body,
            Part::ResponseHeaders => &mut self.response_headers,
            Part::ResponseBody => &mut self.response_body,
        }
    }
}

/// The severities an issue of a rule can have.
pub const SEVERITIES: [&str; 4] = ["info", "low", "medium", "high"];

/// One rule: a name and a regular expression. The find is the pattern's
/// first group when it has one, else the whole match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    pub enabled: bool,
    pub sections: Sections,
    /// The severity of the issue a find is recorded as.
    pub severity: String,
    /// Hide what the rule finds in reports.
    pub mask_in_reports: bool,
}

impl Default for Rule {
    fn default() -> Self {
        Rule {
            name: String::new(),
            pattern: String::new(),
            enabled: true,
            sections: Sections::default(),
            severity: "info".into(),
            mask_in_reports: true,
        }
    }
}

impl Rule {
    pub fn new(name: &str, pattern: &str) -> Self {
        Rule {
            name: name.to_string(),
            pattern: pattern.to_string(),
            ..Default::default()
        }
    }
}

/// The list every project starts with: the secret patterns of the
/// JavaScript recon, read in responses.
pub fn default_rules() -> Vec<Rule> {
    crate::js_recon::SECRET_RULES
        .iter()
        .map(|(name, pattern)| Rule::new(name, pattern))
        .collect()
}

/// What a project keeps.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectSensitive {
    /// The user's list; `None` until it is first edited, which means
    /// [`default_rules`].
    pub rules: Option<Vec<Rule>>,
    /// Run the rules over new traffic as it is recorded.
    pub live: bool,
    /// Read only exchanges the Target scope holds.
    pub in_scope_only: bool,
    /// Do not record finds as issues: list them only.
    pub no_issues: bool,
    /// The rules were run in this project at least once. Reports hide
    /// finds only for a project that uses the tool.
    pub used: bool,
}

impl ProjectSensitive {
    /// Nothing to write into a project file.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the project uses the tool: it has a list of its own, follows
    /// new traffic, or ran the rules before.
    pub fn in_use(&self) -> bool {
        self.rules.is_some() || self.live || self.used
    }

    /// The rules in force.
    pub fn rules(&self) -> Cow<'_, [Rule]> {
        match &self.rules {
            Some(rules) => Cow::Borrowed(rules),
            None => Cow::Owned(default_rules()),
        }
    }
}

/// Why a rule list was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("a rule needs a name")]
    NoName,
    #[error("rule \"{0}\": {1}")]
    Pattern(String, String),
    #[error("two rules are named \"{0}\"")]
    Duplicate(String),
    #[error("more than {MAX_RULES} rules")]
    TooMany,
    #[error("\"{0}\" is not a severity: info, low, medium or high")]
    Severity(String),
    #[error("{0}")]
    File(String),
}

/// A find with its middle hidden, for a list that may be read by others:
/// up to four characters of each end stay.
pub fn hidden(find: &str) -> String {
    crate::js_recon::mask(find)
}

/// Why a pattern was refused, in one line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PatternError(pub String);

/// Compile one pattern within the limits; the reason when it is refused.
pub fn compile_pattern(pattern: &str) -> Result<Regex, PatternError> {
    if pattern.trim().is_empty() {
        return Err(PatternError("the pattern is empty".into()));
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(PatternError(format!(
            "the pattern is longer than {MAX_PATTERN_BYTES} characters"
        )));
    }
    RegexBuilder::new(pattern)
        .size_limit(COMPILED_LIMIT)
        .dfa_size_limit(4 * COMPILED_LIMIT)
        .build()
        .map_err(|e| {
            PatternError(match e {
                regex::Error::CompiledTooBig(_) => format!(
                    "the pattern is too large once compiled (more than {} KiB): repeat less, or less of it",
                    COMPILED_LIMIT >> 10
                ),
                // The last line says what is wrong; the ones before draw it.
                other => other
                    .to_string()
                    .lines()
                    .last()
                    .unwrap_or("not a regular expression")
                    .trim_start_matches("error: ")
                    .to_string(),
            })
        })
}

/// Whether a list can be kept: names, severities, size, and every pattern
/// compiles. This compiles, so it is for workers, not for the window.
pub fn check(rules: &[Rule]) -> Result<(), RuleError> {
    if rules.len() > MAX_RULES {
        return Err(RuleError::TooMany);
    }
    let mut names = std::collections::HashSet::new();
    for rule in rules {
        let name = rule.name.trim();
        if name.is_empty() {
            return Err(RuleError::NoName);
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(RuleError::Duplicate(name.to_string()));
        }
        if !SEVERITIES.contains(&rule.severity.as_str()) {
            return Err(RuleError::Severity(rule.severity.clone()));
        }
        compile_pattern(&rule.pattern).map_err(|e| RuleError::Pattern(name.to_string(), e.0))?;
    }
    Ok(())
}

struct CompiledRule {
    rule: Rule,
    re: Regex,
}

/// A list ready to run: the enabled rules that compile, and why the others
/// do not.
#[derive(Default)]
pub struct Compiled {
    rules: Vec<CompiledRule>,
    /// (rule name, reason) for each enabled rule that was refused.
    pub problems: Vec<(String, String)>,
}

impl Compiled {
    pub fn of(rules: &[Rule]) -> Compiled {
        let mut out = Compiled::default();
        for rule in rules.iter().filter(|r| r.enabled).take(MAX_RULES) {
            match compile_pattern(&rule.pattern) {
                Ok(re) => out.rules.push(CompiledRule {
                    rule: rule.clone(),
                    re,
                }),
                Err(why) => out.problems.push((rule.name.clone(), why.0)),
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// One find in one exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub rule: String,
    pub severity: String,
    pub part: Part,
    /// What was found, cut at [`VALUE_MAX`] characters.
    pub value: String,
    /// Where it is in the stored request or response, when it was found in
    /// those bytes and not in a decoded copy of the body.
    pub range: Option<(usize, usize)>,
}

/// What a match of a rule stands for: its first group, or all of it.
fn find_of<'t>(caps: &regex::bytes::Captures<'t>) -> Option<regex::bytes::Match<'t>> {
    caps.get(1)
        .or_else(|| caps.get(0))
        .filter(|m| !m.is_empty())
}

/// The parts of an exchange as rules read them: each a slice, where it
/// starts in its message, and whether the slice is the message's own bytes.
struct Parts<'a> {
    request: [(&'a [u8], usize); 3],
    response_head: &'a [u8],
    response_body: Cow<'a, [u8]>,
    body_at: usize,
}

fn capped(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(SCAN_MAX_BYTES)]
}

impl<'a> Parts<'a> {
    fn of(request: &'a [u8], response: Option<&'a [u8]>) -> Self {
        let head = webprobe_support::util::parse_http(request)
            .head_len
            .min(request.len());
        let line = request[..head]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(head, |i| i + 1);
        let response = response.unwrap_or(&[]);
        let parts = webprobe_support::util::parse_http(response);
        let resp_head = parts.head_len.min(response.len());
        let header = |name: &str| {
            webprobe_support::util::get_header(&parts.headers, name).unwrap_or_default()
        };
        let coded = !header("content-encoding").is_empty()
            || header("transfer-encoding")
                .to_ascii_lowercase()
                .contains("chunked");
        let response_body = if coded {
            let mut plain = webprobe_codec::codec::decoded_body(response);
            plain.truncate(SCAN_MAX_BYTES);
            Cow::Owned(plain)
        } else {
            Cow::Borrowed(capped(&response[resp_head..]))
        };
        Parts {
            request: [
                (capped(&request[..line]), 0),
                (capped(&request[line..head]), line),
                (capped(&request[head..]), head),
            ],
            response_head: capped(&response[..resp_head]),
            response_body,
            body_at: resp_head,
        }
    }

    /// The text of `part`, and where it starts in its message when the
    /// text is the message's own.
    fn get(&self, part: Part) -> (&[u8], Option<usize>) {
        match part {
            Part::RequestLine => (self.request[0].0, Some(self.request[0].1)),
            Part::RequestHeaders => (self.request[1].0, Some(self.request[1].1)),
            Part::RequestBody => (self.request[2].0, Some(self.request[2].1)),
            Part::ResponseHeaders => (self.response_head, Some(0)),
            Part::ResponseBody => (
                &self.response_body,
                matches!(self.response_body, Cow::Borrowed(_)).then_some(self.body_at),
            ),
        }
    }
}

/// Runs a compiled list over exchanges, and keeps count of the time each
/// rule takes.
pub struct Scanner {
    compiled: Arc<Compiled>,
    /// For each rule, why it is left out from here on.
    off: Vec<Option<String>>,
    /// What one search may take before its rule is left out.
    slow: Duration,
}

impl Scanner {
    pub fn new(compiled: Arc<Compiled>) -> Self {
        Scanner {
            off: vec![None; compiled.rules.len()],
            compiled,
            slow: SLOW,
        }
    }

    /// The rules left out so far, each with the reason.
    pub fn left_out(&self) -> Vec<(String, String)> {
        self.compiled
            .rules
            .iter()
            .zip(&self.off)
            .filter_map(|(r, why)| Some((r.rule.name.clone(), why.clone()?)))
            .collect()
    }

    /// Everything the rules find in one exchange.
    pub fn scan(&mut self, request: &[u8], response: Option<&[u8]>) -> Vec<Hit> {
        let parts = Parts::of(request, response);
        let mut hits: Vec<Hit> = Vec::new();
        for (i, rule) in self.compiled.rules.iter().enumerate() {
            if self.off[i].is_some() {
                continue;
            }
            let begun = Instant::now();
            let mut found = 0;
            for part in Part::ALL {
                if !rule.rule.sections.has(part) || found >= PER_MESSAGE_MAX {
                    continue;
                }
                let (text, at) = parts.get(part);
                if text.is_empty() {
                    continue;
                }
                for caps in rule.re.captures_iter(text) {
                    let Some(m) = find_of(&caps) else {
                        continue;
                    };
                    let value: String = String::from_utf8_lossy(m.as_bytes())
                        .chars()
                        .take(VALUE_MAX)
                        .collect();
                    // The same value again in the same message says nothing new.
                    if hits
                        .iter()
                        .any(|h| h.rule == rule.rule.name && h.value == value)
                    {
                        continue;
                    }
                    hits.push(Hit {
                        rule: rule.rule.name.clone(),
                        severity: rule.rule.severity.clone(),
                        part,
                        value,
                        range: at.map(|at| (at + m.start(), at + m.end())),
                    });
                    found += 1;
                    if found >= PER_MESSAGE_MAX {
                        break;
                    }
                }
            }
            let took = begun.elapsed();
            if took > self.slow {
                self.off[i] = Some(format!(
                    "left out: it took {} ms on one message",
                    took.as_millis()
                ));
            }
        }
        hits
    }
}

/// Hides what the rules find, for reports: each find becomes as many
/// asterisks as it was long, so offsets and lengths around it stay true.
///
/// Hiding fails closed where reading may stop early. The whole of a text
/// is masked, not its first [`SCAN_MAX_BYTES`]; every rule is run on every
/// part of a message, whatever parts it reads when it searches; and a
/// find that opens a PEM block hides the block, not its first line.
pub struct Masker {
    compiled: Arc<Compiled>,
}

/// Where a find that begins a PEM block ends: after the END line, or at
/// the end of the text when there is none. `None` for any other find.
fn pem_end(text: &[u8], start: usize) -> Option<usize> {
    const BEGIN: &[u8] = b"-----BEGIN";
    const END: &[u8] = b"-----END";
    if !text[start..].starts_with(BEGIN) {
        return None;
    }
    let find = |from: usize, what: &[u8]| {
        webprobe_support::util::find_sub(&text[from..], what).map(|i| from + i)
    };
    let Some(end_line) = find(start + BEGIN.len(), END) else {
        return Some(text.len());
    };
    Some(match find(end_line + END.len(), b"-----") {
        Some(dashes) => dashes + 5,
        None => text.len(),
    })
}

impl Masker {
    /// A masker of the rules of `shared` that ask for it. `None` when no
    /// rule does, or when the project has not used the tool: a project
    /// that never ran a rule and has no list of its own gets its reports
    /// as it always did.
    pub fn of(shared: &Shared) -> Option<Masker> {
        let section = current(shared);
        if !section.in_use() {
            return None;
        }
        let rules: Vec<Rule> = section
            .rules()
            .iter()
            .filter(|r| r.enabled && r.mask_in_reports)
            .cloned()
            .collect();
        Masker::of_rules(&rules)
    }

    pub fn of_rules(rules: &[Rule]) -> Option<Masker> {
        let compiled = Compiled::of(rules);
        (!compiled.is_empty()).then(|| Masker {
            compiled: Arc::new(compiled),
        })
    }

    /// Hide the finds of every rule in `part`, which is `out[at..]` before
    /// any masking. Whether there was one.
    fn mask_part(&self, part: &[u8], out: &mut [u8], at: usize) -> bool {
        let mut any = false;
        for rule in &self.compiled.rules {
            for caps in rule.re.captures_iter(part) {
                if let Some(m) = find_of(&caps) {
                    let end = pem_end(part, m.start()).unwrap_or(m.end());
                    out[at + m.start()..at + end].fill(b'*');
                    any = true;
                }
            }
        }
        any
    }

    /// `text` with every find hidden; `None` when there is none.
    pub fn mask(&self, text: &[u8]) -> Option<Vec<u8>> {
        let mut out = text.to_vec();
        self.mask_part(text, &mut out, 0).then_some(out)
    }

    /// [`Self::mask`] for text.
    pub fn mask_text(&self, text: &str) -> Option<String> {
        self.mask(text.as_bytes())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// A message with its finds hidden; `None` when it has none. The
    /// rules are run on the parts the scanner runs them on (the first
    /// line, the headers, the body), so a pattern anchored to a part finds
    /// here what it found there. A body that is compressed or chunked is
    /// given decoded when it holds a find, under a head without the
    /// headers that said so, because the find is only readable there.
    pub fn mask_message(&self, message: &[u8]) -> Option<Vec<u8>> {
        let parts = webprobe_support::util::parse_http(message);
        let head_len = parts.head_len.min(message.len());
        let line = message[..head_len]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(head_len, |i| i + 1);
        let mut out = message.to_vec();
        let mut any = self.mask_part(&message[..line], &mut out, 0);
        any |= self.mask_part(&message[line..head_len], &mut out, line);
        let coded = webprobe_support::util::get_header(&parts.headers, "content-encoding")
            .is_some()
            || webprobe_support::util::get_header(&parts.headers, "transfer-encoding")
                .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        if !coded {
            any |= self.mask_part(&message[head_len..], &mut out, head_len);
            return any.then_some(out);
        }
        // The head is masked whatever the body holds.
        let Some(body) = self.mask(&webprobe_codec::codec::decoded_body(message)) else {
            return any.then_some(out);
        };
        let head = String::from_utf8_lossy(&out[..head_len]).into_owned();
        let mut rebuilt = String::new();
        for line in head.lines().filter(|l| !l.is_empty()) {
            let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
            match name.as_str() {
                "content-encoding" | "transfer-encoding" => {}
                "content-length" => {
                    rebuilt.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                _ => {
                    rebuilt.push_str(line);
                    rebuilt.push_str("\r\n");
                }
            }
        }
        rebuilt.push_str("\r\n");
        let mut out = rebuilt.into_bytes();
        out.extend(body);
        Some(out)
    }
}

/// What the slot holds. Public only because the slot derefs to it.
#[derive(Default)]
pub struct Live {
    section: Mutex<Arc<ProjectSensitive>>,
    revision: AtomicU64,
    run: run::State,
}

tool_slot!(
    /// The rules in force and what they found, as a tool-state slot of
    /// `Shared`.
    pub SensitiveStore(Live)
);

impl SensitiveStore {
    pub fn section(&self) -> Arc<ProjectSensitive> {
        self.section.lock().clone()
    }

    /// Change the section in one step.
    pub fn update(&self, change: impl FnOnce(&mut ProjectSensitive)) {
        let mut held = self.section.lock();
        let before = held.clone();
        change(Arc::make_mut(&mut held));
        if *before != **held {
            self.revision.fetch_add(1, Ordering::SeqCst);
        }
    }
}

pub fn store(shared: &Shared) -> SensitiveStore {
    shared.tool_state.get_or_insert()
}

/// The section in force.
pub fn current(shared: &Shared) -> Arc<ProjectSensitive> {
    store(shared).section()
}

/// A number that grows with every change of the section.
pub fn revision(shared: &Shared) -> u64 {
    store(shared).revision.load(Ordering::SeqCst)
}

/// Put `section` in force (a project being opened), and forget the finds of
/// the project before. Whoever holds the session as an `Arc` calls
/// [`follow_new_traffic`] after it, which starts the follower when the
/// section asks for one.
pub fn replace(shared: &Shared, section: ProjectSensitive) {
    store(shared).update(|s| *s = section);
    clear(shared);
}

/// Keep a new rule list, checked first. For workers: it compiles.
pub fn set_rules(shared: &Shared, rules: Vec<Rule>) -> Result<(), RuleError> {
    check(&rules)?;
    store(shared).update(|s| s.rules = Some(rules));
    Ok(())
}

/// Rules from a file's text: a JSON list of rules (`name`, `pattern`, and
/// optionally `enabled`, `sections`, `severity`, `mask_in_reports`), or
/// the BApp's own list form, `[{"description": ..., "regex": ...}]`, or
/// lines of `name<TAB>pattern`.
pub fn parse_rules(text: &str) -> Result<Vec<Rule>, RuleError> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let rules: Vec<Rule> = if text.starts_with('[') {
        let rows: Vec<serde_json::Value> = serde_json::from_str(text)
            .map_err(|e| RuleError::File(format!("not a rule list: {e}")))?;
        rows.into_iter()
            .map(|mut row| {
                // The BApp's field names.
                if let Some(o) = row.as_object_mut() {
                    for (theirs, ours) in [("description", "name"), ("regex", "pattern")] {
                        if !o.contains_key(ours)
                            && let Some(v) = o.remove(theirs)
                        {
                            o.insert(ours.into(), v);
                        }
                    }
                    o.retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "name"
                                | "pattern"
                                | "enabled"
                                | "sections"
                                | "severity"
                                | "mask_in_reports"
                        )
                    });
                }
                serde_json::from_value(row).map_err(|e| RuleError::File(format!("not a rule: {e}")))
            })
            .collect::<Result<_, _>>()?
    } else {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|line| {
                line.split_once('\t')
                    .map(|(name, pattern)| Rule::new(name.trim(), pattern.trim()))
                    .ok_or_else(|| {
                        RuleError::File(format!("a line is not name<TAB>pattern: {line}"))
                    })
            })
            .collect::<Result<_, _>>()?
    };
    check(&rules)?;
    Ok(rules)
}
