//! Match-and-replace rules for HTTP messages.
//!
//! The scope names and order come from the Burp Suite reference tree; the rule
//! defaults are verified in live build 52685 `burp.Zmo7.<init>` (`0007`–`0016`).
//! Matching is literal byte matching
//! unless the rule is marked as a regular expression, and ignores the case of
//! ASCII letters either way. Literal replacements
//! operate directly on bytes, so non-UTF-8 bodies and other binary data are
//! preserved outside the replaced spans.

use std::borrow::Cow;
use std::ops::Range;

use regex::bytes::{Regex, RegexBuilder};
use webprobe_support::util::java_replacement;

/// A rule's regex as Burp's Java engine reads it against an ISO-8859-1
/// view of the message: `.` and classes work on bytes, so binary bodies
/// match (`(?-u)`); a non-ASCII literal in the pattern still matches its
/// UTF-8 bytes. Case does not count and `.` matches a line end too, unless
/// the pattern says `(?-i)` or `(?-s)`.
fn compile(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .ok()
}

/// What finds the matches of `rule`. `None` without a match text, or with an
/// expression that is not valid.
fn finder(rule: &MrRule) -> Option<Regex> {
    if rule.match_.is_empty() {
        None
    } else if rule.is_regex {
        compile(&rule.match_)
    } else {
        compile(&regex::escape(&rule.match_))
    }
}

/// The part of an HTTP message a rule edits.
///
/// Header scopes cover the header lines after the first line. Parameter
/// scopes cover the names or values of query-string parameters and of
/// `application/x-www-form-urlencoded` request-body parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MrScope {
    RequestHeader,
    RequestBody,
    ResponseHeader,
    ResponseBody,
    RequestParamName,
    RequestParamValue,
    RequestFirstLine,
}

impl MrScope {
    /// Scopes in the order used by Burp's HTTP match/replace editor.
    pub const ALL: [MrScope; 7] = [
        MrScope::RequestHeader,
        MrScope::RequestBody,
        MrScope::ResponseHeader,
        MrScope::ResponseBody,
        MrScope::RequestParamName,
        MrScope::RequestParamValue,
        MrScope::RequestFirstLine,
    ];

    /// Display name used by Burp's direction selector.
    pub const fn label(self) -> &'static str {
        match self {
            MrScope::RequestHeader => "Request header",
            MrScope::RequestBody => "Request body",
            MrScope::ResponseHeader => "Response header",
            MrScope::ResponseBody => "Response body",
            MrScope::RequestParamName => "Request param name",
            MrScope::RequestParamValue => "Request param value",
            MrScope::RequestFirstLine => "Request first line",
        }
    }

    /// True for scopes that edit requests rather than responses.
    pub const fn is_request(self) -> bool {
        match self {
            MrScope::RequestHeader
            | MrScope::RequestBody
            | MrScope::RequestParamName
            | MrScope::RequestParamValue
            | MrScope::RequestFirstLine => true,
            MrScope::ResponseHeader | MrScope::ResponseBody => false,
        }
    }

    /// The scopes a request-rule (or response-rule) list can use: the
    /// lists are applied to one side only, so a scope of the other side
    /// would never apply.
    pub fn for_side(request_side: bool) -> Vec<MrScope> {
        Self::ALL
            .into_iter()
            .filter(|s| s.is_request() == request_side)
            .collect()
    }

    /// Default scope for a newly added request or response rule.
    pub const fn default_for(request_side: bool) -> Self {
        if request_side {
            MrScope::RequestHeader
        } else {
            MrScope::ResponseHeader
        }
    }
}

/// One match-and-replace rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MrRule {
    pub enabled: bool,
    pub match_: String,
    pub replacement: String,
    pub is_regex: bool,
    pub comment: String,
    pub scope: MrScope,
    /// #1191: Script mode. A Java Bambda that edits the message: it gets
    /// `requestResponse` and `utilities` and returns the `HttpRequest` (a
    /// rule in the request list) or the `HttpResponse` (response list).
    /// `None` is Settings mode. Run by the [`ScriptRunner`] the engine
    /// registers, and only once the user has trusted its source.
    pub script: Option<String>,
}

/// Where a message is going, for Script-mode rules: the target and, for a
/// response, the request it answers.
#[derive(Clone, Copy, Debug)]
pub struct MessageContext<'a> {
    pub host: &'a str,
    pub port: u16,
    pub secure: bool,
    pub request: Option<&'a [u8]>,
}

/// Runs a Script-mode rule's `source` on `message` (a response when
/// `response`); `None` leaves the message as it is (not trusted, no JDK,
/// the script failed or returned null).
pub type ScriptRunner = fn(
    source: &str,
    message: &[u8],
    response: bool,
    ctx: Option<&MessageContext>,
) -> Option<Vec<u8>>;

static SCRIPT_RUNNER: std::sync::OnceLock<ScriptRunner> = std::sync::OnceLock::new();

/// Set the runner for Script-mode rules (the engine does, once). Without
/// one, Script-mode rules change nothing.
pub fn register_script_runner(runner: ScriptRunner) {
    let _ = SCRIPT_RUNNER.set(runner);
}

/// Another way to make the text a Settings-mode rule puts in a message
/// than taking its replacement as written: the engine's conversion tags.
pub trait Replacements {
    /// Read the replacement of `rule`, which is number `at` (from 0) in its
    /// list. Asked once for a message the rule matches. `None` when the
    /// replacement cannot be read: the rule then changes nothing.
    fn read<'a>(&'a self, at: usize, rule: &'a MrRule) -> Option<Box<dyn Made + 'a>>;
}

/// A replacement that was read, made once for each match.
pub trait Made {
    /// The replacement as it goes into the message. `fill` writes one run
    /// of the replacement's plain text with its blanks filled (the groups of
    /// a regex match); what it writes did not come from the user. `None`
    /// when the text cannot be made: the rule then changes nothing.
    fn make(&self, fill: &dyn Fn(&[u8], &mut Vec<u8>)) -> Option<Vec<u8>>;
}

/// A rule's replacement, and how it is made.
struct Replacement<'a> {
    rule: &'a MrRule,
    at: usize,
    text: &'a [u8],
    made: Option<&'a dyn Replacements>,
    read: std::cell::OnceCell<Option<Box<dyn Made + 'a>>>,
    /// It could not be read, or not be made for one of the matches.
    failed: std::cell::Cell<bool>,
    /// What was made for a literal rule: the same for every match.
    literal: std::cell::OnceCell<Option<Vec<u8>>>,
}

impl<'a> Replacement<'a> {
    fn new(rule: &'a MrRule, at: usize, made: Option<&'a dyn Replacements>) -> Self {
        Self {
            rule,
            at,
            text: rule.replacement.as_bytes(),
            made,
            read: std::cell::OnceCell::new(),
            failed: std::cell::Cell::new(false),
            literal: std::cell::OnceCell::new(),
        }
    }

    /// The replacement as `made` read it; `None` when there is no `made`
    /// or it could not read it.
    fn reader(&self) -> Option<&(dyn Made + 'a)> {
        let made = self.made?;
        let read = self.read.get_or_init(|| made.read(self.at, self.rule));
        if read.is_none() {
            self.failed.set(true);
        }
        read.as_deref()
    }

    /// One match's replacement, its blanks filled by `fill`.
    fn make(&self, fill: &dyn Fn(&[u8], &mut Vec<u8>)) -> Option<Vec<u8>> {
        let made = self.reader().and_then(|read| read.make(fill));
        if made.is_none() {
            self.failed.set(true);
        }
        made
    }

    /// The replacement with no blank to fill; `None` when it cannot be made.
    fn whole(&self) -> Option<&[u8]> {
        if self.made.is_none() {
            return Some(self.text);
        }
        self.literal
            .get_or_init(|| self.make(&|run, out| out.extend_from_slice(run)))
            .as_deref()
    }
}

impl MrRule {
    /// New enabled literal rule with empty match, replacement, and comment.
    pub fn new(scope: MrScope) -> Self {
        Self {
            enabled: true,
            match_: String::new(),
            replacement: String::new(),
            is_regex: false,
            comment: String::new(),
            scope,
            script: None,
        }
    }

    /// New enabled literal rule with the default scope for one message side.
    pub fn default_for(request_side: bool) -> Self {
        Self::new(MrScope::default_for(request_side))
    }

    /// True when the rule will be considered by [`apply_rules`]: a match
    /// expression, or (header scopes) an empty match with a replacement,
    /// which adds that header as Burp does.
    pub fn is_active(&self) -> bool {
        if let Some(script) = &self.script {
            return self.enabled && !script.trim().is_empty();
        }
        self.enabled && (!self.match_.is_empty() || self.adds_header()) && self.pattern_is_valid()
    }

    /// An empty match on a header scope with a replacement: Burp adds the
    /// replacement as a new header line.
    pub fn adds_header(&self) -> bool {
        self.match_.is_empty()
            && !self.replacement.is_empty()
            && matches!(self.scope, MrScope::RequestHeader | MrScope::ResponseHeader)
    }

    /// Empty patterns are valid. Invalid regexes are rejected.
    pub fn pattern_is_valid(&self) -> bool {
        self.match_.is_empty() || finder(self).is_some()
    }
}

impl Default for MrRule {
    fn default() -> Self {
        Self::new(MrScope::RequestHeader)
    }
}

/// Apply every enabled rule to `bytes`, in order, each rule seeing the result
/// of the previous one. Empty patterns, invalid regexes, and rules whose scope
/// belongs to the other side of the message are skipped.
///
/// When a body or parameter rule changed the message, Content-Length is
/// restamped to the new body length (as Burp does), unless the message is
/// chunked or never had a body.
pub fn apply_rules(bytes: &[u8], rules: &[MrRule]) -> Vec<u8> {
    apply_with(bytes, rules.iter().map(|r| (r, None)), None, None)
}

/// A rule list with each match compiled once, when the list is edited.
/// [`apply`](Self::apply) never compiles during a message.
#[derive(Clone, Default)]
pub struct CompiledMrRules {
    rules: Vec<MrRule>,
    regexes: Vec<Option<Regex>>,
}

impl CompiledMrRules {
    pub fn new(rules: Vec<MrRule>) -> Self {
        let regexes = rules
            .iter()
            .map(|r| r.enabled.then(|| finder(r)).flatten())
            .collect();
        Self { rules, regexes }
    }

    pub fn rules(&self) -> &[MrRule] {
        &self.rules
    }

    pub fn into_rules(self) -> Vec<MrRule> {
        self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn apply(&self, bytes: &[u8]) -> Vec<u8> {
        self.apply_ctx(bytes, None, None)
    }

    /// As [`apply`](Self::apply), telling Script-mode rules where the
    /// message goes (and, for a response, its request).
    pub fn apply_in(&self, bytes: &[u8], ctx: &MessageContext) -> Vec<u8> {
        self.apply_ctx(bytes, Some(ctx), None)
    }

    /// As [`apply_in`](Self::apply_in), with the replacements of the
    /// Settings-mode rules made by `made` when there is one.
    pub fn apply_made(
        &self,
        bytes: &[u8],
        ctx: &MessageContext,
        made: Option<&dyn Replacements>,
    ) -> Vec<u8> {
        self.apply_ctx(bytes, Some(ctx), made)
    }

    fn apply_ctx(
        &self,
        bytes: &[u8],
        ctx: Option<&MessageContext>,
        made: Option<&dyn Replacements>,
    ) -> Vec<u8> {
        apply_with(
            bytes,
            self.rules
                .iter()
                .zip(&self.regexes)
                .map(|(r, re)| (r, re.as_ref())),
            ctx,
            made,
        )
    }
}

impl std::ops::Deref for CompiledMrRules {
    type Target = [MrRule];

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl From<Vec<MrRule>> for CompiledMrRules {
    fn from(rules: Vec<MrRule>) -> Self {
        Self::new(rules)
    }
}

fn apply_with<'a>(
    bytes: &[u8],
    rules: impl Iterator<Item = (&'a MrRule, Option<&'a Regex>)>,
    ctx: Option<&MessageContext>,
    made: Option<&dyn Replacements>,
) -> Vec<u8> {
    let mut current: Option<Vec<u8>> = None;
    let mut body_edited = false;
    for (at, (rule, precompiled)) in rules.enumerate() {
        let input = current.as_deref().unwrap_or(bytes);
        if let Some(next) = apply_rule_with(input, (at, rule), precompiled, ctx, made) {
            // A script returns the whole message as Montoya built it.
            body_edited |= rule.script.is_none()
                && matches!(
                    rule.scope,
                    MrScope::RequestBody
                        | MrScope::ResponseBody
                        | MrScope::RequestParamName
                        | MrScope::RequestParamValue
                );
            current = Some(next);
        }
    }
    match current {
        Some(out) if body_edited => webprobe_support::util::update_content_length(&out),
        Some(out) => out,
        None => bytes.to_vec(),
    }
}

/// A span of a message, and what goes in its place.
pub type MessageEdit = (Range<usize>, Vec<u8>);

/// The matches of `pattern` anywhere in `message` (the request line, the
/// headers or the body, as in Burp's session rule action "Replace matching
/// parts of the request") and what goes in the place of each, in order.
/// Literal text and, with `is_regex`, an expression are read as in
/// [`MrRule`], in any case, but over the whole message: `.` stops at either
/// byte of a line end, so that `X-Id: .*` is one header and not the rest of
/// the request. An expression that means more begins with `(?s)`.
pub fn edits_in_message(
    message: &[u8],
    (pattern, is_regex): (&str, bool),
    replacement: &str,
) -> Result<Vec<MessageEdit>, &'static str> {
    if pattern.is_empty() {
        return Ok(Vec::new());
    }
    let build = |pattern: &str| {
        let mut builder = RegexBuilder::new(pattern);
        builder
            .unicode(false)
            .crlf(true)
            .case_insensitive(true)
            .build()
            .ok()
    };
    let (regex, replacement) = if is_regex {
        let regex = build(pattern).ok_or("the expression to match is not valid")?;
        let replacement = java_replacement(replacement, regex.captures_len());
        (regex, replacement)
    } else {
        let regex = build(&regex::escape(pattern)).ok_or("the text to match is too long")?;
        (regex, replacement.replace('$', "$$"))
    };
    let edits = regex.captures_iter(message).filter_map(|found| {
        let mut text = Vec::new();
        found.expand(replacement.as_bytes(), &mut text);
        Some((found.get(0)?.range(), text))
    });
    Ok(edits.collect())
}

/// An edit of a rule list from the rules table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleEdit {
    Add,
    Remove(usize),
    MoveUp(usize),
    MoveDown(usize),
}

/// Apply one table edit. A new rule gets the side's default scope; moves
/// at the ends and out-of-range indexes do nothing.
pub fn edit_rules(rules: &mut Vec<MrRule>, edit: RuleEdit, request_side: bool) {
    match edit {
        RuleEdit::Add => rules.push(MrRule::default_for(request_side)),
        RuleEdit::Remove(i) if i < rules.len() => {
            rules.remove(i);
        }
        RuleEdit::MoveUp(i) if i > 0 && i < rules.len() => rules.swap(i, i - 1),
        RuleEdit::MoveDown(i) if i + 1 < rules.len() => rules.swap(i, i + 1),
        _ => {}
    }
}

struct HttpParts {
    first_line_end: usize,
    header_start: usize,
    header_end: usize,
    body_start: usize,
    is_response: bool,
}

struct Edit {
    start: usize,
    end: usize,
    replacement: Vec<u8>,
}

/// Finds a rule's matches. Only an expression has groups to put into the
/// replacement.
enum MatchEngine {
    Literal(Regex),
    Regex(Regex),
}

impl MatchEngine {
    fn new(rule: &MrRule, precompiled: Option<&Regex>) -> Option<Self> {
        let finder = match precompiled {
            Some(ready) => ready.clone(),
            None => finder(rule)?,
        };
        Some(if rule.is_regex {
            MatchEngine::Regex(finder)
        } else {
            MatchEngine::Literal(finder)
        })
    }
}

fn apply_rule_with(
    bytes: &[u8],
    (at, rule): (usize, &MrRule),
    precompiled: Option<&Regex>,
    ctx: Option<&MessageContext>,
    made: Option<&dyn Replacements>,
) -> Option<Vec<u8>> {
    if !rule.enabled {
        return None;
    }
    let parts = parse_http(bytes);
    if rule.scope.is_request() == parts.is_response {
        return None;
    }
    if let Some(source) = &rule.script {
        if source.trim().is_empty() {
            return None;
        }
        let run = SCRIPT_RUNNER.get()?;
        return run(source, bytes, parts.is_response, ctx).filter(|out| out != bytes);
    }
    let replacement = Replacement::new(rule, at, made);
    if rule.adds_header() {
        return Some(add_header(bytes, &parts, replacement.whole()?));
    }
    let engine = MatchEngine::new(rule, precompiled)?;

    let out = match rule.scope {
        MrScope::RequestFirstLine => {
            replace_target(&bytes[..parts.first_line_end], &engine, &replacement)
                .map(|replaced| replace_span(bytes, 0, parts.first_line_end, &replaced))
        }
        MrScope::RequestHeader | MrScope::ResponseHeader => {
            apply_header(bytes, &parts, &engine, &replacement)
        }
        MrScope::RequestBody | MrScope::ResponseBody => {
            if parts.body_start >= bytes.len() {
                return None;
            }
            replace_target(&bytes[parts.body_start..], &engine, &replacement)
                .map(|replaced| replace_span(bytes, parts.body_start, bytes.len(), &replaced))
        }
        MrScope::RequestParamName | MrScope::RequestParamValue => apply_params(
            bytes,
            &parts,
            rule.scope == MrScope::RequestParamName,
            &engine,
            &replacement,
        ),
    };
    // A replacement that could not be made for one match is put nowhere.
    out.filter(|_| !replacement.failed.get())
}

fn replace_target(
    target: &[u8],
    engine: &MatchEngine,
    replacement: &Replacement<'_>,
) -> Option<Vec<u8>> {
    let groups = |run: &[u8], regex: &Regex| {
        java_replacement(&String::from_utf8_lossy(run), regex.captures_len())
    };
    let replaced = match (engine, replacement.made) {
        (MatchEngine::Literal(text), _) => {
            // Made once, and only for a message the rule matches.
            if !text.is_match(target) {
                return None;
            }
            text.replace_all(target, regex::bytes::NoExpand(replacement.whole()?))
        }
        (MatchEngine::Regex(regex), None) => {
            regex.replace_all(target, groups(replacement.text, regex).as_bytes())
        }
        (MatchEngine::Regex(regex), Some(_)) => {
            // Read once, and only for a message the rule matches.
            if !regex.is_match(target) {
                return None;
            }
            replacement.reader()?;
            regex.replace_all(target, |found: &regex::bytes::Captures<'_>| {
                // The groups are filled into the plain text only, after the
                // replacement was read: a group is never read as part of it.
                let fill = |run: &[u8], out: &mut Vec<u8>| {
                    found.expand(groups(run, regex).as_bytes(), out);
                };
                replacement.make(&fill).unwrap_or_else(|| found[0].to_vec())
            })
        }
    };
    match replaced {
        Cow::Owned(bytes) => Some(bytes),
        Cow::Borrowed(_) => None,
    }
}

fn apply_header(
    bytes: &[u8],
    parts: &HttpParts,
    engine: &MatchEngine,
    replacement: &Replacement<'_>,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..parts.header_start]);

    let mut changed = false;
    let mut rest = parts.header_end;
    let mut pos = parts.header_start;
    while pos < parts.header_end {
        let (content_end, next) = line_bounds(bytes, pos, parts.header_end);
        let line = &bytes[pos..content_end];

        match replace_target(line, engine, replacement) {
            Some(replaced) if replaced.is_empty() => {
                // As in Burp, replacing a whole header line with an empty
                // string removes that header line, including its line ending.
                changed = true;
                if next >= parts.header_end {
                    // The last line's ending stands before the blank line,
                    // outside the header block (#1813).
                    rest += line_ending(&bytes[rest..]);
                }
            }
            Some(replaced) => {
                out.extend_from_slice(&replaced);
                out.extend_from_slice(&bytes[content_end..next]);
                changed = true;
            }
            None => {
                out.extend_from_slice(line);
                out.extend_from_slice(&bytes[content_end..next]);
            }
        }
        pos = next;
    }

    out.extend_from_slice(&bytes[rest..]);
    if changed { Some(out) } else { None }
}

/// How many bytes the line ending at the start of `bytes` has.
fn line_ending(bytes: &[u8]) -> usize {
    if bytes.starts_with(b"\r\n") {
        2
    } else {
        usize::from(bytes.starts_with(b"\n"))
    }
}

/// Append `line` as the last header line, with the message's line ending.
fn add_header(bytes: &[u8], parts: &HttpParts, line: &[u8]) -> Vec<u8> {
    let crlf = bytes[..parts.header_start].ends_with(b"\r\n")
        || parts.header_start == parts.first_line_end;
    let eol: &[u8] = if crlf { b"\r\n" } else { b"\n" };
    let mut out = Vec::with_capacity(bytes.len() + line.len() + 2);
    if parts.header_start == parts.first_line_end && parts.header_end == bytes.len() {
        // A bare first line: end it, add the header and the blank line.
        out.extend_from_slice(&bytes[..parts.first_line_end]);
        out.extend_from_slice(eol);
        out.extend_from_slice(line);
        out.extend_from_slice(eol);
        out.extend_from_slice(eol);
        return out;
    }
    out.extend_from_slice(&bytes[..parts.header_end]);
    if parts.header_end > parts.header_start {
        out.extend_from_slice(eol);
    }
    out.extend_from_slice(line);
    if parts.header_end == parts.header_start {
        out.extend_from_slice(eol);
    }
    out.extend_from_slice(&bytes[parts.header_end..]);
    out
}

fn apply_params(
    bytes: &[u8],
    parts: &HttpParts,
    want_name: bool,
    engine: &MatchEngine,
    replacement: &Replacement<'_>,
) -> Option<Vec<u8>> {
    if parts.is_response {
        return None;
    }

    let mut edits: Vec<Edit> = Vec::new();
    let first_line = &bytes[..parts.first_line_end];

    if let Some(target_range) = request_target_range(first_line) {
        let target = &first_line[target_range.clone()];
        if let Some(query_mark) = target.iter().position(|&b| b == b'?') {
            collect_param_edits(
                &target[query_mark + 1..],
                target_range.start + query_mark + 1,
                want_name,
                engine,
                replacement,
                &mut edits,
            );
        }
    }

    if header_is_form_urlencoded(bytes, parts) && parts.body_start < bytes.len() {
        collect_param_edits(
            &bytes[parts.body_start..],
            parts.body_start,
            want_name,
            engine,
            replacement,
            &mut edits,
        );
    }

    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|edit| edit.start);
    Some(apply_edits(bytes, &edits))
}

fn collect_param_edits(
    pairs: &[u8],
    base_offset: usize,
    want_name: bool,
    engine: &MatchEngine,
    replacement: &Replacement<'_>,
    edits: &mut Vec<Edit>,
) {
    let mut start = 0;
    loop {
        let end = pairs[start..]
            .iter()
            .position(|&b| b == b'&')
            .map(|offset| start + offset)
            .unwrap_or(pairs.len());

        if end > start {
            let equals = pairs[start..end].iter().position(|&b| b == b'=');
            let range = if want_name {
                match equals {
                    Some(offset) => start..start + offset,
                    None => start..end,
                }
            } else {
                match equals {
                    Some(offset) => start + offset + 1..end,
                    None => end..end,
                }
            };

            if range.end > range.start
                && let Some(replaced) = replace_target(&pairs[range.clone()], engine, replacement)
            {
                edits.push(Edit {
                    start: base_offset + range.start,
                    end: base_offset + range.end,
                    replacement: replaced,
                });
            }
        }

        if end >= pairs.len() {
            break;
        }
        start = end + 1;
    }
}

fn apply_edits(bytes: &[u8], edits: &[Edit]) -> Vec<u8> {
    let extra: usize = edits.iter().map(|edit| edit.replacement.len()).sum();
    let mut out = Vec::with_capacity(bytes.len().saturating_add(extra));
    let mut pos = 0;

    for edit in edits {
        if edit.start < pos || edit.end < edit.start || edit.end > bytes.len() {
            continue;
        }
        out.extend_from_slice(&bytes[pos..edit.start]);
        out.extend_from_slice(&edit.replacement);
        pos = edit.end;
    }

    out.extend_from_slice(&bytes[pos..]);
    out
}

fn replace_span(bytes: &[u8], start: usize, end: usize, replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        bytes
            .len()
            .saturating_sub(end.saturating_sub(start))
            .saturating_add(replacement.len()),
    );
    out.extend_from_slice(&bytes[..start]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&bytes[end..]);
    out
}

fn parse_http(bytes: &[u8]) -> HttpParts {
    let first_line_end = match bytes.iter().position(|&b| b == b'\n') {
        Some(newline) => {
            if newline > 0 && bytes[newline - 1] == b'\r' {
                newline - 1
            } else {
                newline
            }
        }
        None => bytes.len(),
    };

    let header_start = {
        let mut after = first_line_end;
        if after < bytes.len() && bytes[after] == b'\r' {
            if after + 1 < bytes.len() && bytes[after + 1] == b'\n' {
                after += 2;
            }
        } else if after < bytes.len() && bytes[after] == b'\n' {
            after += 1;
        }
        after
    };

    let (header_end, body_start) = if header_start < bytes.len() {
        match (bytes[header_start], bytes.get(header_start + 1)) {
            (b'\r', Some(b'\n')) => (header_start, header_start + 2),
            (b'\n', _) => (header_start, header_start + 1),
            _ => {
                let rest = &bytes[header_start..];
                if let Some(offset) = find_subslice(rest, b"\r\n\r\n") {
                    (header_start + offset, header_start + offset + 4)
                } else if let Some(offset) = find_subslice(rest, b"\n\n") {
                    (header_start + offset, header_start + offset + 2)
                } else {
                    (bytes.len(), bytes.len())
                }
            }
        }
    } else {
        (bytes.len(), bytes.len())
    };

    HttpParts {
        first_line_end,
        header_start,
        header_end,
        body_start,
        is_response: starts_with_ignore_ascii_case(&bytes[..first_line_end], b"HTTP/"),
    }
}

fn line_bounds(bytes: &[u8], start: usize, limit: usize) -> (usize, usize) {
    if start >= limit {
        return (limit, limit);
    }
    match bytes[start..limit].iter().position(|&b| b == b'\n') {
        Some(offset) => {
            let newline = start + offset;
            let content_end = if newline > start && bytes[newline - 1] == b'\r' {
                newline - 1
            } else {
                newline
            };
            (content_end, newline + 1)
        }
        None => (limit, limit),
    }
}

fn header_is_form_urlencoded(bytes: &[u8], parts: &HttpParts) -> bool {
    let Some(value) = header_value(bytes, parts, b"content-type") else {
        return false;
    };
    let media_type = value.split(|&b| b == b';').next().unwrap_or(value);
    trim_ascii_ws(media_type).eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
}

fn header_value<'a>(bytes: &'a [u8], parts: &HttpParts, name: &[u8]) -> Option<&'a [u8]> {
    let mut pos = parts.header_start;
    while pos < parts.header_end {
        let (content_end, next) = line_bounds(bytes, pos, parts.header_end);
        let line = &bytes[pos..content_end];
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && trim_ascii_ws(&line[..colon]).eq_ignore_ascii_case(name)
        {
            return Some(trim_ascii_ws(&line[colon + 1..]));
        }
        pos = next;
    }
    None
}

fn request_target_range(first_line: &[u8]) -> Option<Range<usize>> {
    let mut pos = 0;
    while pos < first_line.len() && is_http_space(first_line[pos]) {
        pos += 1;
    }
    while pos < first_line.len() && !is_http_space(first_line[pos]) {
        pos += 1;
    }
    while pos < first_line.len() && is_http_space(first_line[pos]) {
        pos += 1;
    }

    let start = pos;
    while pos < first_line.len() && !is_http_space(first_line[pos]) {
        pos += 1;
    }
    if start == pos { None } else { Some(start..pos) }
}

fn trim_ascii_ws(mut value: &[u8]) -> &[u8] {
    while let Some((first, rest)) = value.split_first() {
        if first.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = value.split_last() {
        if last.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    value
}

fn is_http_space(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }

    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut at = 0;
    while at <= last_start {
        if haystack[at] == first && &haystack[at..at + needle.len()] == needle {
            return Some(at);
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(scope: MrScope, m: &str, r: &str, regex: bool) -> MrRule {
        MrRule {
            match_: m.into(),
            replacement: r.into(),
            is_regex: regex,
            ..MrRule::new(scope)
        }
    }

    fn apply(msg: &[u8], rules: &[MrRule]) -> String {
        String::from_utf8_lossy(&apply_rules(msg, rules)).into_owned()
    }

    const REQ: &[u8] = b"POST /p?a=1&token=old HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&pw=old";
    const RESP: &[u8] =
        b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 11\r\n\r\nhello world";

    #[test]
    fn each_scope_edits_only_its_part() {
        // Headers, not the body or first line.
        let out = apply(
            REQ,
            &[rule(
                MrScope::RequestHeader,
                "Mozilla/5.0",
                "WebProbe",
                false,
            )],
        );
        assert!(out.contains("User-Agent: WebProbe\r\n") && out.ends_with("pw=old"));
        assert_eq!(
            apply(REQ, &[rule(MrScope::RequestHeader, "POST", "GET", false)]),
            String::from_utf8_lossy(REQ),
            "first line is not a header"
        );
        // First line only.
        assert!(
            apply(
                REQ,
                &[rule(
                    MrScope::RequestFirstLine,
                    "HTTP/1.1",
                    "HTTP/1.0",
                    false
                )]
            )
            .starts_with("POST /p?a=1&token=old HTTP/1.0\r\n")
        );
        // Parameter names and values: query and form body, not headers.
        let out = apply(
            REQ,
            &[rule(MrScope::RequestParamValue, "old", "new", false)],
        );
        assert!(
            out.starts_with("POST /p?a=1&token=new ") && out.ends_with("user=a&pw=new"),
            "{out}"
        );
        let out = apply(
            REQ,
            &[rule(MrScope::RequestParamName, "pw", "password", false)],
        );
        assert!(out.ends_with("user=a&password=old"), "{out}");
        // Response scopes leave requests alone, and the other way round.
        assert_eq!(
            apply(REQ, &[rule(MrScope::ResponseBody, "old", "x", false)]),
            String::from_utf8_lossy(REQ)
        );
        assert_eq!(
            apply(RESP, &[rule(MrScope::RequestHeader, "nginx", "x", false)]),
            String::from_utf8_lossy(RESP)
        );
        assert!(
            apply(
                RESP,
                &[rule(MrScope::ResponseHeader, "nginx", "hidden", false)]
            )
            .contains("Server: hidden\r\n")
        );
        // A header replaced by nothing is removed with its line ending.
        let out = apply(
            RESP,
            &[rule(MrScope::ResponseHeader, "^Server: .*$", "", true)],
        );
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world"
        );
    }

    #[test]
    fn a_removed_last_header_leaves_the_body_where_it_was() {
        let remove = |m: &str| rule(MrScope::RequestHeader, m, "", true);
        for body in ["", "hello", "\r\nhello"] {
            for eol in ["\r\n", "\n"] {
                let message = |headers: &[&str]| {
                    let mut lines = vec!["POST / HTTP/1.1"];
                    lines.extend(headers);
                    format!("{}{eol}{eol}{body}", lines.join(eol))
                };
                let all = message(&["Host: h", "X-A: 1", "X-B: 2"]);
                let cases: [(&str, &[&str]); 4] = [
                    ("^X-B.*$", &["Host: h", "X-A: 1"]),
                    ("^X-.*$", &["Host: h"]),
                    ("^X-A.*$", &["Host: h", "X-B: 2"]),
                    ("^.*$", &[]),
                ];
                for (pattern, left) in cases {
                    assert_eq!(
                        apply(all.as_bytes(), &[remove(pattern)]),
                        message(left),
                        "{pattern} {eol:?} {body:?}"
                    );
                }
            }
        }
        // A head without its blank line has nothing after the last header.
        assert_eq!(
            apply(b"GET / HTTP/1.1\r\nX-A: 1", &[remove("^X-A.*$")]),
            "GET / HTTP/1.1\r\n"
        );
    }

    #[test]
    fn body_edits_restamp_content_length() {
        let out = apply(
            RESP,
            &[rule(
                MrScope::ResponseBody,
                "world",
                "there, everyone",
                false,
            )],
        );
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 21\r\n\r\nhello there, everyone"
        );
        let out = apply(
            REQ,
            &[rule(MrScope::RequestParamValue, "old", "longer", false)],
        );
        assert!(
            out.contains("Content-Length: 16\r\n") && out.ends_with("pw=longer"),
            "{out}"
        );
        // A header-only edit leaves a deliberately set length alone.
        let out = apply(
            RESP,
            &[rule(
                MrScope::ResponseHeader,
                "Content-Length: 11",
                "Content-Length: 5",
                false,
            )],
        );
        assert!(out.contains("Content-Length: 5\r\n"));
        // Chunked bodies keep their framing.
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(
            !apply(
                chunked,
                &[rule(MrScope::ResponseBody, "hello", "HELLO", false)]
            )
            .contains("Content-Length")
        );
    }

    #[test]
    fn regex_groups_and_java_replacement_syntax() {
        let r = rule(MrScope::ResponseBody, "(hel)lo", "$1p me", true);
        assert!(apply(RESP, &[r]).ends_with("help me world"));
        // `$1abc` is group 1 then "abc" (Java), not a group named "1abc".
        let r = rule(MrScope::ResponseBody, "(w)orld", "$1ide", true);
        assert!(apply(RESP, &[r]).ends_with("hello wide"));
        // `\$` is a literal dollar.
        let r = rule(MrScope::ResponseBody, "world", "\\$5", true);
        assert!(apply(RESP, &[r]).ends_with("hello $5"));
        assert_eq!(java_replacement("$12", 2), "${1}2");
        assert_eq!(java_replacement("$12", 13), "${12}");
        // Literal rules take the replacement as is.
        let r = rule(MrScope::ResponseBody, "world", "$1", false);
        assert!(apply(RESP, &[r]).ends_with("hello $1"));
        assert!(
            !rule(MrScope::ResponseBody, "(", "x", true).is_active(),
            "invalid regex is inactive"
        );
    }

    /// #2367: as in Burp, for literal text and for expressions.
    #[test]
    fn case_does_not_count_and_a_dot_goes_over_line_ends() {
        let req = b"POST / HTTP/1.1\r\nuser-agent: x\r\n\r\n<a>\r\none\n</A>";
        let header = |m: &str, regex| rule(MrScope::RequestHeader, m, "User-Agent: y", regex);
        for r in [
            header("User-Agent: X", false),
            header("^User-Agent.*$", true),
        ] {
            let out = apply(req, std::slice::from_ref(&r));
            assert!(out.contains("\r\nUser-Agent: y\r\n\r\n"), "{out}");
            assert_eq!(CompiledMrRules::new(vec![r]).apply(req), out.as_bytes());
        }
        let body = |m: &str| apply(req, &[rule(MrScope::RequestBody, m, "-", true)]);
        assert!(body("<a>.*</a>").ends_with("\r\n\r\n-"));
        // The pattern can ask for the other reading.
        assert!(body("(?-i)<A>").ends_with("\r\n\r\n<a>\r\none\n</A>"));
        assert!(body("(?-s)<a>.*").ends_with("\r\n\r\n-\none\n</A>"));
    }

    #[test]
    fn binary_bodies_survive_and_match_bytewise() {
        let mut msg = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n".to_vec();
        msg.extend_from_slice(&[0x00, 0xff, b'a', 0xfe, b'b', 0x80]);
        // Literal: bytes outside the match are kept.
        let out = apply_rules(&msg, &[rule(MrScope::ResponseBody, "a", "AA", false)]);
        assert!(out.ends_with(&[0x00, 0xff, b'A', b'A', 0xfe, b'b', 0x80]));
        assert!(out.windows(19).any(|w| w == b"Content-Length: 7\r\n"));
        // Regex `.` matches any byte, as in Burp's ISO-8859-1 view.
        let out = apply_rules(&msg, &[rule(MrScope::ResponseBody, "a.b", "X", true)]);
        assert!(out.ends_with(&[0x00, 0xff, b'X', 0x80]), "{out:?}");
        // A non-ASCII literal in a regex still matches its UTF-8 bytes.
        let utf = "HTTP/1.1 200 OK\r\n\r\ncafé".as_bytes();
        assert!(apply(utf, &[rule(MrScope::ResponseBody, "é", "e", true)]).ends_with("cafe"));
    }

    #[test]
    fn rules_run_in_order_and_disabled_or_empty_ones_are_skipped() {
        let a = rule(MrScope::ResponseBody, "hello", "goodbye", false);
        let b = rule(MrScope::ResponseBody, "goodbye", "ciao", false);
        assert!(
            apply(RESP, &[a.clone(), b.clone()]).ends_with("ciao world"),
            "each rule sees the previous result"
        );
        assert!(apply(RESP, &[b.clone(), a.clone()]).ends_with("goodbye world"));
        let off = MrRule {
            enabled: false,
            ..a.clone()
        };
        assert_eq!(apply(RESP, &[off]), String::from_utf8_lossy(RESP));
        assert_eq!(
            apply(RESP, &[rule(MrScope::ResponseBody, "", "x", false)]),
            String::from_utf8_lossy(RESP),
            "empty match on a body does nothing"
        );
    }

    #[test]
    fn empty_match_on_a_header_scope_adds_the_header() {
        let r = rule(MrScope::RequestHeader, "", "X-Test: 1", false);
        assert!(r.is_active());
        let out = apply(REQ, std::slice::from_ref(&r));
        assert!(
            out.contains("Content-Length: 13\r\nX-Test: 1\r\n\r\nuser=a"),
            "{out}"
        );
        assert_eq!(
            apply(b"GET / HTTP/1.1\r\n\r\n", std::slice::from_ref(&r)),
            "GET / HTTP/1.1\r\nX-Test: 1\r\n\r\n"
        );
        assert_eq!(
            apply(b"GET / HTTP/1.1\nHost: h\n\n", &[r]),
            "GET / HTTP/1.1\nHost: h\nX-Test: 1\n\n"
        );
        let resp = apply(
            RESP,
            &[rule(
                MrScope::ResponseHeader,
                "",
                "Cache-Control: no-store",
                false,
            )],
        );
        assert!(resp.contains("Content-Length: 11\r\nCache-Control: no-store\r\n\r\nhello"));
    }

    #[test]
    fn rule_table_edits_and_side_scopes() {
        assert_eq!(MrScope::for_side(true).len(), 5);
        assert_eq!(
            MrScope::for_side(false),
            vec![MrScope::ResponseHeader, MrScope::ResponseBody]
        );
        let mut v = Vec::new();
        edit_rules(&mut v, RuleEdit::Add, false);
        assert_eq!(v[0].scope, MrScope::ResponseHeader);
        v.push(rule(MrScope::ResponseBody, "b", "", false));
        edit_rules(&mut v, RuleEdit::MoveUp(1), false);
        assert_eq!(v[0].match_, "b");
        edit_rules(&mut v, RuleEdit::MoveUp(0), false);
        edit_rules(&mut v, RuleEdit::MoveDown(1), false);
        edit_rules(&mut v, RuleEdit::Remove(5), false);
        assert_eq!(v.len(), 2);
        edit_rules(&mut v, RuleEdit::Remove(0), false);
        assert_eq!(v[0].match_, "");
    }

    #[test]
    fn compiled_rules_match_the_list_and_freeze_at_compile_time() {
        let rules = vec![
            rule(
                MrScope::RequestHeader,
                r"^X-Test: (\d+)$",
                "X-Test: $1!",
                true,
            ),
            rule(MrScope::RequestBody, "secret", "REDACTED", false),
        ];
        let req = b"GET / HTTP/1.1\r\nX-Test: 42\r\n\r\nsecret";
        let compiled = CompiledMrRules::new(rules.clone());
        assert_eq!(compiled.apply(req), apply_rules(req, &rules));
        assert_eq!(compiled.rules(), rules.as_slice());

        let mut later = rules.clone();
        later[1].replacement = "CHANGED".into();
        assert_eq!(
            compiled.apply(req),
            apply_rules(req, &rules),
            "an edit must rebuild the compiled set, not mutate it in place"
        );
        assert_ne!(compiled.apply(req), apply_rules(req, &later));
    }

    #[test]
    fn an_invalid_compiled_regex_never_matches() {
        let compiled =
            CompiledMrRules::new(vec![rule(MrScope::RequestHeader, "(unclosed", "x", true)]);
        let req = b"GET / HTTP/1.1\r\nX: (unclosed\r\n\r\n";
        assert_eq!(compiled.apply(req), req);
    }
}
