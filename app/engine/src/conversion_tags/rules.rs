//! Conversion tags in text the user wrote into a rule: the replacement of a
//! match and replace rule, the value a session rule sets, and the request of
//! Intruder's "Scan defined insertion points".
//!
//! A rule's text has blanks: the groups of a regex match, the `{name}` of a
//! value a macro read from a response, a part of the request the rule works
//! on. What fills a blank did not come from the user, and some of it came
//! from a target. So the tags are read from the rule's text first, and the
//! blanks are filled afterwards, into the plain text between the tags
//! ([`Tagged::expand_filled`](super::Tagged::expand_filled)): what is filled
//! in is converted by the user's tags, and is never read for tags itself.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use webprobe_analysis::rules::{Made, MrRule, MrScope, Replacements};
use webprobe_session::ws_rules::{WsMade, WsReplacements, WsRule};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::{
    Budget, Library, TagError, TagTool, Tagged, has_tags, library, parse_with, switched_on,
};
use crate::net::{Named, NotMade, RuleText, Shared};

/// The most problems of rules that are written to the event log: a rule
/// that cannot be used fails for every message.
const MAX_REPORTED: usize = 256;

#[derive(Default)]
pub struct Reported(Mutex<HashSet<u64>>);

crate::net::tool_slot!(
    /// The problems already written to the event log.
    ReportedSlot(Reported)
);

/// How a rule is named in the event log: its place in the list and its
/// comment or, without one, the start of what it matches. Never its
/// replacement: that is where the key of a signing rule is.
fn rule_name(list: &str, at: usize, comment: &str, match_: &str) -> String {
    let shown = |text: &str| -> String { text.chars().take(40).collect() };
    if !comment.is_empty() {
        format!("{list} rule {} (\"{}\")", at + 1, shown(comment))
    } else if !match_.is_empty() {
        format!("{list} rule {}, matching \"{}\"", at + 1, shown(match_))
    } else {
        format!("{list} rule {}", at + 1)
    }
}

/// Say once in the event log why a rule changed nothing.
fn report(shared: &Shared, name: &str, match_: &str, replacement: &str, why: &str) {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (name, match_, replacement, why).hash(&mut hasher);
    let slot: ReportedSlot = shared.tool_state.get_or_insert();
    let mut seen = slot.0.0.lock();
    if seen.len() < MAX_REPORTED && seen.insert(hasher.finish()) {
        shared.log(&format!("Match and replace: {name} changed nothing: {why}"));
    }
}

/// Makes the replacements of match and replace rules with their tags
/// expanded. One is made for each message: what all the rules convert for
/// that message is within one size limit.
pub struct RuleTags<'a> {
    shared: &'a Shared,
    library: Arc<Library>,
    budget: RefCell<Budget>,
    /// Set for a rule that is only tried: why it changed nothing.
    tried: Option<RefCell<Option<String>>>,
}

impl RuleTags<'_> {
    /// For the rule dialog's Test: why the rule changed nothing is kept for
    /// [`problem`](Self::problem) and not written to the event log, which
    /// says it once and is to say it when the Proxy meets it.
    pub fn for_a_try(mut self) -> Self {
        self.tried = Some(RefCell::default());
        self
    }

    /// Why the rule that was tried changed nothing, if it could not be used.
    pub fn problem(&self) -> Option<String> {
        self.tried.as_ref().and_then(|why| why.borrow().clone())
    }

    fn report(&self, at: usize, rule: &MrRule, why: &str) {
        match &self.tried {
            Some(kept) => {
                kept.borrow_mut().get_or_insert_with(|| why.to_string());
            }
            None => {
                let list = if rule.scope.is_request() {
                    "request"
                } else {
                    "response"
                };
                let name = rule_name(list, at, &rule.comment, &rule.match_);
                report(self.shared, &name, &rule.match_, &rule.replacement, why);
            }
        }
    }
}

/// A rule's replacement with its tags read.
struct Read<'a> {
    tags: &'a RuleTags<'a>,
    tagged: Tagged<'a>,
    at: usize,
    rule: &'a MrRule,
}

fn line_breaks(text: &[u8]) -> usize {
    text.iter().filter(|b| matches!(b, b'\r' | b'\n')).count()
}

impl Replacements for RuleTags<'_> {
    fn read<'a>(&'a self, at: usize, rule: &'a MrRule) -> Option<Box<dyn Made + 'a>> {
        match parse_with(rule.replacement.as_bytes(), &self.library) {
            Ok(tagged) => Some(Box::new(Read {
                tags: self,
                tagged,
                at,
                rule,
            })),
            Err(why) => {
                self.report(at, rule, &why.to_string());
                None
            }
        }
    }
}

impl Made for Read<'_> {
    fn make(&self, fill: &dyn Fn(&[u8], &mut Vec<u8>)) -> Option<Vec<u8>> {
        let made = self
            .tagged
            .expand_filled(fill, &mut self.tags.budget.borrow_mut())
            .map_err(|why| why.to_string())
            .and_then(|made| {
                // Outside the body a line break is another line of the
                // head: a tag must not make one out of text from elsewhere.
                // A rule without a tag puts in what it always did.
                let in_body = matches!(
                    self.rule.scope,
                    MrScope::RequestBody | MrScope::ResponseBody
                );
                let checked = !in_body && self.tagged.has_tag();
                if checked && line_breaks(&made) > line_breaks(self.rule.replacement.as_bytes()) {
                    Err(
                        "with its conversion tags expanded the replacement holds a line break, \
                         which would add a line to the head of the message"
                            .to_string(),
                    )
                } else {
                    Ok(made)
                }
            });
        made.map_err(|why| self.tags.report(self.at, self.rule, &why))
            .ok()
    }
}

/// A WebSocket rule's replacement with its tags read.
struct WsRead<'a> {
    tags: &'a RuleTags<'a>,
    tagged: Tagged<'a>,
    at: usize,
    rule: &'a WsRule,
}

impl RuleTags<'_> {
    fn ws_report(&self, at: usize, rule: &WsRule, why: &str) {
        let name = rule_name("WebSocket", at, &rule.comment, &rule.string_match);
        let (match_, replacement) = (&rule.string_match, &rule.string_replace);
        report(self.shared, &name, match_, replacement, why);
    }
}

impl WsReplacements for RuleTags<'_> {
    fn read<'a>(&'a self, at: usize, rule: &'a WsRule) -> Option<Box<dyn WsMade + 'a>> {
        match parse_with(rule.string_replace.as_bytes(), &self.library) {
            Ok(tagged) => Some(Box::new(WsRead {
                tags: self,
                tagged,
                at,
                rule,
            })),
            Err(why) => {
                self.ws_report(at, rule, &why.to_string());
                None
            }
        }
    }
}

impl WsMade for WsRead<'_> {
    fn make(&self, text: bool, fill: &dyn Fn(&[u8], &mut Vec<u8>)) -> Option<Vec<u8>> {
        let made = self
            .tagged
            .expand_filled(fill, &mut self.tags.budget.borrow_mut())
            .map_err(|why| why.to_string())
            .and_then(|made| {
                // A peer closes the connection over a text message that is
                // not UTF-8.
                if text && std::str::from_utf8(&made).is_err() {
                    Err("its conversion tags give bytes that are not text, \
                         and the message is a text message"
                        .to_string())
                } else {
                    Ok(made)
                }
            });
        made.map_err(|why| self.tags.ws_report(self.at, self.rule, &why))
            .ok()
    }
}

/// What makes the replacements of the rules for one message; None
/// unless the user switched conversion tags on for match and replace.
pub fn rule_tags(shared: &Shared) -> Option<RuleTags<'_>> {
    switched_on(shared, TagTool::MatchReplace).then(|| RuleTags {
        shared,
        library: library(shared),
        budget: RefCell::new(Budget::new()),
        tried: None,
    })
}

/// The part of `request` a `{request:...}` blank names: `method`, `path`
/// (with the query), `body`, `header:Name` and `param:name`.
fn request_part<'a>(request: &'a [u8], name: &str) -> Option<Cow<'a, [u8]>> {
    let what = name.strip_prefix("request:")?;
    let parts = util::parse_http(request);
    let owned = |text: String| Some(Cow::Owned(text.into_bytes()));
    match what {
        "method" => owned(parts.method),
        "path" => owned(parts.path),
        "body" => Some(Cow::Borrowed(&request[parts.head_len.min(request.len())..])),
        _ => {
            if let Some(header) = what.strip_prefix("header:") {
                util::get_header(&parts.headers, header).and_then(|v| owned(v.to_string()))
            } else {
                let param = what.strip_prefix("param:")?;
                crate::macros::param_location(request, param).and_then(|(_, value)| owned(value))
            }
        }
    }
}

/// `run` with each `{name}` replaced by what `named` gives for it, written
/// to `out`; a blank it has nothing for stays as written.
fn fill_blanks(run: &[u8], out: &mut Vec<u8>, named: &dyn Fn(&str) -> Option<Vec<u8>>) {
    let mut rest = run;
    while let Some(open) = rest.iter().position(|b| *b == b'{') {
        let Some(len) = rest[open..].iter().position(|b| *b == b'}') else {
            break;
        };
        let close = open + len;
        out.extend_from_slice(&rest[..open]);
        let name = std::str::from_utf8(&rest[open + 1..close]).unwrap_or_default();
        match (!name.is_empty()).then(|| named(name)).flatten() {
            Some(value) => out.extend_from_slice(&value),
            None => out.extend_from_slice(&rest[open..=close]),
        }
        rest = &rest[close + 1..];
    }
    out.extend_from_slice(rest);
}

/// The text a session rule sets (a header, a cookie, a parameter), from
/// `value` as the rule holds it. Its tags are expanded; a `{name}` is filled
/// from `named` (what a macro read from a response) and a `{request:...}`
/// from `request`, both as text to convert, never as tags. None unless the
/// user switched conversion tags on for session rules.
pub fn session_value(
    shared: &Shared,
    value: &str,
    request: &[u8],
    named: &Named<'_>,
) -> Option<Result<String, NotMade>> {
    if !switched_on(shared, TagTool::SessionRules) {
        return None;
    }
    let library = library(shared);
    let fill = |run: &[u8], out: &mut Vec<u8>| {
        fill_blanks(run, out, &|name| {
            request_part(request, name)
                .map(Cow::into_owned)
                .or_else(|| named(name).map(String::into_bytes))
        });
    };
    let made = parse_with(value.as_bytes(), &library)
        .and_then(|tagged| tagged.expand_filled(&fill, &mut Budget::new()))
        .map_err(|why| NotMade(why.to_string()))
        .and_then(|bytes| {
            String::from_utf8(bytes).map_err(|_| {
                NotMade(
                    "its conversion tags give bytes that are not text: \
                     put them in base64-encode or ascii-hex-encode"
                        .into(),
                )
            })
        })
        .and_then(|text| {
            if text.contains(['\r', '\n']) {
                Err(NotMade(
                    "with its conversion tags expanded it holds a line break".into(),
                ))
            } else {
                Ok(text)
            }
        });
    Some(made)
}

/// Intruder's request for "Scan defined insertion points", its `§` markers
/// still in it, with the tags expanded when Intruder's switch is on. A scan
/// puts its payloads into the request it is given, so a tag is expanded
/// once, here, and cannot hold a payload position.
pub fn marked_template<'a>(shared: &Shared, marked: &'a str) -> Result<Cow<'a, str>, NotMade> {
    const MARKER: char = '\u{a7}';
    if !switched_on(shared, TagTool::Intruder) || !has_tags(marked.as_bytes()) {
        return Ok(Cow::Borrowed(marked));
    }
    let library = library(shared);
    let mut out = String::with_capacity(marked.len());
    for (at, part) in marked.split(MARKER).enumerate() {
        if at > 0 {
            out.push(MARKER);
        }
        let expanded = parse_with(part.as_bytes(), &library)
            .and_then(|tagged| tagged.expand().map(Cow::into_owned))
            .map_err(|why| match why {
                TagError::Unclosed { .. } | TagError::Unopened { .. } => NotMade(format!(
                    "{why}. A payload position inside a conversion tag cannot be scanned: \
                     a scan places its payloads itself. Let a session rule for the Scanner \
                     convert that part of the request"
                )),
                other => NotMade(other.to_string()),
            })?;
        let text = String::from_utf8(expanded).map_err(|_| {
            NotMade(
                "a conversion tag gives bytes that are not text: a scan needs a request of text"
                    .into(),
            )
        })?;
        if text.contains(MARKER) {
            return Err(NotMade(format!(
                "a conversion tag gives a {MARKER}, which would be read as a payload position"
            )));
        }
        out.push_str(&text);
    }
    Ok(Cow::Owned(out))
}

struct Registered;

impl RuleText for Registered {
    fn replacements<'a>(&self, shared: &'a Shared) -> Option<Box<dyn Replacements + 'a>> {
        rule_tags(shared).map(|tags| Box::new(tags) as Box<dyn Replacements + 'a>)
    }

    fn ws_replacements<'a>(&self, shared: &'a Shared) -> Option<Box<dyn WsReplacements + 'a>> {
        rule_tags(shared).map(|tags| Box::new(tags) as Box<dyn WsReplacements + 'a>)
    }

    fn session_value(
        &self,
        shared: &Shared,
        value: &str,
        request: &[u8],
        named: &Named<'_>,
    ) -> Option<Result<String, NotMade>> {
        session_value(shared, value, request, named)
    }
}

/// Let the proxy's rules and the session rules expand conversion tags where
/// the user switched that on. Once per process; every entry point calls it.
pub fn install() {
    crate::net::set_rule_text(&Registered);
}

#[cfg(test)]
mod tests;
