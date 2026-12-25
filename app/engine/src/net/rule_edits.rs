//! #2158: the session rule actions that edit a request the way Burp's "Set a
//! specific cookie or parameter value", "Set a specific header value" and
//! "Replace matching parts of the request" do.

use super::{SendContext, session::set_request_cookie};
use std::ops::Range;
use webprobe_support::util;

/// Changes the header where the request has it, and adds none ("Add if not
/// present" off).
pub const UPDATE_HEADER: &str = "update header";
/// Replaces every match in the request: the rule's `check` is what to match
/// (`check_how.regex`: an expression), its value the replacement.
pub const MATCH_REPLACE: &str = "match and replace";

/// The actions that change the parameter or cookie of a name where the
/// request has one, and what they add where it has none.
pub const SET_VALUES: [(&str, Option<Add>); 4] = [
    ("update parameter or cookie", None),
    ("update or add URL parameter", Some(Add::Url)),
    ("update or add body parameter", Some(Add::Body)),
    ("update or add cookie", Some(Add::Cookie)),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Add {
    Url,
    Body,
    Cookie,
}

/// What `action` adds, when it is one of [`SET_VALUES`].
pub(crate) fn set_value_action(action: &str) -> Option<Option<Add>> {
    let mut all = SET_VALUES.iter();
    all.find(|(name, _)| *name == action).map(|(_, add)| *add)
}

fn has_cookie(request: &[u8], name: &str) -> bool {
    let header = util::get_header(&util::parse_http(request).headers, "Cookie");
    (header.unwrap_or_default().split(';'))
        .any(|pair| pair.split_once('=').is_some_and(|(n, _)| n.trim() == name))
}

/// Whether the request has header `name`.
pub(super) fn has_header(request: &[u8], name: &str) -> bool {
    util::get_header(&util::parse_http(request).headers, name).is_some()
}

/// `request` with `name` set to `value`; the error says in words why it is
/// left as it is. `sent` is the request before any rule: what an audit put in
/// there stays.
pub(super) fn set_value(
    ctx: &SendContext,
    sent: &[u8],
    request: &[u8],
    (name, value): (&str, &str),
    add: Option<Add>,
) -> Result<Vec<u8>, &'static str> {
    const PAYLOAD: &str = "the scan's payload is there";
    let in_params = !crate::macros::param_values(request, name).is_empty();
    let in_cookies = has_cookie(request, name);
    if in_params || in_cookies {
        let mut out = request.to_vec();
        let mut set = false;
        if in_params && ctx.sets_param(sent, name) {
            out = crate::macros::substitute_param(&out, name, value);
            set = true;
        }
        if in_cookies && ctx.sets_cookie(sent, name) {
            out = set_request_cookie(&out, name, value);
            set = true;
        }
        return if set { Ok(out) } else { Err(PAYLOAD) };
    }
    let add = add.ok_or("the request does not have it")?;
    // A check may have left it out on purpose.
    if !ctx.sets_param(sent, name) || !ctx.sets_cookie(sent, name) {
        return Err(PAYLOAD);
    }
    match add {
        Add::Cookie => Ok(set_request_cookie(request, name, value)),
        Add::Url => add_to_url(request, name, value),
        Add::Body => add_to_body(request, name, value),
    }
}

fn pair(name: &str, value: &str) -> String {
    let encode = crate::macros::url_encode;
    format!("{}={}", encode(name), encode(value))
}

fn add_to_url(request: &[u8], name: &str, value: &str) -> Result<Vec<u8>, &'static str> {
    const NO_LINE: &str = "its request line cannot be read";
    let end = util::find_sub(request, b"\r\n").ok_or(NO_LINE)?;
    let line = &request[..end];
    let from = line.iter().position(|b| *b == b' ').ok_or(NO_LINE)? + 1;
    let to = line.iter().rposition(|b| *b == b' ').ok_or(NO_LINE)?;
    let target = line.get(from..to).ok_or(NO_LINE)?;
    // A fragment is no part of the query.
    let at = target.iter().position(|b| *b == b'#');
    let at = at.unwrap_or(target.len());
    let between = match target[..at].iter().position(|b| *b == b'?') {
        None => "?",
        Some(mark) if mark + 1 == at || target[at - 1] == b'&' => "",
        Some(_) => "&",
    };
    let mut out = request[..from + at].to_vec();
    out.extend_from_slice(between.as_bytes());
    out.extend_from_slice(pair(name, value).as_bytes());
    out.extend_from_slice(&request[from + at..]);
    Ok(out)
}

fn add_to_body(request: &[u8], name: &str, value: &str) -> Result<Vec<u8>, &'static str> {
    const FORM: &str = "application/x-www-form-urlencoded";
    let parts = util::parse_http(request);
    let body = request.get(parts.head_len..).unwrap_or_default();
    let kind = util::get_header(&parts.headers, "Content-Type");
    let is_form = kind.as_deref().is_some_and(|kind| {
        let kind = kind.split(';').next().unwrap_or_default();
        kind.trim().eq_ignore_ascii_case(FORM)
    });
    if util::get_header(&parts.headers, "Transfer-Encoding").is_some() {
        return Err("its body is chunked");
    }
    if !is_form && (kind.is_some() || !body.is_empty()) {
        return Err("its body is not a form");
    }
    let mut out = request.to_vec();
    if !is_form {
        out = util::replace_or_add_header(&out, "Content-Type", FORM);
    }
    if !body.is_empty() && !body.ends_with(b"&") {
        out.push(b'&');
    }
    out.extend_from_slice(pair(name, value).as_bytes());
    Ok(util::update_content_length(&out))
}

/// The first and the last byte at which two texts differ, as a span of
/// `now`; None when they are the same.
fn changed(was: &[u8], now: &[u8]) -> Option<Range<usize>> {
    if was == now {
        return None;
    }
    let before = was.iter().zip(now).take_while(|(a, b)| a == b).count();
    let (was, rest) = (&was[before..], &now[before..]);
    let after = (was.iter().rev().zip(rest.iter().rev()))
        .take_while(|(a, b)| a == b)
        .count();
    Some(before..now.len() - after)
}

/// `span` of `text` made wider to the ends of the values it begins and ends
/// in: a check that adds to a value sends all of that value.
fn whole_value(text: &[u8], span: Range<usize>) -> Range<usize> {
    let ends = |b: &u8| b"&?=/ \r\n\t\"<>,".contains(b);
    let start = text[..span.start].iter().rposition(ends);
    let end = text[span.end..].iter().position(ends);
    start.map_or(0, |at| at + 1)..end.map_or(text.len(), |at| span.end + at)
}

/// The request line, each header line and the body, as spans.
fn pieces(request: &[u8]) -> (Range<usize>, Vec<Range<usize>>, Range<usize>) {
    let head = util::parse_http(request).head_len.min(request.len());
    let mut lines = Vec::new();
    let mut from = 0;
    while from < head {
        let end = util::find_sub(&request[from..head], b"\r\n").map_or(head, |i| from + i);
        lines.push(from..end);
        from = end + 2;
    }
    let first = if lines.is_empty() {
        0..0
    } else {
        lines.remove(0)
    };
    lines.retain(|line| !line.is_empty());
    (first, lines, head..request.len())
}

/// The spans of `request` that hold what an audit changed. `sent` is the
/// request before any rule.
fn payload_spans(ctx: &SendContext, sent: &[u8], request: &[u8]) -> Vec<Range<usize>> {
    let Some(audited) = &ctx.audited else {
        return Vec::new();
    };
    let base = audited.request();
    let (base_first, _, base_body) = pieces(base);
    let (sent_first, _, sent_body) = pieces(sent);
    let (first, headers, body) = pieces(request);
    let mut spans = Vec::new();
    for (was, sent_as, now) in [
        (base_first, sent_first, first),
        (base_body, sent_body, body),
    ] {
        if base[was.clone()] != sent[sent_as]
            && let Some(span) = changed(&base[was], &request[now.clone()])
        {
            let span = whole_value(&request[now.clone()], span);
            spans.push(now.start + span.start..now.start + span.end);
        }
    }
    for line in headers {
        let name = request[line.clone()].split(|b| *b == b':').next();
        let name = String::from_utf8_lossy(name.unwrap_or_default());
        if !ctx.sets_header(sent, name.trim()) {
            spans.push(line);
        }
    }
    spans
}

/// `request` with every match replaced, except where an audit's payload is;
/// None when nothing matched.
pub(super) fn match_and_replace(
    ctx: &SendContext,
    sent: &[u8],
    request: &[u8],
    pattern: (&str, bool),
    replacement: &str,
) -> Result<Option<Vec<u8>>, &'static str> {
    let spans = payload_spans(ctx, sent, request);
    let mut edits = webprobe_analysis::rules::edits_in_message(request, pattern, replacement)?;
    edits.retain(|(at, _)| !(spans.iter()).any(|span| at.start < span.end && span.start < at.end));
    if edits.is_empty() {
        return Ok(None);
    }
    let (_, headers, body) = pieces(request);
    for line in headers {
        // A header line with nothing left would end the head there: it goes
        // with its line end, as with the Proxy's match and replace rules.
        let own = edits
            .iter()
            .filter(|(at, _)| line.start <= at.start && at.end <= line.end);
        let emptied = own.clone().all(|(_, text)| text.is_empty())
            && own.map(|(at, _)| at.len()).sum::<usize>() == line.len();
        if emptied {
            edits.push((line.end..(line.end + 2).min(body.start), Vec::new()));
        }
    }
    edits.sort_by_key(|(at, _)| (at.start, at.end));
    let mut out = Vec::with_capacity(request.len());
    let mut last = 0;
    for (at, text) in edits {
        out.extend_from_slice(&request[last..at.start]);
        out.extend_from_slice(&text);
        last = at.end;
    }
    out.extend_from_slice(&request[last..]);
    if out[pieces(&out).2] != request[body] {
        out = util::update_content_length(&out);
    }
    Ok(Some(out))
}

#[cfg(test)]
#[path = "rule_edits_tests.rs"]
mod tests;
