//! The Inspector's model of an HTTP request: the sections Burp lists
//! (attributes, query and body parameters, cookies, headers) with decoded
//! names and values, and the edits the Inspector applies back to the raw
//! request (change, remove or add one item). GUI-free so the editor and tests
//! share it.

use std::ops::Range;
use webprobe_support::util;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Attributes,
    Query,
    Body,
    Cookies,
    Headers,
    ResponseHeaders,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Section::Attributes => "Request attributes",
            Section::Query => "Request query parameters",
            Section::Body => "Request body parameters",
            Section::Cookies => "Request cookies",
            Section::Headers => "Request headers",
            Section::ResponseHeaders => "Response headers",
        }
    }

    /// Whether items can be added to or removed from the section (the
    /// attributes are a fixed Method/Path pair; the response is read-only).
    pub fn can_add_remove(self) -> bool {
        matches!(
            self,
            Section::Query | Section::Body | Section::Cookies | Section::Headers
        )
    }

    pub fn editable(self) -> bool {
        self != Section::ResponseHeaders
    }
}

/// One Inspector edit: `None` removes the item, an index past the end adds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    pub section: Section,
    pub index: usize,
    pub item: Option<(String, String)>,
}

/// Where the parts of a request are, as byte ranges of it. An edit replaces
/// only the ranges it is about, so every other byte is sent as it was typed
/// or captured, valid UTF-8 or not (#1820).
struct Layout {
    nl: &'static str,
    first: Range<usize>,
    /// Header lines, without their line endings.
    headers: Vec<Range<usize>>,
    body: Range<usize>,
    /// Whether a blank line ends the head.
    ended: bool,
}

/// Bytes to put in place of a range of the request.
type Splice = (Range<usize>, Vec<u8>);

fn splice(req: &[u8], mut edits: Vec<Splice>) -> Vec<u8> {
    edits.sort_by_key(|(at, _)| at.start);
    let mut out = req.to_vec();
    for (at, with) in edits.into_iter().rev() {
        out.splice(at, with);
    }
    out
}

fn layout(req: &[u8]) -> Layout {
    let (head_end, nl, sep_len) = match util::find_sub(req, b"\r\n\r\n") {
        Some(i) => (i, "\r\n", 4),
        None => match util::find_sub(req, b"\n\n") {
            Some(i) => (i, "\n", 2),
            None => (
                req.len(),
                if util::find_sub(req, b"\r\n").is_some() {
                    "\r\n"
                } else {
                    "\n"
                },
                0,
            ),
        },
    };
    let mut start = 0;
    let mut lines = req[..head_end].split(|b| *b == b'\n').map(|line| {
        let at = start;
        start += line.len() + 1;
        let cr = line.iter().rev().take_while(|b| **b == b'\r').count();
        at..at + line.len() - cr
    });
    let first = lines.next().unwrap_or(0..0);
    let headers = lines.collect();
    Layout {
        nl,
        first,
        headers,
        body: head_end + sep_len..req.len(),
        ended: sep_len > 0,
    }
}

fn text(req: &[u8], at: &Range<usize>) -> String {
    String::from_utf8_lossy(&req[at.clone()]).into_owned()
}

fn trimmed(req: &[u8], at: Range<usize>) -> Range<usize> {
    let s = &req[at.clone()];
    let start = at.end - s.trim_ascii_start().len();
    start..start + s.trim_ascii().len()
}

/// One name and value of the request. The value is None when the separator
/// is missing (`a` in `a&b=1`).
struct Item {
    whole: Range<usize>,
    name: Range<usize>,
    value: Option<Range<usize>>,
}

impl Item {
    fn new(req: &[u8], whole: Range<usize>, separator: u8) -> Item {
        match req[whole.clone()].iter().position(|b| *b == separator) {
            Some(i) => Item {
                name: whole.start..whole.start + i,
                value: Some(whole.start + i + 1..whole.end),
                whole,
            },
            None => Item {
                name: whole.clone(),
                value: None,
                whole,
            },
        }
    }

    /// The name and value as the Inspector lists them.
    fn shown(&self, req: &[u8], show: impl Fn(&str) -> String) -> (String, String) {
        let value = self.value.as_ref().map(|v| text(req, v));
        (
            show(&text(req, &self.name)),
            show(&value.unwrap_or_default()),
        )
    }

    /// Give the item another name and value. A side that is still what the
    /// Inspector showed keeps its bytes.
    fn set(
        &self,
        req: &[u8],
        (name, value): (&str, &str),
        show: impl Fn(&str) -> String,
        write: impl Fn(&str) -> String,
    ) -> Vec<Splice> {
        let (old_name, old_value) = self.shown(req, show);
        let mut out = Vec::new();
        if name != old_name {
            out.push((self.name.clone(), write(name).into_bytes()));
        }
        if value != old_value {
            out.push(match &self.value {
                Some(at) => (at.clone(), write(value).into_bytes()),
                None => {
                    let end = self.whole.end;
                    (end..end, format!("={}", write(value)).into_bytes())
                }
            });
        }
        out
    }
}

/// The non-empty items of `region`, which `between` separates.
fn items(req: &[u8], region: &Range<usize>, between: u8) -> Vec<Range<usize>> {
    let mut start = region.start;
    req[region.clone()]
        .split(|b| *b == between)
        .map(|s| {
            let at = start;
            start += s.len() + 1;
            at..at + s.len()
        })
        .filter(|at| !at.is_empty())
        .collect()
}

/// The header lines that have a name, with the name and the value trimmed.
fn header_items(req: &[u8], l: &Layout) -> Vec<Item> {
    l.headers
        .iter()
        .filter_map(|line| {
            let item = Item::new(req, line.clone(), b':');
            let value = trimmed(req, item.value?);
            Some(Item {
                whole: item.whole,
                name: trimmed(req, item.name),
                value: Some(value),
            })
        })
        .collect()
}

fn is_named(req: &[u8], header: &Item, name: &str) -> bool {
    req[header.name.clone()].eq_ignore_ascii_case(name.as_bytes())
}

/// Remove a header line with the line ending before it.
fn remove_line(req: &[u8], line: &Range<usize>) -> Splice {
    let before = &req[..line.start];
    let before = before.strip_suffix(b"\n").unwrap_or(before);
    let cr = before.iter().rev().take_while(|b| **b == b'\r').count();
    (before.len() - cr..line.end, Vec::new())
}

/// Add a header line after the last one.
fn add_line(l: &Layout, line: &str) -> Splice {
    let last = l.headers.iter().rev().find(|h| !h.is_empty());
    let end = last.unwrap_or(&l.first).end;
    (end..end, format!("{}{line}", l.nl).into_bytes())
}

/// Set a header's value; an empty one gets the usual space before it.
fn set_header_value(req: &[u8], header: &Item, value: &str) -> Splice {
    match &header.value {
        Some(at) if !at.is_empty() => (at.clone(), value.as_bytes().to_vec()),
        _ => {
            let line = &req[header.whole.clone()];
            let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
            let from = (header.whole.start + colon + 1).min(header.whole.end);
            (from..header.whole.end, format!(" {value}").into_bytes())
        }
    }
}

/// The path and the query (without the '?') of the request target.
fn target_parts(req: &[u8], first: &Range<usize>) -> (Range<usize>, Option<Range<usize>>) {
    let line = &req[first.clone()];
    let Some(method) = line.iter().position(|b| *b == b' ') else {
        return (first.end..first.end, None);
    };
    let start = first.start + method + 1;
    let len = req[start..first.end].iter().position(|b| *b == b' ');
    let end = len.map_or(first.end, |n| start + n);
    match req[start..end].iter().position(|b| *b == b'?') {
        Some(q) => (start..start + q, Some(start + q + 1..end)),
        None => (start..end, None),
    }
}

/// The request line with its word `which` (method, target) replaced. An empty
/// word takes its space with it.
fn set_word(line: &[u8], which: usize, word: &[u8]) -> Vec<u8> {
    let mut words: Vec<&[u8]> = line.splitn(3, |b| *b == b' ').collect();
    while words.len() <= which {
        words.push(b"");
    }
    words[which] = word;
    if word.is_empty() {
        words.remove(which);
    }
    words.join(&b' ')
}

/// The request with the version of its request line set to `version`
/// (`HTTP/1.1`, `HTTP/2`, or WebProbe's `HTTP/3`). A line without a method and
/// a target stays as it is.
pub fn with_version(req: &[u8], version: &str) -> Vec<u8> {
    let first = layout(req).first;
    let mut words = req[first.clone()]
        .split(|b| b.is_ascii_whitespace())
        .filter(|w| !w.is_empty());
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return req.to_vec();
    };
    let line = [method, target, version.as_bytes()].join(&b' ');
    splice(req, vec![(first, line)])
}

fn decode_param(s: &str) -> String {
    util::url_decode(&s.replace('+', " "))
}

fn decode_pairs(req: &[u8], region: &Range<usize>) -> Vec<(String, String)> {
    items(req, region, b'&')
        .into_iter()
        .map(|at| Item::new(req, at, b'=').shown(req, decode_param))
        .collect()
}

/// Encode a name or value for a query string or form body as Burp's
/// Inspector does when a decoded value is applied (#894, Burp Suite
/// Professional 2026.7.3, 2026-12-09, query and body parameters alike):
/// `A-Z a-z 0-9 - _ . ! ~ * ' ( )` and non-ASCII bytes stay as they are,
/// every other byte becomes lowercase `%xx` (a space is `%20`).
pub fn encode_param(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let kept = !ch.is_ascii()
            || ch.is_ascii_alphanumeric()
            || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')');
        if kept {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02x}", ch as u32));
        }
    }
    out
}

/// Change, add or remove one pair of a query string or form body. The other
/// pairs, and empty ones (`a=1&&b=2`), stay as they are.
fn edit_pairs(
    req: &[u8],
    region: &Range<usize>,
    index: usize,
    item: &Option<(String, String)>,
) -> Option<Vec<Splice>> {
    let list = items(req, region, b'&');
    match (item, list.get(index)) {
        (Some((k, v)), Some(at)) => {
            Some(Item::new(req, at.clone(), b'=').set(req, (k, v), decode_param, encode_param))
        }
        (Some((k, v)), None) if index == list.len() => {
            let ready = region.is_empty() || req[region.clone()].ends_with(b"&");
            let between = if ready { "" } else { "&" };
            let pair = format!("{between}{}={}", encode_param(k), encode_param(v));
            Some(vec![(region.end..region.end, pair.into_bytes())])
        }
        (None, Some(at)) => {
            // One separator goes with the pair: the one after it, or before
            // it at the end.
            let at = if at.end < region.end {
                at.start..at.end + 1
            } else {
                at.start.saturating_sub(1).max(region.start)..at.end
            };
            Some(vec![(at, Vec::new())])
        }
        _ => None,
    }
}

fn is_form(req: &[u8], headers: &[Item]) -> bool {
    headers
        .iter()
        .find(|h| is_named(req, h, "Content-Type"))
        .is_some_and(|h| {
            h.shown(req, str::to_ascii_lowercase)
                .1
                .contains("x-www-form-urlencoded")
        })
}

/// The Cookie header lines with the cookies each carries.
fn cookie_lines<'a>(req: &[u8], headers: &'a [Item]) -> Vec<(&'a Item, Vec<Item>)> {
    headers
        .iter()
        .filter(|h| is_named(req, h, "Cookie"))
        .map(|h| {
            let value = h.value.clone().unwrap_or(h.whole.end..h.whole.end);
            let list = items(req, &value, b';')
                .into_iter()
                .map(|at| trimmed(req, at))
                .filter(|at| !at.is_empty())
                .map(|at| Item::new(req, at, b'='))
                .collect();
            (h, list)
        })
        .collect()
}

fn edit_cookies(
    req: &[u8],
    l: &Layout,
    index: usize,
    item: &Option<(String, String)>,
) -> Option<Vec<Splice>> {
    let headers = header_items(req, l);
    let lines = cookie_lines(req, &headers);
    let total: usize = lines.iter().map(|(_, c)| c.len()).sum();
    if index == total {
        let (k, v) = item.as_ref()?;
        return Some(vec![match lines.last() {
            None => add_line(l, &format!("Cookie: {k}={v}")),
            Some((header, cookies)) => match cookies.last() {
                Some(last) => {
                    let end = last.whole.end;
                    (end..end, format!("; {k}={v}").into_bytes())
                }
                None => set_header_value(req, header, &format!("{k}={v}")),
            },
        }]);
    }
    let mut seen = 0;
    let (header, cookies, at) = lines.iter().find_map(|(header, cookies)| {
        let at = index.checked_sub(seen)?;
        seen += cookies.len();
        (at < cookies.len()).then_some((header, cookies, at))
    })?;
    let this = &cookies[at];
    Some(match item {
        Some((k, v)) => this.set(req, (k, v), str::to_string, str::to_string),
        None if cookies.len() == 1 => vec![remove_line(req, &header.whole)],
        None => vec![match cookies.get(at + 1) {
            Some(next) => (this.whole.start..next.whole.start, Vec::new()),
            None => (cookies[at - 1].whole.end..this.whole.end, Vec::new()),
        }],
    })
}

/// The sections Burp lists for a request (and its response), in Burp's order;
/// optional sections with nothing in them are left out.
pub fn sections(req: &[u8], resp: Option<&[u8]>) -> Vec<(Section, Vec<(String, String)>)> {
    let l = layout(req);
    let (path, query) = target_parts(req, &l.first);
    let line = &req[l.first.clone()];
    let method = line.split(|b| *b == b' ').next().unwrap_or_default();
    let method = String::from_utf8_lossy(method).into_owned();
    let mut out = vec![(
        Section::Attributes,
        vec![
            ("Method".to_string(), method),
            ("Path".to_string(), text(req, &path)),
        ],
    )];
    if let Some(q) = query.map(|q| decode_pairs(req, &q))
        && !q.is_empty()
    {
        out.push((Section::Query, q));
    }
    let headers = header_items(req, &l);
    if !l.body.is_empty() && is_form(req, &headers) {
        let b = decode_pairs(req, &l.body);
        if !b.is_empty() {
            out.push((Section::Body, b));
        }
    }
    let ck: Vec<(String, String)> = cookie_lines(req, &headers)
        .into_iter()
        .flat_map(|(_, cookies)| cookies)
        .map(|c| c.shown(req, str::to_string))
        .collect();
    // Always listed, with its count even at 0, as Burp shows it (#976);
    // an empty section still takes an added cookie.
    out.push((Section::Cookies, ck));
    let hs = headers
        .iter()
        .map(|h| h.shown(req, str::to_string))
        .collect();
    out.push((Section::Headers, hs));
    if let Some(r) = resp {
        out.push((Section::ResponseHeaders, util::parse_http(r).headers));
    }
    out
}

/// Apply one Inspector edit to a request: the bytes the edit is about change,
/// and Content-Length with an edited body, nothing else. `None` when the edit
/// does not fit the request (index out of range, read-only section,
/// attributes add/remove).
pub fn apply(req: &[u8], edit: &Edit) -> Option<Vec<u8>> {
    let l = layout(req);
    let edits = match edit.section {
        Section::Attributes => {
            let (_, v) = edit.item.as_ref()?;
            let line = &req[l.first.clone()];
            let line = match edit.index {
                0 => set_word(line, 0, v.trim().as_bytes()),
                1 => {
                    let mut target = v.trim().as_bytes().to_vec();
                    if let (_, Some(q)) = target_parts(req, &l.first) {
                        target.push(b'?');
                        target.extend_from_slice(&req[q]);
                    }
                    set_word(line, 1, &target)
                }
                _ => return None,
            };
            vec![(l.first, line)]
        }
        Section::Query => {
            let (path, query) = target_parts(req, &l.first);
            // Without a query the pair goes after the path, with its '?'.
            let region = query.clone().unwrap_or(path.end..path.end);
            let mut edits = edit_pairs(req, &region, edit.index, &edit.item)?;
            if query.is_none() {
                for (_, with) in &mut edits {
                    with.insert(0, b'?');
                }
            } else if edits == [(region.clone(), Vec::new())] {
                // The last parameter takes the '?' with it.
                edits = vec![(path.end..region.end, Vec::new())];
            }
            edits
        }
        // Without the blank line there is no body to edit.
        Section::Body if !l.ended => return None,
        Section::Body => {
            let mut edits = edit_pairs(req, &l.body, edit.index, &edit.item)?;
            let gone: usize = edits.iter().map(|(at, _)| at.len()).sum();
            let new: usize = edits.iter().map(|(_, with)| with.len()).sum();
            let len = (l.body.len() - gone + new).to_string();
            for h in header_items(req, &l) {
                if is_named(req, &h, "Content-Length") {
                    edits.push(set_header_value(req, &h, &len));
                }
            }
            edits
        }
        Section::Cookies => edit_cookies(req, &l, edit.index, &edit.item)?,
        Section::Headers => {
            let headers = header_items(req, &l);
            match (&edit.item, headers.get(edit.index)) {
                (Some((k, v)), Some(h)) => {
                    let (name, value) = h.shown(req, str::to_string);
                    let mut edits = Vec::new();
                    if k.trim() != name {
                        edits.push((h.name.clone(), k.trim().as_bytes().to_vec()));
                    }
                    if v.trim() != value {
                        edits.push(set_header_value(req, h, v.trim()));
                    }
                    edits
                }
                (Some((k, v)), None) if edit.index == headers.len() => {
                    vec![add_line(&l, &format!("{}: {}", k.trim(), v.trim()))]
                }
                (None, Some(h)) => vec![remove_line(req, &h.whole)],
                _ => return None,
            }
        }
        Section::ResponseHeaders => return None,
    };
    Some(splice(req, edits))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &str = "POST /a/b?x=1&y=two%20words HTTP/1.1\r\nHost: h\r\nCookie: s=1; t=2\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nu=a&v=b";

    fn ed(section: Section, index: usize, item: Option<(&str, &str)>) -> String {
        let e = Edit {
            section,
            index,
            item: item.map(|(k, v)| (k.to_string(), v.to_string())),
        };
        String::from_utf8(apply(REQ.as_bytes(), &e).expect("edit applies")).unwrap()
    }

    #[test]
    fn sections_decode_values_in_burp_order() {
        let s = sections(REQ.as_bytes(), Some(b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n"));
        let names: Vec<_> = s.iter().map(|(k, _)| k.label()).collect();
        assert_eq!(
            names,
            [
                "Request attributes",
                "Request query parameters",
                "Request body parameters",
                "Request cookies",
                "Request headers",
                "Response headers"
            ]
        );
        assert_eq!(s[1].1[1], ("y".to_string(), "two words".to_string()));
        assert_eq!(
            s[3].1,
            vec![("s".into(), "1".into()), ("t".into(), "2".into())]
        );
    }

    /// #976: a request without cookies still lists "Request cookies" (0),
    /// and adding one there writes a Cookie header.
    #[test]
    fn cookies_section_is_listed_at_zero() {
        let req = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
        let s = sections(req, None);
        let cookies = s
            .iter()
            .find(|(k, _)| *k == Section::Cookies)
            .expect("listed");
        assert!(cookies.1.is_empty());
        let e = Edit {
            section: Section::Cookies,
            index: 0,
            item: Some(("sid".into(), "1".into())),
        };
        let out = String::from_utf8(apply(req, &e).expect("adds")).unwrap();
        assert!(
            out.lines().any(|l| l.trim_end() == "Cookie: sid=1"),
            "a request Cookie header line: {out}"
        );
    }

    #[test]
    fn query_edits_encode_and_keep_the_rest() {
        assert!(
            ed(Section::Query, 0, Some(("x", "a&b c")))
                .starts_with("POST /a/b?x=a%26b%20c&y=two%20words HTTP/1.1\r\n")
        );
        assert!(
            ed(Section::Query, 2, Some(("z", "3")))
                .starts_with("POST /a/b?x=1&y=two%20words&z=3 HTTP/1.1\r\n")
        );
        assert!(ed(Section::Query, 1, None).starts_with("POST /a/b?x=1 HTTP/1.1\r\n"));
        let e = Edit {
            section: Section::Query,
            index: 5,
            item: None,
        };
        assert!(apply(REQ.as_bytes(), &e).is_none());
    }

    #[test]
    fn removing_the_last_query_parameter_drops_the_question_mark() {
        let r = apply(
            b"GET /p?a=1 HTTP/1.1\r\nHost: h\r\n\r\n",
            &Edit {
                section: Section::Query,
                index: 0,
                item: None,
            },
        )
        .unwrap();
        assert_eq!(r, b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n");
    }

    #[test]
    fn body_edits_restamp_content_length() {
        let r = ed(Section::Body, 1, Some(("v", "longer value")));
        assert!(
            r.ends_with("\r\nContent-Length: 20\r\n\r\nu=a&v=longer%20value"),
            "{r}"
        );
    }

    #[test]
    fn cookie_and_header_edits() {
        assert!(ed(Section::Cookies, 1, Some(("t", "9"))).contains("\r\nCookie: s=1; t=9\r\n"));
        assert!(
            ed(Section::Cookies, 2, Some(("n", "new"))).contains("\r\nCookie: s=1; t=2; n=new\r\n")
        );
        let gone = ed(Section::Cookies, 0, None);
        let gone = apply(
            gone.as_bytes(),
            &Edit {
                section: Section::Cookies,
                index: 0,
                item: None,
            },
        )
        .unwrap();
        assert!(!String::from_utf8(gone).unwrap().contains("Cookie"));
        assert!(ed(Section::Headers, 0, Some(("Host", "other"))).contains("\r\nHost: other\r\n"));
        assert!(
            ed(Section::Headers, 4, Some(("X-New", "1")))
                .contains("Content-Length: 7\r\nX-New: 1\r\n\r\nu=a")
        );
        assert!(!ed(Section::Headers, 1, None).contains("Cookie:"));
    }

    #[test]
    fn attribute_edits_keep_the_query() {
        assert!(
            ed(Section::Attributes, 0, Some(("Method", "PUT")))
                .starts_with("PUT /a/b?x=1&y=two%20words HTTP/1.1\r\n")
        );
        assert!(
            ed(Section::Attributes, 1, Some(("Path", "/c")))
                .starts_with("POST /c?x=1&y=two%20words HTTP/1.1\r\n")
        );
        assert!(
            apply(
                REQ.as_bytes(),
                &Edit {
                    section: Section::Attributes,
                    index: 0,
                    item: None
                }
            )
            .is_none()
        );
    }

    #[test]
    fn bare_newline_requests_keep_their_line_endings() {
        let r = apply(
            b"GET /?a=1 HTTP/1.1\nHost: h\n\n",
            &Edit {
                section: Section::Headers,
                index: 0,
                item: Some(("Host".into(), "x".into())),
            },
        )
        .unwrap();
        assert_eq!(r, b"GET /?a=1 HTTP/1.1\nHost: x\n\n");
    }

    /// Burp Suite Professional 2026.7.3, Repeater > Inspector, 2026-12-09
    /// (#894): the decoded value below applied to a query parameter and to
    /// a form body parameter gave the same encoding.
    #[test]
    fn encode_param_matches_burps_inspector() {
        assert_eq!(
            encode_param("!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~ a b"),
            "!%22%23%24%25%26'()*%2b%2c-.%2f09%3a%3b%3c%3d%3e%3f%40AZ%5b%5c%5d%5e_%60az%7b%7c%7d~%20a%20b"
        );
        assert_eq!(encode_param("é"), "é");
    }

    fn change(req: &[u8], section: Section, index: usize, item: Option<(&str, &str)>) -> Vec<u8> {
        let e = Edit {
            section,
            index,
            item: item.map(|(k, v)| (k.to_string(), v.to_string())),
        };
        apply(req, &e).expect("edit applies")
    }

    fn replaced(req: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = util::find_sub(req, from).expect("in the request");
        [&req[..at], to, &req[at + from.len()..]].concat()
    }

    /// #1820: bytes that are not UTF-8, unusual spacing and header case
    /// outlive an edit of something else, in every section.
    #[test]
    fn an_edit_changes_only_its_own_bytes() {
        let req = b"POST /\xff?q=\xfe&&r=a+b HTTP/1.1\r\nhost:h\r\nX-Raw:  \xfd \r\ncookie: a=\xfc;b=2\r\nContent-type: application/x-www-form-urlencoded\r\ncontent-length: 9\r\n\r\nu=\xfb&&v=1&";
        let same = |section, index, item, from: &[u8], to: &[u8]| {
            assert_eq!(
                change(req, section, index, Some(item)),
                replaced(req, from, to),
                "{section:?} {index} {item:?}"
            );
        };
        same(Section::Attributes, 0, ("Method", "PUT"), b"POST", b"PUT");
        same(Section::Attributes, 1, ("Path", "/p"), b"/\xff?", b"/p?");
        same(Section::Query, 1, ("r2", "a b"), b"r=a+b", b"r2=a+b");
        same(Section::Query, 1, ("r", "c d"), b"r=a+b", b"r=c%20d");
        same(Section::Query, 2, ("s", "1"), b"a+b", b"a+b&s=1");
        same(Section::Cookies, 1, ("b", "3"), b"b=2", b"b=3");
        same(Section::Cookies, 2, ("c", "3"), b"b=2", b"b=2; c=3");
        same(Section::Headers, 0, ("host", "x"), b"host:h", b"host:x");
        same(Section::Headers, 0, ("Host", "h"), b"host:h", b"Host:h");
        same(Section::Headers, 5, ("X", "1"), b": 9", b": 9\r\nX: 1");

        let body = change(req, Section::Body, 1, Some(("v", "123")));
        let want = replaced(req, b"v=1&", b"v=123&");
        assert_eq!(body, replaced(&want, b": 9", b": 11"));
        let body = change(req, Section::Body, 2, Some(("w", "2")));
        let want = replaced(req, b"v=1&", b"v=1&w=2");
        assert_eq!(body, replaced(&want, b": 9", b": 12"));
    }

    #[test]
    fn a_removed_item_takes_one_separator() {
        let req = b"GET /?a=1&&b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=1;t=2; u=3\r\nX: 1\r\n\r\n";
        let gone = |section, index, from: &[u8], to: &[u8]| {
            assert_eq!(
                change(req, section, index, None),
                replaced(req, from, to),
                "{section:?} {index}"
            );
        };
        gone(Section::Query, 0, b"a=1&&b=2", b"&b=2");
        gone(Section::Query, 1, b"a=1&&b=2", b"a=1&");
        gone(Section::Cookies, 0, b"s=1;", b"");
        gone(Section::Cookies, 2, b"; u=3", b"");
        gone(Section::Headers, 0, b"Host: h\r\n", b"");
        gone(Section::Headers, 2, b"X: 1\r\n", b"");
    }

    #[test]
    fn a_name_without_a_separator_and_an_empty_value_can_be_edited() {
        let req = b"GET /?flag&x= HTTP/1.1\r\nHost: h\r\nX:\r\nCookie:\r\n\r\n";
        let same = |section, index, item, from: &[u8], to: &[u8]| {
            assert_eq!(
                change(req, section, index, Some(item)),
                replaced(req, from, to),
                "{section:?} {index} {item:?}"
            );
        };
        same(Section::Query, 0, ("on", ""), b"flag", b"on");
        same(Section::Query, 0, ("on", "1"), b"flag", b"on=1");
        same(Section::Query, 1, ("x", "1"), b"x=", b"x=1");
        same(Section::Headers, 1, ("X", "1"), b"X:", b"X: 1");
        same(Section::Cookies, 0, ("s", "1"), b"Cookie:", b"Cookie: s=1");
        let first = change(
            b"GET /p HTTP/1.1\r\n\r\n",
            Section::Query,
            0,
            Some(("a", "1")),
        );
        assert_eq!(first, b"GET /p?a=1 HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn a_head_without_a_blank_line_takes_a_header_but_no_body() {
        let req = b"GET / HTTP/1.1\r\nHost: h\r\n";
        assert_eq!(
            change(req, Section::Headers, 1, Some(("X", "1"))),
            b"GET / HTTP/1.1\r\nHost: h\r\nX: 1\r\n"
        );
        let body = Edit {
            section: Section::Body,
            index: 0,
            item: Some(("a".into(), "1".into())),
        };
        assert!(apply(req, &body).is_none());
        assert!(!sections(b"", None).is_empty());
    }

    #[test]
    fn a_new_version_keeps_the_other_bytes() {
        assert_eq!(
            with_version(b"GET /\xff HTTP/1.1\r\nX: \xfe\r\n\r\n\xfd", "HTTP/2"),
            b"GET /\xff HTTP/2\r\nX: \xfe\r\n\r\n\xfd"
        );
        assert_eq!(with_version(b"GET /", "HTTP/3"), b"GET / HTTP/3");
        assert_eq!(with_version(b"\xff\r\n", "HTTP/2"), b"\xff\r\n");
    }
}
