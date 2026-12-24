//! XML and HTML laid out one element per line.

use super::{code, json, new_line};
use crate::body_kind::BodyKind;

/// The end of the tag, comment or declaration `text` starts with; `None` when
/// it is cut. A `>` inside quotes or a DOCTYPE's `[...]` does not end it.
fn markup_end(text: &str) -> Option<usize> {
    if text.starts_with("<!--") {
        return text.find("-->").map(|i| i + 3);
    }
    if text.starts_with("<![CDATA[") {
        return text.find("]]>").map(|i| i + 3);
    }
    if text.starts_with("<?") {
        return text.find("?>").map(|i| i + 2);
    }
    let declaration = text.starts_with("<!");
    let (mut quote, mut subset) = (None, false);
    // A quote opens a value only after `=`; elsewhere it is a stray mark.
    let mut value = false;
    for (i, b) in text.bytes().enumerate().skip(1) {
        match (quote, b) {
            (Some(q), _) if q == b => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') if value || declaration => quote = Some(b),
            (None, b'[') if declaration => subset = true,
            (None, b']') if declaration => subset = false,
            (None, b'>') if !subset => return Some(i + 1),
            _ => {}
        }
        value = b == b'=' || value && b.is_ascii_whitespace();
    }
    None
}

/// The name in an opening or closing tag.
fn tag_name(tag: &str) -> &str {
    let from = tag.trim_start_matches(['<', '/']);
    let to = from
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(from.len());
    &from[..to]
}

/// XML with one element per line; an element holding only text stays on one
/// line. `None` when the text is not XML, as when its tags do not balance.
/// Elements left open are taken for a document that was cut only when it is
/// `named` XML or says so itself.
pub(super) fn xml(text: &str, named: bool) -> Option<String> {
    let text = text.trim();
    let start = text.trim_start_matches('\u{feff}');
    if !start.starts_with('<') {
        return None;
    }
    let may_be_cut = named || start.starts_with("<?xml");
    let mut out = String::with_capacity(text.len() * 2);
    out.push_str(&text[..text.len() - start.len()]);

    // Tokens: tags (comments, CDATA and declarations too) and runs of text.
    let mut tokens: Vec<&str> = Vec::new();
    let mut rest = start;
    let mut cut = false;
    while !rest.is_empty() {
        let end = if rest.starts_with('<') {
            markup_end(rest).unwrap_or_else(|| {
                cut = true;
                rest.len()
            })
        } else {
            rest.find('<').unwrap_or(rest.len())
        };
        let token = rest[..end].trim();
        if !token.is_empty() {
            tokens.push(token);
        }
        rest = &rest[end..];
    }
    if cut && !may_be_cut {
        return None;
    }
    let whole = tokens.len() - usize::from(cut);
    let opens = |t: &str| {
        t.starts_with('<')
            && !t.ends_with("/>")
            && !["</", "<?", "<!"].iter().any(|no| t.starts_with(no))
    };
    let is_text = |t: &str| !t.starts_with('<') || t.starts_with("<![CDATA[");
    if !tokens[..whole]
        .iter()
        .any(|t| t.starts_with('<') && !is_text(t))
    {
        return None;
    }

    let mut open: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i];
        let closes = |t: Option<&&str>| {
            t.is_some_and(|t| t.starts_with("</") && tag_name(t) == tag_name(token))
        };
        let mut used = 1;
        if i < whole && token.starts_with("</") && open.pop()? != tag_name(token) {
            return None;
        }
        if i > 0 {
            new_line(&mut out, open.len());
        }
        out.push_str(token);
        if i < whole && opens(token) {
            // <a></a> and <a>text</a> stay on one line.
            if closes(tokens[..whole].get(i + 1)) {
                used = 2;
            } else if tokens.get(i + 1).is_some_and(|t| is_text(t))
                && closes(tokens[..whole].get(i + 2))
            {
                used = 3;
            } else {
                open.push(tag_name(token));
            }
            for more in &tokens[i + 1..i + used] {
                out.push_str(more);
            }
        }
        i += used;
    }
    (open.is_empty() || may_be_cut).then_some(out)
}

/// Elements that start a line of their own.
const BLOCKS: &[&str] = &[
    "address",
    "article",
    "aside",
    "base",
    "blockquote",
    "body",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dialog",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "iframe",
    "legend",
    "li",
    "link",
    "main",
    "menu",
    "meta",
    "nav",
    "noscript",
    "ol",
    "optgroup",
    "option",
    "p",
    "pre",
    "script",
    "section",
    "select",
    "style",
    "summary",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "ul",
];

/// Of those, the ones that hold nothing and have no closing tag.
const EMPTY: &[&str] = &["base", "col", "frame", "hr", "link", "meta"];

/// Whether opening `new` ends an open `old` whose closing tag was left out.
fn ends(new: &str, old: &str) -> bool {
    match old {
        "p" => !matches!(
            new,
            "script" | "style" | "template" | "noscript" | "option" | "select"
        ),
        "li" => new == "li",
        "dt" | "dd" => matches!(new, "dt" | "dd"),
        "option" => matches!(new, "option" | "optgroup"),
        "optgroup" => new == "optgroup",
        "td" | "th" => matches!(new, "td" | "th" | "tr" | "tbody" | "tfoot" | "thead"),
        "tr" => matches!(new, "tr" | "tbody" | "tfoot" | "thead"),
        "thead" | "tbody" | "tfoot" => matches!(new, "tbody" | "tfoot"),
        "head" => new == "body",
        _ => false,
    }
}

/// How far up the open elements a closing tag looks for its own.
const LOOK_UP: usize = 256;

/// The page being laid out.
struct Page {
    out: String,
    /// The line being put together, and how far in it goes.
    line: String,
    depth: usize,
    /// Open elements that start lines, in lower case.
    open: Vec<String>,
    /// `out` ends in text whose closing tag must follow it directly.
    joined: bool,
}

impl Page {
    /// Finish the line being put together.
    fn flush(&mut self) {
        let line = self.line.trim();
        if !line.is_empty() {
            if !self.out.is_empty() {
                new_line(&mut self.out, self.depth);
            }
            self.out.push_str(line);
        }
        self.line.clear();
        self.depth = self.open.len();
    }

    /// Text and inline tags stay in the line; the page's own line breaks stay.
    fn text(&mut self, text: &str) {
        for (i, part) in text.split('\n').enumerate() {
            if i > 0 {
                self.flush();
            }
            self.line.push_str(part);
        }
    }

    /// Close the innermost open element.
    fn pop(&mut self) {
        self.flush();
        self.open.pop();
        self.depth = self.open.len();
    }

    fn close(&mut self, tag: &str, name: &str) {
        if std::mem::take(&mut self.joined) {
            self.out.push_str(tag);
            self.open.pop();
            self.depth = self.open.len();
            return;
        }
        let from = self.open.len().saturating_sub(LOOK_UP);
        let Some(at) = self.open[from..].iter().rposition(|open| open == name) else {
            // Closes nothing.
            self.line.push_str(tag);
            return;
        };
        while self.open.len() > from + at + 1 {
            self.pop();
        }
        // `<p>text</p>` is still on one line: the line began with its tag.
        let same_line = self.depth + 1 == self.open.len() && !self.line.trim().is_empty();
        if !same_line {
            self.pop();
        }
        self.line.push_str(tag);
        if same_line {
            self.open.pop();
        }
        self.flush();
    }
}

/// A page with each block element on its own line. Inline elements stay in
/// their text, and `pre`, `textarea`, scripts and styles keep theirs; a packed
/// script or style is laid out as code. HTML never fails to parse, so only a
/// text without tags is left alone.
pub(super) fn html(text: &str) -> Option<String> {
    let has_tag = text
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b'<' && (w[1].is_ascii_alphabetic() || w[1] == b'!'));
    if !has_tag {
        return None;
    }
    let mut page = Page {
        out: String::with_capacity(text.len() * 2),
        line: String::new(),
        depth: 0,
        open: Vec::new(),
        joined: false,
    };
    let mut rest = text.trim();
    while !rest.is_empty() {
        let is_tag = rest.starts_with('<')
            && rest
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?'));
        if !is_tag {
            // The first character may be a `<` that begins no tag.
            let first = rest.chars().next().map_or(0, char::len_utf8);
            let end = rest[first..].find('<').map_or(rest.len(), |i| i + first);
            page.text(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        let (tag, after) = rest.split_at(markup_end(rest).unwrap_or(rest.len()));
        rest = after;
        let name = tag_name(tag).to_ascii_lowercase();
        let name = name.as_str();
        if tag.starts_with("<!") || tag.starts_with("<?") {
            if !tag.starts_with("<!--") {
                page.flush();
            }
            page.line.push_str(tag);
            if !tag.starts_with("<!--") {
                page.flush();
            }
        } else if name == "br" {
            page.line.push_str(tag);
            page.flush();
        } else if !BLOCKS.contains(&name) {
            page.line.push_str(tag);
        } else if tag.starts_with("</") {
            page.close(tag, name);
        } else {
            page.flush();
            while page.open.last().is_some_and(|old| ends(name, old)) {
                page.pop();
            }
            page.depth = page.open.len();
            page.line.push_str(tag);
            if EMPTY.contains(&name) {
                page.flush();
            } else if matches!(name, "script" | "style" | "pre" | "textarea") {
                let end = closing_tag(rest, name).unwrap_or(rest.len());
                let (inside, after) = rest.split_at(end);
                rest = after;
                raw(&mut page, tag, name, inside);
            } else {
                page.open.push(name.to_owned());
            }
        }
    }
    page.flush();
    Some(page.out)
}

/// Where `</name` starts in `text`, in either case.
fn closing_tag(text: &str, name: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = text[from..].find("</") {
        let at = from + i;
        let tail = text.as_bytes().get(at + 2..at + 2 + name.len());
        if tail.is_some_and(|t| t.eq_ignore_ascii_case(name.as_bytes())) {
            return Some(at);
        }
        from = at + 2;
    }
    None
}

/// The content of an element whose text is not markup, and its closing tag's
/// place: `inside` follows `tag`, which is on the page's line.
fn raw(page: &mut Page, tag: &str, name: &str, inside: &str) {
    page.open.push(name.to_owned());
    let laid = match name {
        "script" => script(tag, inside),
        "style" => code::style(inside),
        _ => None,
    };
    if let Some(laid) = laid {
        page.flush();
        // White space inside a template string is part of it.
        let depth = if laid.contains('`') {
            0
        } else {
            page.open.len()
        };
        for line in laid.lines() {
            new_line(&mut page.out, depth);
            page.out.push_str(line);
        }
    } else if let Some((first, more)) = inside.split_once('\n') {
        // As it is, line for line.
        page.line.push_str(first);
        page.flush();
        let (more, last) = more.rsplit_once('\n').unwrap_or(("", more));
        for line in more.lines() {
            page.out.push('\n');
            page.out.push_str(line);
        }
        // Only the indentation of the closing tag is on a blank last line.
        if !last.trim().is_empty() {
            page.out.push('\n');
            page.out.push_str(last);
            page.joined = true;
        }
    } else {
        page.line.push_str(inside);
    }
}

fn script(tag: &str, text: &str) -> Option<String> {
    let tag = tag.to_ascii_lowercase();
    if tag.contains("json") || tag.contains("importmap") {
        return json::layout(text);
    }
    // A template or another language is not JavaScript.
    let plain = !tag.contains("type=") || tag.contains("javascript") || tag.contains("module");
    if BodyKind::of(None, text) == BodyKind::Json {
        return json::layout(text);
    }
    plain.then(|| code::script(text)).flatten()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::pretty) const DOCUMENT: &str = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///é>\">]><r a=\"1>0\"><b>t é</b><c/><d><![CDATA[<raw>]]></d><!-- > --></r>";
    pub(in crate::pretty) const PAGE: &str = "<!DOCTYPE html><html><head><title>Shop é</title><meta charset=utf-8><script src=\"/a.js\"></script><style>a{b:c}</style></head><body class=\"x>y\"><h1>Hi <b>you</b></h1><ul><li>one<li>two</ul><pre> a\n  b </pre><p>x<br>y</p><script>var a='</b>';</script></body></html>";

    #[test]
    fn xml_is_indented_and_other_text_is_left_alone() {
        let text = "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"x\"><soap:Body><user id=\"7\"><name>Ann &amp; Bo</name><tags/><note></note><!-- c --><data><![CDATA[<raw>]]></data></user></soap:Body></soap:Envelope>";
        let want = "<?xml version=\"1.0\"?>\n<soap:Envelope xmlns:soap=\"x\">\n  <soap:Body>\n    <user id=\"7\">\n      <name>Ann &amp; Bo</name>\n      <tags/>\n      <note></note>\n      <!-- c -->\n      <data><![CDATA[<raw>]]></data>\n    </user>\n  </soap:Body>\n</soap:Envelope>";
        assert_eq!(xml(text, false).as_deref(), Some(want));
        // Already formatted input comes out the same.
        assert_eq!(xml(want, false).as_deref(), Some(want));
        for text in [
            "just text",
            "<a><b></a></b>",
            "<a><b>",
            "<user> said hi",
            "< 5",
        ] {
            assert_eq!(xml(text, false), None, "{text}");
        }
    }

    #[test]
    fn xml_reads_quotes_a_doctype_and_a_cut_document() {
        assert_eq!(
            xml(DOCUMENT, false).as_deref(),
            Some(
                "<?xml version=\"1.0\"?>\n<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///é>\">]>\n<r a=\"1>0\">\n  <b>t é</b>\n  <c/>\n  <d><![CDATA[<raw>]]></d>\n  <!-- > -->\n</r>"
            )
        );
        assert_eq!(
            xml("<a><b>1</b><b>2</b><b x=\"", true).as_deref(),
            Some("<a>\n  <b>1</b>\n  <b>2</b>\n  <b x=\"")
        );
        assert_eq!(
            xml("<?xml version=\"1.0\"?><a><b>so far", false).as_deref(),
            Some("<?xml version=\"1.0\"?>\n<a>\n  <b>\n    so far")
        );
        // Tags that cross are wrong wherever the document ends.
        assert_eq!(xml("<a><b></a>", true), None);
    }

    #[test]
    fn a_page_has_its_blocks_on_their_own_lines() {
        assert_eq!(
            html(PAGE).as_deref(),
            Some(
                "<!DOCTYPE html>\n<html>\n  <head>\n    <title>Shop é</title>\n    <meta charset=utf-8>\n    <script src=\"/a.js\"></script>\n    <style>a{b:c}</style>\n  </head>\n  <body class=\"x>y\">\n    <h1>Hi <b>you</b></h1>\n    <ul>\n      <li>one\n      <li>two\n    </ul>\n    <pre> a\n  b </pre>\n    <p>x<br>\n      y\n    </p>\n    <script>var a='</b>';</script>\n  </body>\n</html>"
            )
        );
        assert_eq!(html("no tags, 1 < 2\n  here"), None);
    }

    #[test]
    fn a_page_laid_out_twice_is_the_same() {
        let once = html(PAGE).expect("laid out");
        assert_eq!(html(&once).as_deref(), Some(once.as_str()));
    }

    #[test]
    fn a_packed_script_or_data_in_a_page_is_laid_out() {
        let page = format!(
            "<div><script>{}</script><script type=\"application/ld+json\">{{\"a\":1}}</script></div>",
            "f(1);".repeat(60)
        );
        let out = html(&page).expect("laid out");
        assert!(
            out.starts_with("<div>\n  <script>\n    f(1);\n    f(1);\n"),
            "{out}"
        );
        assert!(
            out.ends_with("<script type=\"application/ld+json\">\n    {\n      \"a\": 1\n    }\n  </script>\n</div>"),
            "{out}"
        );
    }

    /// Deep and broken pages cost time in step with their size.
    #[test]
    fn a_page_of_open_tags_does_not_take_long() {
        let started = std::time::Instant::now();
        for bad in [
            "<div>",
            "<a title=\"x>",
            "</p>",
            "<p><div></li>",
            "<script>",
            "<!--",
            "<td>",
        ] {
            let page = bad.repeat((1 << 18) / bad.len());
            let out = html(&page).unwrap_or_default();
            assert!(out.len() < 100 << 20);
            let _ = xml(&page, true);
        }
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }
}
