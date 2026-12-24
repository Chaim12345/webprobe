// Burp's MIME types for HTTP responses: the type a Content-Type header
// states, the type Burp sniffs from the body, and the label the HTTP history
// "MIME type" column shows. Shared by the history filter, the crawler and
// the scanner.
//
// Clean-room port of the behaviour of Burp 2026.7.1 (burp.Zh63 for stated
// types, burp.Zmby and its rules for sniffing, burp.Zxxq for the history
// column, burp.Zmlg.ZI for the labels), checked against Burp on the body
// corpus in qa/burp-captures-2026-12-09/montoya-http/sniff.

use std::cell::Cell;

/// Burp's MIME code for a Content-Type value (burp.Zh63): 0 for no header,
/// 1 when Burp does not recognise the type.
pub fn stated_code(content_type: &str) -> u16 {
    let l = content_type.to_ascii_lowercase();
    let has = |s: &str| l.contains(s);
    if has("html") && !has("application/vnd") {
        256
    } else if has("json") {
        260
    } else if has("yaml") || has("yml") {
        263
    } else if has("text/event-stream") {
        264
    } else if has("script") {
        259
    } else if has("text/css") {
        258
    } else if has("image") {
        if has("jpeg") {
            513
        } else if has("png") {
            515
        } else if has("gif") {
            514
        } else if has("bmp") {
            516
        } else if has("tiff") {
            517
        } else if has("svg") {
            518
        } else {
            512
        }
    } else if has("text/plain") {
        257
    } else if has("xml") {
        262
    } else if has("text/rtf") {
        261
    } else if has("sound") || has("audio") {
        768
    } else if has("video") || has("application/ogg") {
        769
    } else if has("application/x-shockwave-flash") {
        1026
    } else if (has("application/font") || l.starts_with("font/")) && has("woff2") {
        1537
    } else if (has("application/font") || l.starts_with("font/")) && has("woff") {
        1536
    } else if has("application") {
        1025
    } else {
        1
    }
}

/// The stated code over every Content-Type header value: duplicates count
/// once and the last value Burp recognises wins (burp.Zh63.Zf).
pub fn stated_code_all<'a>(values: impl IntoIterator<Item = &'a str>) -> u16 {
    let mut seen: Vec<&str> = Vec::new();
    let mut code = 0;
    for v in values {
        let v = v.trim();
        if seen.contains(&v) {
            continue;
        }
        seen.push(v);
        let c = stated_code(v);
        if c != 0 {
            code = c;
        }
    }
    code
}

/// Burp's history "MIME type" label for a response with these Content-Type
/// header values and this body.
pub fn burp_mime_all<'a>(
    content_types: impl IntoIterator<Item = &'a str>,
    body: &[u8],
) -> &'static str {
    label(burp_mime_code_all(content_types, body))
}

/// [`burp_mime_all`] as the code [`label`] names, for a caller that keeps
/// the answer.
pub fn burp_mime_code_all<'a>(
    content_types: impl IntoIterator<Item = &'a str>,
    body: &[u8],
) -> u16 {
    let stated = stated_code_all(content_types);
    history_code_with(stated, || inferred_code(stated, body))
}

fn texty(code: u16) -> bool {
    matches!(code, 257..=259)
}

/// The inferred type: the sniffed one, except that a stated plain-text,
/// script or CSS type stays when the body also sniffs as one of those.
pub fn inferred_code(stated: u16, body: &[u8]) -> u16 {
    let sniffed = sniff(body);
    if !texty(stated) || !texty(sniffed) {
        sniffed
    } else {
        stated
    }
}

/// [`history_code`] for a caller that has not sniffed the body yet: a stated
/// type Burp recognises is the answer, and then the body is not read at all.
pub fn history_code_with(stated: u16, inferred: impl FnOnce() -> u16) -> u16 {
    if stated > 1 {
        stated
    } else {
        history_code(stated, inferred())
    }
}

/// The code the HTTP history shows: the stated type when Burp recognises
/// it, else the inferred one, else none (burp.Zxxq.PRIORITISE_STATED_TYPE).
pub fn history_code(stated: u16, inferred: u16) -> u16 {
    if stated > 1 {
        stated
    } else if inferred > 1 {
        inferred
    } else {
        0
    }
}

/// The history column's label for a code (burp.Zmlg.ZI).
pub fn label(code: u16) -> &'static str {
    match code {
        256 => "HTML",
        257 => "text",
        258 => "CSS",
        259 => "script",
        260 => "JSON",
        261 => "RTF",
        262 => "XML",
        263 => "YAML",
        264 => "SSE",
        512 => "image",
        513 => "JPEG",
        514 => "GIF",
        515 => "PNG",
        516 => "BMP",
        517 => "TIFF",
        518 => "SVG",
        768 => "sound",
        769 => "video",
        1025 => "app",
        1026 => "flash",
        1536 | 1537 => "woff",
        _ => "",
    }
}

/// Burp's history "MIME type" label for a response with this Content-Type
/// value ("" for none) and body.
pub fn burp_mime(content_type: &str, body: &[u8]) -> &'static str {
    let stated = if content_type.trim().is_empty() {
        0
    } else {
        stated_code(content_type)
    };
    label(history_code_with(stated, || inferred_code(stated, body)))
}

/// How much of a body [`sniff`] reads.
pub const SNIFF_MAX: usize = 256 * 1024;

/// Burp's content sniffer (burp.Zmby): 0 for an empty or blank body, 1 when
/// nothing is recognised. Bytes are compared as Java's signed bytes, so a
/// byte of 0x80 or more counts as whitespace and as a control byte, as in
/// Burp.
///
/// Only the first [`SNIFF_MAX`] bytes are read. Burp reads the whole body,
/// in several passes; on a large download that is seconds of work on the
/// connection that carried it, for an answer its start already gives.
pub fn sniff(body: &[u8]) -> u16 {
    Sniffer::new(body).run().unwrap_or(1)
}

struct Sniffer<'a> {
    b: &'a [u8],
    n: usize,
    controls: usize,
    limit: usize,
    length: usize,
    comments_seen: bool,
    word_seen: bool,
    /// Bytes looked at so far, a byte read twice counting twice.
    work: Cell<usize>,
}

/// An out-of-range read: Burp's sniffer fails and reports "unrecognised".
type R<T> = Option<T>;

fn lower(x: u8) -> u8 {
    x.to_ascii_lowercase()
}

const MAGIC: [(&[u8], u16); 10] = [
    (&[0xff, 0xd8], 513),
    (b"GIF", 514),
    (&[0x89, b'P', b'N', b'G'], 515),
    (b"BM", 516),
    (&[b'I', b'I', b'B', 0], 517),
    (&[b'M', b'M', 0, b'B'], 517),
    (b"FWS", 1026),
    (b"CWS", 1026),
    (b"wOFF", 1536),
    (b"wOF2", 1537),
];
const HTML_TAGS: [&[u8]; 11] = [
    b"<html", b"<head", b"<title", b"<body", b"<div", b"<img", b"<meta", b"<script", b"<a href",
    b"<font", b"<table",
];
const HTML_NAMES: [&str; 20] = [
    "html", "script", "div", "head", "body", "span", "title", "a", "meta", "p", "link", "style",
    "img", "table", "form", "iframe", "frame", "frameset", "noframes", "input",
];
const SCRIPT_WORDS: [&[u8]; 4] = [b"function", b"document.", b"for ", b"var "];

impl<'a> Sniffer<'a> {
    fn new(body: &'a [u8]) -> Sniffer<'a> {
        let body = &body[..body.len().min(SNIFF_MAX)];
        Sniffer {
            b: body,
            n: body.len(),
            controls: 0,
            limit: 0,
            length: 0,
            comments_seen: false,
            word_seen: false,
            work: Cell::new(0),
        }
    }

    fn did(&self, bytes: usize) {
        self.work.set(self.work.get() + bytes + 1);
    }

    /// [`Sniffer::scan`] asks the same questions at every position, and a
    /// body can be written so that each answer takes a walk to its end. An
    /// ordinary body stays far below this.
    fn tired(&self) -> bool {
        self.work.get() > 64 * self.n + 1_000_000
    }

    fn fresh(&self) -> R<()> {
        (!self.tired()).then_some(())
    }

    /// The byte as Java sees it (signed).
    fn s(&self, i: usize) -> i8 {
        self.b[i] as i8
    }

    fn at(&self, i: usize) -> R<u8> {
        self.b.get(i).copied()
    }

    fn at_i(&self, i: isize) -> R<u8> {
        if i < 0 { None } else { self.at(i as usize) }
    }

    fn run(&mut self) -> R<u16> {
        let mut pos = 0usize;
        if self.n == pos {
            return Some(0);
        }
        self.length = self.n - pos;
        pos += self.bom(pos);
        self.limit = 10 + self.n / 100;
        let mut c = 0;
        for i in pos..self.n {
            let x = self.s(i);
            if x < 32 && x != 9 && x != 10 && x != 13 {
                c += 1;
            }
            if c >= self.limit {
                break;
            }
        }
        self.controls = c;
        let r = self.binary(pos);
        if r != 1 {
            return Some(r);
        }
        let r = self.text_first(&mut pos)?;
        if r != 1 {
            return Some(r);
        }
        self.text_second(pos)
    }

    fn bom(&self, p: usize) -> usize {
        let boms: [&[u8]; 5] = [
            &[0xef, 0xbb, 0xbf],
            &[0xfe, 0xff, 0, 0],
            &[0xff, 0xfe, 0, 0],
            &[0xfe, 0xff],
            &[0xff, 0xfe],
        ];
        boms.iter()
            .find(|m| self.prefix(p, m, false))
            .map_or(0, |m| m.len())
    }

    /// The pattern at p; when not case-sensitive, the input is lower-cased.
    fn prefix(&self, p: usize, pat: &[u8], case_sensitive: bool) -> bool {
        if p > self.n || pat.len() > self.n - p {
            return false;
        }
        pat.iter().enumerate().all(|(k, &y)| {
            let x = self.b[p + k];
            (if case_sensitive { x } else { lower(x) }) == y
        })
    }

    fn exact(&self, p: usize, pat: &[u8]) -> R<bool> {
        for (k, &y) in pat.iter().enumerate() {
            if self.at(p + k)? != y {
                return Some(false);
            }
        }
        Some(true)
    }

    /// First index of the pattern in [from, to).
    fn find(&self, pat: &[u8], ignore_case: bool, from: usize, to: usize) -> Option<usize> {
        let end = to.min(self.n);
        let mut i = from;
        while i + pat.len() <= end {
            if pat.iter().enumerate().all(|(k, &y)| {
                let x = self.b[i + k];
                if ignore_case {
                    lower(x) == lower(y)
                } else {
                    x == y
                }
            }) {
                self.did(i - from);
                return Some(i);
            }
            i += 1;
        }
        self.did(i - from);
        None
    }

    fn index_of(&self, c: u8, from: usize, to: usize) -> Option<usize> {
        let to = to.min(self.n);
        let found = (from..to).find(|&i| self.b[i] == c);
        self.did(found.unwrap_or(to).saturating_sub(from));
        found
    }

    fn binary(&self, p: usize) -> u16 {
        if !(self.controls > 0 && self.length > 5) {
            return 1;
        }
        for (m, code) in MAGIC {
            if self.prefix(p, m, true) {
                if code == 513
                    && !(self.n >= 2 && self.b[self.n - 2] == 0xff && self.b[self.n - 1] == 0xd9)
                {
                    return 1;
                }
                return code;
            }
        }
        1
    }

    /// Whitespace (any signed byte at or below space).
    fn ws(&self, p: usize) -> usize {
        let mut k = 0;
        while p + k < self.n && self.s(p + k) <= 32 {
            k += 1;
        }
        self.did(k);
        k
    }

    fn line_comment(&mut self, p: usize) -> R<usize> {
        if p < self.n && self.b[p] == b'/' && self.at(p + 1)? == b'/' {
            self.comments_seen = true;
            let mut i = p + 2;
            while i < self.n && self.b[i] != b'\n' {
                i += 1;
            }
            return Some(i - p);
        }
        Some(0)
    }

    fn block_comment(&mut self, p: usize) -> R<usize> {
        if p < self.n && self.b[p] == b'/' && self.at(p + 1)? == b'*' {
            self.comments_seen = true;
            let mut i = p + 2;
            while i + 1 < self.n && (self.b[i] != b'*' || self.b[i + 1] != b'/') {
                i += 1;
            }
            return Some(i + 2 - p);
        }
        Some(0)
    }

    fn html_comment(&self, p: usize) -> R<usize> {
        if self.n > p + 4 && self.exact(p, b"<!--")? {
            if let Some(e) = self.find(b"-->", false, p + 4, self.n) {
                let mut e = e + 3;
                e += self.ws(e);
                if e < self.n {
                    return Some(e - p - 1);
                }
            }
            return Some(1);
        }
        Some(0)
    }

    /// Comments (// and /* */) and whitespace.
    fn skip_comments(&mut self, p: usize) -> R<usize> {
        let mut i = p;
        while i + 1 < self.n {
            i += self.line_comment(i)?;
            i += self.block_comment(i)?;
            if i < self.n && self.s(i) > 32 {
                break;
            }
            if i + 1 < self.n {
                i += 1;
            }
        }
        i += self.ws(i);
        Some(i - p)
    }

    /// An XML declaration and the whitespace after it.
    fn xml_decl(&self, p: usize) -> usize {
        if self.prefix(p, b"<?xml", false)
            && let Some(gt) = self.index_of(b'>', p, self.n).filter(|&g| g > 0)
        {
            let i = gt + 1;
            return i + self.ws(i) - p;
        }
        0
    }

    fn text_first(&mut self, pos: &mut usize) -> R<u16> {
        *pos += self.skip_comments(*pos)?;
        if *pos == self.n && self.comments_seen {
            return Some(259);
        }
        let r = self.html_comment_only(*pos)?;
        if r != 1 {
            return Some(r);
        }
        if *pos == self.n {
            return Some(0);
        }
        // A comment that runs to the end leaves the cursor past it, as in Burp.
        if self.n > *pos + 5 && self.exact(*pos, b"{\\rtf")? {
            return Some(261);
        }
        if self.prefix(*pos, b"<?xml", false)
            && self
                .find(b"<!doctype html", true, *pos, self.n)
                .is_none_or(|i| i == 0)
        {
            return Some(262);
        }
        *pos += self.xml_decl(*pos);
        let r = self.doctype_html(*pos)?;
        if r != 1 {
            return Some(r);
        }
        let r = self.doctype_xml(*pos)?;
        if r != 1 {
            return Some(r);
        }
        if self.prefix(*pos, b"<html", false) || self.prefix(*pos, b"<head", false) {
            return Some(256);
        }
        if self.prefix(*pos, b"@import", false) {
            return Some(258);
        }
        if self.prefix(*pos, b"<cross-domain-policy>", false) {
            return Some(262);
        }
        Some(1)
    }

    /// A body that is one HTML comment, after an optional XML declaration.
    fn html_comment_only(&mut self, p: usize) -> R<u16> {
        let mut q = p + self.skip_comments(p)?;
        q += self.xml_decl(q);
        q += self.skip_comments(q)?;
        if !(q + 4 < self.n && self.exact(q, b"<!--")?) {
            return Some(1);
        }
        let r = q + 1;
        if r + 3 >= self.n {
            return Some(1);
        }
        let Some(e) = self.find(b"-->", false, r, self.n) else {
            return Some(1);
        };
        let f = e + 3;
        if f + self.skip_comments(f)? != self.n {
            return Some(1);
        }
        let s = p + self.skip_comments(p)?;
        Some(if self.xml_decl(s) > 0 { 262 } else { 256 })
    }

    fn doctype_ahead(&mut self, p: usize) -> R<bool> {
        let mut q = p + self.xml_decl(p);
        q += self.skip_comments(q)?;
        Some(self.prefix(q, b"<!doctype", false))
    }

    fn after_doctype(&mut self, p: usize) -> R<usize> {
        let d = self.find(b"<!doctype", true, p, self.n)?;
        let q = d + 9;
        Some(q + self.skip_comments(q)?)
    }

    fn html_at(&self, p: usize) -> bool {
        self.find(b"html", true, p, p + 4).is_some()
    }

    fn after_word(&mut self, p: usize) -> R<usize> {
        let mut i = p;
        while i < self.n && self.s(i) > 32 && self.b[i] != b'>' {
            i += 1;
        }
        Some(i + self.skip_comments(i)?)
    }

    fn doctype_html(&mut self, p: usize) -> R<u16> {
        if !self.doctype_ahead(p)? {
            return Some(1);
        }
        let q = self.after_doctype(p)?;
        if self.html_at(q) {
            return Some(256);
        }
        let w = self.after_word(q)?;
        if self.find(b"PUBLIC", true, w, w + 6).is_some() {
            let mut s = w + 6;
            s += self.skip_comments(s)?;
            // Burp bounds the search by the quote's index, not its distance.
            let quote = self
                .index_of(b'"', s + 1, self.n)
                .map_or(-1isize, |i| i as isize);
            let to = s as isize + quote;
            if to > s as isize && self.find(b"html", true, s, to as usize).is_some() {
                return Some(256);
            }
        }
        Some(1)
    }

    fn doctype_xml(&mut self, p: usize) -> R<u16> {
        if !self.doctype_ahead(p)? {
            return Some(1);
        }
        let q = self.after_doctype(p)?;
        if self.html_at(q) {
            return Some(1);
        }
        let w = self.after_word(q)?;
        if self.find(b"SYSTEM", true, w, w + 6).is_some()
            || self.find(b"PUBLIC", true, w, w + 6).is_some()
        {
            return Some(262);
        }
        Some(1)
    }

    fn text_second(&mut self, p: usize) -> R<u16> {
        if self.controls >= self.limit {
            return Some(1);
        }
        let r = match self.scan(p) {
            // Nothing found in the time there is; the tags are still looked for.
            None if self.tired() => 1,
            r => r?,
        };
        if r != 1 {
            return Some(r);
        }
        if self.find(b"<rss", true, p, self.n).is_some() {
            return Some(262);
        }
        let r = self.single_element(p)?;
        if r != 1 {
            return Some(r);
        }
        if HTML_TAGS
            .iter()
            .any(|t| self.find(t, true, p, self.n).is_some())
        {
            return Some(256);
        }
        if self.comments_seen {
            return Some(259);
        }
        if self.controls == 0 {
            return Some(257);
        }
        Some(1)
    }

    fn comments_at(&mut self, p: usize) -> R<usize> {
        let mut k = 0;
        k += self.line_comment(p + k)?;
        k += self.block_comment(p + k)?;
        k += self.html_comment(p + k)?;
        Some(k)
    }

    /// Walk the text up to the first tag, looking for script, CSS or JSON.
    fn scan(&mut self, start: usize) -> R<u16> {
        let mut p = start;
        while p + 1 < self.n {
            self.fresh()?;
            let here = p;
            p += self.comments_at(here)?;
            if here < self.n && self.b[here] == b'<' && self.at(here + 1)? != b'!' {
                break;
            }
            let r = self.script(p)?;
            if r != 1 {
                return Some(r);
            }
            if self.word_seen {
                let q = p + self.ws(p);
                if q < self.n && self.b[q] == b'{' {
                    return Some(258);
                }
            }
            let r = self.json(p)?;
            if r != 1 {
                return Some(r);
            }
            let c = self.at(here)?;
            if !self.word_seen && (c.is_ascii_alphabetic() || c == b'*') {
                self.word_seen = true;
            }
            p += 1;
        }
        Some(1)
    }

    fn script(&self, p: usize) -> R<u16> {
        if self.n > p + 4 && self.exact(p, b"try")? {
            let mut q = p + 3;
            q += self.ws(q);
            if q < self.n && self.b[q] == b'{' {
                return Some(259);
            }
        }
        if SCRIPT_WORDS.iter().any(|w| self.prefix(p, w, true)) {
            return Some(259);
        }
        if self.word_seen {
            let q = p + self.ws(p);
            if q < self.n && (self.b[q] == b'=' || self.b[q] == b'(') {
                return Some(259);
            }
        }
        Some(1)
    }

    /// JSON whitespace: tab, LF, CR and space only.
    fn ws_json(&self, p: usize) -> usize {
        let k = self.b.get(p..).map_or(0, |t| {
            t.iter()
                .take_while(|&&x| matches!(x, 9 | 10 | 13 | 32))
                .count()
        });
        self.did(k);
        k
    }

    fn skip(&self, p: usize) -> usize {
        p + self.ws_json(p)
    }

    fn json(&self, start: usize) -> R<u16> {
        let p = self.skip(start);
        if p + 1 >= self.n {
            return Some(1);
        }
        if self.json_object(p)? {
            return Some(260);
        }
        self.json_array(p)
    }

    fn json_object(&self, p: usize) -> R<bool> {
        if self.at(self.skip(p))? != b'{' {
            return Some(false);
        }
        Some(self.object_key(p + 1)? || self.empty_object(p + 1))
    }

    fn empty_object(&self, p: usize) -> bool {
        let q = self.skip(p);
        q < self.n && self.b[q] == b'}'
    }

    fn colon_at(&self, p: usize) -> bool {
        let q = self.skip(p);
        q < self.n && self.b[q] == b':'
    }

    fn quote_at(&self, p: usize) -> R<bool> {
        let q = self.skip(p);
        if q < self.n && self.b[q] == b'"' {
            return Some(self.at_i(q as isize - 1)? != b'\\');
        }
        Some(false)
    }

    fn object_key(&self, p: usize) -> R<bool> {
        let mut i = self.skip(p);
        while i < self.n && (self.b[i].is_ascii_alphanumeric() || self.b[i] == b'$') {
            i += 1;
        }
        self.did(i - p);
        if self.colon_at(i) {
            return Some(true);
        }
        let q = self.skip(p);
        if !self.quote_at(q)? {
            return Some(false);
        }
        let mut j = self.skip(q + 1);
        while j < self.n && !self.quote_at(j)? {
            self.fresh()?;
            j += 1;
        }
        Some(self.colon_at(j + 1))
    }

    fn json_array(&self, p: usize) -> R<u16> {
        if self.at(self.skip(p))? != b'[' {
            return Some(1);
        }
        let mut cur = self.skip(p + 1);
        while cur < self.n {
            self.fresh()?;
            let before = cur;
            if !self.array_step(&mut cur)? {
                return Some(1);
            }
            if cur == before {
                return Some(if self.at(self.skip(cur))? == b']' {
                    260
                } else {
                    1
                });
            }
        }
        Some(1)
    }

    /// One pass of the value skippers; false when the input ran out.
    fn array_step(&self, cur: &mut usize) -> R<bool> {
        if self.prefix(*cur, b"true", true) {
            *cur += 4;
        }
        if self.prefix(*cur, b"false", true) {
            *cur += 5;
        }
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        if self.prefix(*cur, b"null", true) {
            *cur += 4;
        }
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        *cur += self.bracketed(*cur, b'{', b'}')?;
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        *cur += self.bracketed(*cur, b'[', b']')?;
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        *cur += self.number(*cur)?;
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        *cur += self.string(*cur)?;
        if self.skip(*cur) >= self.n {
            return Some(false);
        }
        let q = *cur + self.ws_json(*cur);
        if self.at(q)? == b',' {
            *cur += 1 + self.ws_json(*cur + 1);
        }
        Some(self.skip(*cur) < self.n)
    }

    fn bracketed(&self, p: usize, open: u8, close: u8) -> R<usize> {
        // `at` fails first on a read past the end, as in Burp.
        if self.at(p)? == open
            && let Some(c) = self.index_of(close, p + 1, self.n)
        {
            let len = c - p + 1;
            return Some(len + self.ws_json(p + len));
        }
        Some(0)
    }

    fn string(&self, p: usize) -> R<usize> {
        if self.at(p)? == b'"'
            && let Some(e) = self.unescaped_quote(p + 1)
        {
            let len = e - p + 1;
            return Some(len + self.ws_json(p + len));
        }
        Some(0)
    }

    fn unescaped_quote(&self, from: usize) -> Option<usize> {
        let mut e = self.index_of(b'"', from, self.n);
        while let Some(i) = e {
            if i > 0 && self.b[i - 1] == b'\\' {
                e = self.index_of(b'"', i + 1, self.n);
            } else {
                break;
            }
        }
        e
    }

    fn number(&self, p: usize) -> R<usize> {
        let neg = self.at(p)? == b'-';
        let mut q = p;
        let run = self.number_run(&mut q, neg);
        self.did(q - p);
        if !run {
            return Some(0);
        }
        let len = q - p;
        Some(len + self.ws_json(p + len))
    }

    /// Burp counts digits from the start of the whole body, so a number
    /// "has started" once the cursor is past index 0 (1 after a minus).
    fn number_run(&self, q: &mut usize, neg: bool) -> bool {
        if neg {
            *q += 1;
        }
        let started = |q: usize| if neg { q > 1 } else { q > 0 };
        while *q < self.n {
            let c = *q;
            let x = self.b[c];
            if x.is_ascii_digit() {
                *q += 1;
                continue;
            }
            if started(*q) && x == b'.' {
                *q += 1;
                continue;
            }
            if started(*q)
                && c + 1 < self.n
                && (x == b'E' || x == b'e')
                && (self.b[c + 1] == b'+' || self.b[c + 1] == b'-')
            {
                *q += 2;
                continue;
            }
            if !started(*q) {
                return false;
            }
            let r = *q + self.ws_json(*q);
            return r < self.n && (self.b[r] == b',' || self.b[r] == b']');
        }
        false
    }

    /// One element: <x>..</x> or <x .../>. HTML for a known HTML name.
    fn single_element(&self, p: usize) -> R<u16> {
        let mut s = p;
        while s < self.n && self.s(s) <= 32 {
            s += 1;
        }
        if self.n == 0 {
            return Some(1);
        }
        let mut e = self.n - 1;
        while e > s && self.s(e) <= 32 {
            e -= 1;
        }
        if !(s < self.n && self.b[s] == b'<' && self.b[e] == b'>') {
            return Some(1);
        }
        let s = s + 1;
        if self.index_of(b'>', s, e + 1) == Some(e) && self.at_i(e as isize - 1)? == b'/' {
            return Some(262);
        }
        let mut name_end = s;
        while name_end < e && self.b[name_end] != b'>' && self.b[name_end] != b' ' {
            name_end += 1;
        }
        let mut slash = e;
        while slash > name_end && self.b[slash] != b'/' {
            slash -= 1;
        }
        if self.b[slash] != b'/' {
            return Some(1);
        }
        let slash = slash + 1;
        let len = name_end.saturating_sub(s);
        if len == 0 || e < slash || len != e - slash {
            return Some(1);
        }
        if self.b[s..name_end] != self.b[slash..slash + len] {
            return Some(1);
        }
        let name = String::from_utf8_lossy(&self.b[s..name_end]).to_ascii_lowercase();
        Some(if HTML_NAMES.contains(&name.as_str()) {
            256
        } else {
            262
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every body of the corpus sniffs to the code Burp 2026.7.1 gave it.
    #[test]
    fn sniffer_matches_burp_corpus() {
        let bodies =
            include_str!("../../../qa/burp-captures-2026-12-09/montoya-http/sniff/corpus.b64");
        let burp = include_str!(
            "../../../qa/burp-captures-2026-12-09/montoya-http/sniff/burp-2026.7.1-sniff.txt"
        );
        let mut wrong = Vec::new();
        let mut count = 0;
        for (i, (b64, want)) in bodies.lines().zip(burp.lines()).enumerate() {
            let body = crate::util::b64_decode(b64).expect("corpus line is base64");
            let want: u16 = want.trim_start_matches("S ").parse().expect("Burp code");
            let got = sniff(&body);
            count += 1;
            if got != want {
                wrong.push((
                    i,
                    want,
                    got,
                    String::from_utf8_lossy(&body)
                        .chars()
                        .take(60)
                        .collect::<String>(),
                ));
            }
        }
        assert!(count > 7000, "corpus has {count} bodies");
        assert!(
            wrong.is_empty(),
            "{} of {count} differ from Burp, first: {:?}",
            wrong.len(),
            &wrong[..wrong.len().min(5)]
        );
    }

    /// A large body is typed by its start: what follows the first
    /// [`SNIFF_MAX`] bytes is not read. (Burp reads every byte, which holds a
    /// proxied connection open for the length of a large download.)
    #[test]
    fn only_the_start_of_a_large_body_is_sniffed() {
        let mut big = b"plain words ".repeat(SNIFF_MAX / 12 + 1);
        big.truncate(SNIFF_MAX);
        let start_only = sniff(&big);
        assert_eq!(start_only, 257, "the start alone is plain text");
        big.extend_from_slice(b"<html><body><div>late</div></body></html>");
        assert_eq!(sniff(&big), start_only);
        // A body that fits is read whole, as before.
        let mut small = b"plain words ".repeat(100);
        small.extend_from_slice(b"<html><body><div>late</div></body></html>");
        assert_eq!(sniff(&small), 256);
    }

    /// Bodies whose every position asks for a walk to their end: the search
    /// for script, CSS and JSON is left at some point, the tags are found.
    #[test]
    fn a_body_that_makes_every_position_walk_is_left() {
        let n = SNIFF_MAX;
        let page = "<html><body><div>x</div></body></html>";
        let spaces = " ".repeat(n / 2);
        for (body, want) in [
            (format!("a{spaces}{page}"), 256),
            (format!("a{}{page}", "<!--".repeat(n / 8)), 256),
            (format!("1{{\"{spaces}{page}"), 256),
            (
                format!("a {}[{}{page}", " ".repeat(n / 4), "1".repeat(n / 2)),
                256,
            ),
            (
                format!("1 {}{{{}{page}", " ".repeat(n / 4), "k".repeat(n / 4)),
                256,
            ),
        ] {
            let mut s = Sniffer::new(body.as_bytes());
            assert_eq!(s.run(), Some(want), "{:?}", &body[..8]);
            // One question more after the limit, and the tag searches.
            let most = 64 * s.n + 1_000_000 + 40 * s.n;
            assert!(s.work.get() < most, "{:?}: {}", &body[..8], s.work.get());
        }
    }

    /// A Content-Type Burp recognises is the history's answer, so the body is
    /// not sniffed for it.
    #[test]
    fn a_recognised_stated_type_does_not_read_the_body() {
        for stated in [256u16, 257, 259, 515, 1025] {
            let got = history_code_with(stated, || panic!("the body was sniffed for {stated}"));
            assert_eq!(got, stated);
        }
        // No type, or one Burp does not know: the body decides.
        assert_eq!(history_code_with(0, || 256), 256);
        assert_eq!(history_code_with(1, || 258), 258);
        assert_eq!(history_code_with(1, || 1), 0);
        // Same answers as the eager form, whatever the pair.
        for stated in [0u16, 1, 256, 257, 258, 259, 262, 513, 1025] {
            for inferred in [0u16, 1, 256, 257, 258, 259, 262, 513] {
                assert_eq!(
                    history_code_with(stated, || inferred),
                    history_code(stated, inferred)
                );
            }
        }
    }

    #[test]
    fn history_labels_follow_burp() {
        assert_eq!(burp_mime("text/html; charset=utf-8", b""), "HTML");
        assert_eq!(burp_mime("application/json", b""), "JSON");
        assert_eq!(burp_mime("application/javascript", b""), "script");
        assert_eq!(burp_mime("image/png", b""), "PNG");
        assert_eq!(burp_mime("image/svg+xml", b""), "SVG");
        assert_eq!(burp_mime("image/x-icon", b""), "image");
        assert_eq!(burp_mime("font/woff2", b""), "woff");
        assert_eq!(burp_mime("application/octet-stream", b""), "app");
        assert_eq!(burp_mime("text/plain", b"var x = 1;"), "text");
        // An unrecognised stated type falls back to the sniffed one.
        assert_eq!(burp_mime("foo/bar", b"<html><body>x</body></html>"), "HTML");
        assert_eq!(burp_mime("", b"<!DOCTYPE html><html>"), "HTML");
        assert_eq!(burp_mime("", b"{\"a\":1}"), "JSON");
        assert_eq!(burp_mime("", b""), "");
        // Every Content-Type header counts; the last recognised one wins.
        assert_eq!(
            burp_mime_all(["text/html", "application/json"], b""),
            "JSON"
        );
        // An unrecognised later type still overrides (Burp keeps any non-zero code).
        assert_eq!(burp_mime_all(["application/json", "x/unknown"], b""), "");
    }
}
