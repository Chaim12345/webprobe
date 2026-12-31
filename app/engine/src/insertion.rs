// Insertion points of the active scan, after Burp's own:
//
// * the point types (burp.Zbg8) and the wording issues use (burp.Zsg0);
// * the builder, in burp.Zuq.Zs order: entire body (Zuq.ZT), URL and body
//   parameters (Zuq.addUrlAndBodyParameterInsertionPoints), cookies (Zuq.Zy),
//   `X-*` headers (Zuq.ZP), nested points (Zuq.ZV), XML standalone tags
//   (Zuq.Za), parameter names (Zuq.Zp), User-Agent and Referer (Zuq.Zb), URL
//   path folders and filename;
// * the vetoes and the per-request cap (burp.Zwez: Zick, Zgai, Zb9c, then
//   the limit), and the server-side skip list (burp.Zgx0.Zr / Ziqf.Zr);
// * payload placement: each point type's encoder (burp.Zfw9.Zr) and, for a
//   nested point, the child's content composed into its parent with the
//   parent's encoder (burp.Ziqv.ZT).
//
// `IpKind`, `InsertionPoint`, `insertion_points`, `inject`, `inject_payload`,
// `insertion_type` and the JSON value walk moved here from scan.rs,
// unchanged for the kinds that existed (the builder was rewritten around
// them; `insertion_type` now returns None for nested-only kinds). The
// request helpers they call (`with_body`, `replace_param`, `with_cookie`,
// ...) stay in scan.rs.

use base64::Engine as _;

use super::*;
use crate::scan_config::ScanConfig;

// The point vocabulary (IpKind, InsertionPoint, PointType, wording, skip
// lists, insertion_type) lives in webprobe_support::insertion (L8, #38);
// re-exported here so crate::scan paths keep working.
pub use webprobe_support::insertion::*;

/// burp.Zwez.ZV without the limit: Zick (the point type is switched off;
/// nested points are exempt), Zgai (nested points need "Use nested
/// insertion points" and an allowed parent), Zb9c (skip-all list).
pub(super) fn allowed(p: &InsertionPoint, config: &ScanConfig) -> bool {
    match &p.parent {
        None => {
            if let Some(t) = insertion_type(&p.kind)
                && !config.insertion_enabled(t.key)
            {
                return false;
            }
        }
        Some(parent) => {
            if !config.insertion_enabled(crate::scan_config::NESTED_KEY) || !allowed(parent, config)
            {
                return false;
            }
        }
    }
    !skipped_by_skip_all_with(p, config.skip_all.as_deref())
}

/// The points a scan of `req` attacks under `config`, in burp.Zuq.Zs order:
/// every point the builder makes goes through the vetoes in turn, and once
/// AuditDefaults max_insertion_points_per_base_request = 30 points are
/// accepted the rest are vetoed (burp.Zwez: the limit is the last filter and
/// counts only accepted points), so the points built last (path, then
/// User-Agent and Referer) are the first to fall off a busy request.
///
/// The builder stops as soon as the cap is reached (nothing built later
/// could be accepted), so a huge XML or JSON body costs one linear parse,
/// not a point per element and a nested walk per point: the slots of
/// `scan::oob_slots` are computed on the UI thread.
pub fn audit_points(req: &str, config: &ScanConfig) -> Vec<InsertionPoint> {
    audit_points_parsed(req, &util::parse_http(req.as_bytes()), config)
}

/// [`audit_points`] for a request already parsed (#1695). `parts` is
/// `util::parse_http` of `req` or of the bytes `req` is the lossy text of:
/// only the target and the headers are read, never `head_len`.
pub fn audit_points_parsed(
    req: &str,
    parts: &util::HttpParts,
    config: &ScanConfig,
) -> Vec<InsertionPoint> {
    let mut sink = Sink {
        config,
        out: Vec::new(),
        base: Vec::new(),
        considered: 0,
        url_or_cookie: 0,
        body_params: 0,
    };
    build_points(req, parts, &mut sink);
    sink.out
}

/// Burp's `Audit.insertionPointCount()` for one request: every candidate
/// its builder (burp.Zuq.Zs) offers to the insertion point filter, the
/// ones the filter vetoes included (burp.Zril.Z_ reports each to the
/// item's record map, burp.Zsuv.ZrH counts that map). Besides the points
/// [`audit_points`] builds, Zuq.ZG offers the moved-parameter points that
/// the default configuration vetoes:
/// * a URL parameter moved to a cookie, and to the body when the body is
///   URL-encoded, multipart or empty (Zuq.Zv);
/// * a body parameter moved to the URL and to a cookie, plus the other
///   body encoding on a POST (Zuq.Zq);
/// * a cookie moved to the URL, and to the body as above (Zuq.ZO).
///
/// Points an extension provides are not counted (golden montoya-scanner:
/// 12 for `GET /scan?a=1&b=two` with one cookie).
pub fn burp_point_count(req: &str, config: &ScanConfig) -> usize {
    let mut sink = Sink {
        config,
        out: Vec::new(),
        base: Vec::new(),
        considered: 0,
        url_or_cookie: 0,
        body_params: 0,
    };
    let parts = util::parse_http(req.as_bytes());
    build_points(req, &parts, &mut sink);
    let body = req.find("\r\n\r\n").map(|i| &req[i + 4..]).unwrap_or("");
    let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let body_takes_params = matches!(
        body_kind(&ct, body),
        BodyKind::None | BodyKind::Form | BodyKind::Multipart(_)
    );
    let post = parts.method.eq_ignore_ascii_case("POST");
    let moved = sink.url_or_cookie * (1 + usize::from(body_takes_params))
        + sink.body_params * (2 + usize::from(post));
    sink.considered + moved
}

/// The vetoes and the cap applied while the builder runs.
struct Sink<'a> {
    config: &'a ScanConfig,
    /// Accepted points, in order.
    out: Vec<InsertionPoint>,
    /// Every point added with Zuq.Zc (the nested pass walks these), vetoed or not.
    base: Vec<InsertionPoint>,
    /// Every point offered, vetoed or not (Burp counts them all).
    considered: usize,
    /// Base points by where they sit (URL or cookie, body), for Burp's
    /// moved-parameter candidates.
    url_or_cookie: usize,
    body_params: usize,
}

impl Sink<'_> {
    fn full(&self) -> bool {
        self.out.len() >= self.config.max_points
    }

    /// Offer a point; false once the cap is reached (stop building).
    fn offer(&mut self, p: InsertionPoint) -> bool {
        if self.full() {
            return false;
        }
        self.considered += 1;
        if allowed(&p, self.config) {
            self.out.push(p);
        }
        !self.full()
    }

    /// Zuq.Zc: offer, and keep for the nested pass.
    fn offer_base(&mut self, p: InsertionPoint) -> bool {
        match p.kind {
            IpKind::Query | IpKind::Cookie => self.url_or_cookie += 1,
            IpKind::Body | IpKind::Multipart { .. } => self.body_params += 1,
            _ => {}
        }
        self.base.push(p.clone());
        self.offer(p)
    }
}

/// [`audit_points`] under the default scan configuration.
pub fn insertion_points(req: &str) -> Vec<InsertionPoint> {
    audit_points(req, &ScanConfig::default())
}

// ---------------------------------------------------------------- builder

/// The value Burp synthesises for a Referer insertion point when the request
/// has none (burp.Zuq.ZE, "addNewReferHeaderInsertionPoint").
pub const SYNTH_REFERER: &str = "https://example.com/";

/// A safety bound on the points one base point's nested walk may add
/// (Burp's walk, Zuq.ZV, has none; every level only shrinks the content,
/// so it ends, but a busy value could build thousands of points that the
/// cap of 30 would drop anyway).
const MAX_NESTED_PER_POINT: usize = 64;

/// burp.Zxb0.Zh: the first and last non-blank bytes decide: `<`..`>` is
/// XML, `{`..`}` or `[`..`]` JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sniff {
    None,
    Xml,
    Json,
}

fn sniff(s: &str) -> Sniff {
    let t = s.trim_matches(|c: char| (c as u32) <= 32);
    let b = t.as_bytes();
    if b.len() < 2 {
        return Sniff::None;
    }
    match (b[0], b[b.len() - 1]) {
        (b'<', b'>') => Sniff::Xml,
        (b'{', b'}') | (b'[', b']') => Sniff::Json,
        _ => Sniff::None,
    }
}

/// `Zxb0.Zh` is JSON for this value (`Zrwg`'s JSON flag).
pub fn value_is_json(s: &str) -> bool {
    sniff(s) == Sniff::Json
}

/// burp.Zi5p.Zx: URL-encoded content: the text up to the first `&` is
/// printable and has a non-empty name before an `=`, and so does the
/// segment after that `&` (one `&` at least).
fn looks_url_encoded(s: &str) -> bool {
    fn segment(b: &[u8]) -> (bool, Option<usize>) {
        let (mut eq, mut name) = (false, false);
        for (i, &c) in b.iter().enumerate() {
            if !(32..127).contains(&c) {
                return (false, None);
            }
            if c == b'&' {
                return (name && eq, Some(i));
            }
            if c == b'=' {
                eq = true;
            } else if !eq {
                name = true;
            }
        }
        (name && eq, None)
    }
    let b = s.as_bytes();
    match segment(b) {
        (true, Some(amp)) => segment(&b[amp + 1..]).0,
        _ => false,
    }
}

/// The body type of a request (burp.Zw2_.Zf). Decided from the
/// Content-Type, else by sniffing: Burp's own decision (burp.Zgpb) was not
/// traced, so this keeps WebProbe's earlier order (multipart, JSON, form)
/// and adds XML before the form fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BodyKind {
    None,
    Form,
    Multipart(String),
    Json,
    Xml,
}

fn body_kind(ct_raw: &str, body: &str) -> BodyKind {
    if body.trim().is_empty() {
        return BodyKind::None;
    }
    if let Some(boundary) = multipart_boundary(ct_raw) {
        return BodyKind::Multipart(boundary);
    }
    let ct = ct_raw.to_ascii_lowercase();
    let sniffed = sniff(body);
    if ct.contains("json")
        || body.trim_start().starts_with('{')
        || body.trim_start().starts_with('[')
    {
        BodyKind::Json
    } else if ct.contains("xml") || (sniffed == Sniff::Xml && !ct.contains("x-www-form-urlencoded"))
    {
        BodyKind::Xml
    } else if ct.contains("x-www-form-urlencoded")
        || body.contains('=')
        || ct.trim().is_empty()
        || ct.starts_with("text/plain")
    {
        // Burp reads a text/plain body (or one with no Content-Type) as
        // URL-encoded parameters: "hello" is the parameter "hello" with no
        // value (golden montoya-scanner: count.plain = 8, as for "x=1").
        BodyKind::Form
    } else {
        BodyKind::None
    }
}

/// A token of the XML scanner (burp.Zbl1 token types: 0 start tag, 1 end
/// tag, 2 other, 3 text, 4 self-closing tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Start,
    End,
    Other,
    Text,
    SelfClose,
}

struct XmlAttrTok {
    name: String,
    /// Raw value range (inside the quotes).
    value: (usize, usize),
}

struct XmlTok {
    kind: TokKind,
    start: usize,
    end: usize,
    name: String,
    attrs: Vec<XmlAttrTok>,
}

/// A forgiving XML tokenizer: tags, text, and comments / CDATA /
/// declarations as "other". Slices only at ASCII delimiters.
fn xml_tokens(s: &str) -> Vec<XmlTok> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'<' {
            let end = s[i..].find('<').map(|x| x + i).unwrap_or(b.len());
            out.push(XmlTok {
                kind: TokKind::Text,
                start: i,
                end,
                name: String::new(),
                attrs: Vec::new(),
            });
            i = end;
            continue;
        }
        let rest = &s[i..];
        let close = |pat: &str| rest.find(pat).map(|x| i + x + pat.len());
        let other_end = if rest.starts_with("<!--") {
            Some(close("-->"))
        } else if rest.starts_with("<![CDATA[") {
            Some(close("]]>"))
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            Some(close(">"))
        } else {
            None
        };
        if let Some(end) = other_end {
            let Some(end) = end else { break };
            out.push(XmlTok {
                kind: TokKind::Other,
                start: i,
                end,
                name: String::new(),
                attrs: Vec::new(),
            });
            i = end;
            continue;
        }
        // A tag: find its '>' outside quotes.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < b.len() {
            match (quote, b[j]) {
                (Some(q), c) if c == q => quote = None,
                (None, b'"' | b'\'') => quote = Some(b[j]),
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= b.len() {
            break;
        }
        let end = j + 1;
        if b.get(i + 1) == Some(&b'/') {
            let name = s[i + 2..j].trim().to_string();
            out.push(XmlTok {
                kind: TokKind::End,
                start: i,
                end,
                name,
                attrs: Vec::new(),
            });
            i = end;
            continue;
        }
        let self_close = b[j - 1] == b'/' && j - 1 > i;
        let inner_end = if self_close { j - 1 } else { j };
        let mut k = i + 1;
        while k < inner_end && !b[k].is_ascii_whitespace() && b[k] != b'/' {
            k += 1;
        }
        let name = s[i + 1..k].to_string();
        let mut attrs = Vec::new();
        loop {
            while k < inner_end && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= inner_end {
                break;
            }
            let n0 = k;
            while k < inner_end && !b[k].is_ascii_whitespace() && b[k] != b'=' {
                k += 1;
            }
            let aname = s[n0..k].to_string();
            while k < inner_end && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= inner_end || b[k] != b'=' {
                if k == n0 {
                    k += 1;
                }
                continue;
            }
            k += 1;
            while k < inner_end && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= inner_end {
                break;
            }
            let (v0, v1);
            if b[k] == b'"' || b[k] == b'\'' {
                let q = b[k];
                v0 = k + 1;
                let mut m = v0;
                while m < inner_end && b[m] != q {
                    m += 1;
                }
                v1 = m;
                k = (m + 1).min(inner_end);
            } else {
                v0 = k;
                while k < inner_end && !b[k].is_ascii_whitespace() {
                    k += 1;
                }
                v1 = k;
            }
            if !aname.is_empty() {
                attrs.push(XmlAttrTok {
                    name: aname,
                    value: (v0, v1),
                });
            }
        }
        let kind = if self_close {
            TokKind::SelfClose
        } else {
            TokKind::Start
        };
        out.push(XmlTok {
            kind,
            start: i,
            end,
            name,
            attrs,
        });
        i = end;
    }
    out
}

/// XML parameters and attributes of `content` as Burp's request parser
/// yields them (burp.Zhjs, token loop at 0x6b0): every attribute of a start
/// or self-closing tag; a non-blank text token, named after the last tag
/// seen; and an empty value where an end tag directly follows a start tag.
/// Values are XML-decoded (burp.Zbk2 / Zgk9 decoders).
fn xml_points(content: &str, parent: Option<&InsertionPoint>) -> Vec<InsertionPoint> {
    let mut out = Vec::new();
    xml_points_each(content, parent, &mut |p| {
        out.push(p);
        true
    });
    out
}

/// [`xml_points`] handing each point to `f`; stops (and returns false) when
/// `f` returns false.
fn xml_points_each(
    content: &str,
    parent: Option<&InsertionPoint>,
    f: &mut dyn FnMut(InsertionPoint) -> bool,
) -> bool {
    let mut last: Option<String> = None;
    let mut prev: Option<TokKind> = None;
    let mk = |kind: IpKind, name: String, value: String| match parent {
        Some(p) => InsertionPoint::nested(p, kind, name, value),
        None => InsertionPoint::new(kind, name, value),
    };
    for t in xml_tokens(content) {
        match t.kind {
            TokKind::Start | TokKind::SelfClose => {
                last = Some(t.name.clone());
                for a in &t.attrs {
                    let raw = &content[a.value.0..a.value.1];
                    if !f(mk(
                        IpKind::XmlAttr {
                            start: a.value.0,
                            end: a.value.1,
                        },
                        a.name.clone(),
                        util::html_decode(raw),
                    )) {
                        return false;
                    }
                }
            }
            TokKind::End => {
                if prev == Some(TokKind::Start)
                    && !f(mk(
                        IpKind::XmlParam {
                            start: t.start,
                            end: t.start,
                        },
                        last.clone().unwrap_or_default(),
                        String::new(),
                    ))
                {
                    return false;
                }
            }
            TokKind::Text => {
                let raw = &content[t.start..t.end];
                if !raw.trim().is_empty()
                    && !f(mk(
                        IpKind::XmlParam {
                            start: t.start,
                            end: t.end,
                        },
                        last.clone().unwrap_or_default(),
                        util::html_decode(raw),
                    ))
                {
                    return false;
                }
            }
            TokKind::Other => {}
        }
        prev = Some(t.kind);
    }
    true
}

/// burp.Zuq.Za / addStandaloneTagInsertionPoint / ZN: one point per
/// self-closing element of an XML body. The `/` must be the byte before the
/// `>`; spaces (only) before it are taken in, and the payload goes between
/// the new `>` and `</tag>`.
fn standalone_tag_points(body: &str) -> Vec<InsertionPoint> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    for t in xml_tokens(body) {
        if t.kind != TokKind::SelfClose || t.end < t.start + 2 || b[t.end - 2] != b'/' {
            continue;
        }
        let mut close = t.end - 2;
        while close > t.start + 1 && b[close - 1] == b' ' {
            close -= 1;
        }
        out.push(InsertionPoint::new(
            IpKind::XmlTag { close, end: t.end },
            t.name,
            "",
        ));
    }
    out
}

/// One JSON value a point can sit on: its path (object keys / array
/// indices), its raw byte range (a string's quotes included) and whether it
/// is a string.
struct JsonLeaf {
    path: Vec<String>,
    start: usize,
    end: usize,
    string: bool,
}

/// The JSON values of `text` in request order (Burp's parser keeps the
/// order it reads; serde_json's map sorts keys): strings, numbers and
/// booleans, not null; the first `array_limit` elements of an array
/// ([`JSON_ARRAY_ELEMENTS`] unless a configuration asks for all); at most
/// [`crate::scan_config::MAX_POINTS_CEILING`] values. The scan's own cap
/// (`max_insertion_points_per_base_request`) is applied as points are
/// accepted, so a configuration that raises it reaches later values.
/// Empty unless `text` is valid JSON.
fn json_leaves(text: &str, array_limit: usize) -> Vec<JsonLeaf> {
    if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
        return Vec::new();
    }
    let b = text.as_bytes();
    let mut out = Vec::new();
    json_value(text, b, 0, &mut Vec::new(), true, array_limit, &mut out);
    out
}

/// Burp's default: points for the first five elements of a JSON array.
const JSON_ARRAY_ELEMENTS: usize = 5;

/// The array elements a configuration gives points to.
fn array_limit(config: &ScanConfig) -> usize {
    if config.all_array_elements {
        usize::MAX
    } else {
        JSON_ARRAY_ELEMENTS
    }
}

fn json_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// The end of the JSON string starting at `i` (just after its closing quote).
fn json_string_end(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
}

/// Walk one value at `i` (valid JSON); record leaves when `record`.
/// Returns the index after the value.
fn json_value(
    text: &str,
    b: &[u8],
    i: usize,
    path: &mut Vec<String>,
    record: bool,
    array_limit: usize,
    out: &mut Vec<JsonLeaf>,
) -> Option<usize> {
    let mut i = json_ws(b, i);
    let record = record && out.len() < crate::scan_config::MAX_POINTS_CEILING;
    match *b.get(i)? {
        b'{' => {
            i += 1;
            loop {
                i = json_ws(b, i);
                if *b.get(i)? == b'}' {
                    return Some(i + 1);
                }
                let kend = json_string_end(b, i)?;
                let key: String = serde_json::from_str(&text[i..kend]).ok()?;
                i = json_ws(b, kend);
                if *b.get(i)? != b':' {
                    return None;
                }
                path.push(key);
                i = json_value(text, b, i + 1, path, record, array_limit, out)?;
                path.pop();
                i = json_ws(b, i);
                match *b.get(i)? {
                    b',' => i += 1,
                    b'}' => return Some(i + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            i += 1;
            let mut idx = 0usize;
            loop {
                i = json_ws(b, i);
                if *b.get(i)? == b']' {
                    return Some(i + 1);
                }
                path.push(idx.to_string());
                i = json_value(
                    text,
                    b,
                    i,
                    path,
                    record && idx < array_limit,
                    array_limit,
                    out,
                )?;
                path.pop();
                idx += 1;
                i = json_ws(b, i);
                match *b.get(i)? {
                    b',' => i += 1,
                    b']' => return Some(i + 1),
                    _ => return None,
                }
            }
        }
        b'"' => {
            let end = json_string_end(b, i)?;
            if record {
                out.push(JsonLeaf {
                    path: path.clone(),
                    start: i,
                    end,
                    string: true,
                });
            }
            Some(end)
        }
        _ => {
            let mut end = i;
            while end < b.len()
                && !matches!(b[end], b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
            {
                end += 1;
            }
            if record && &text[i..end] != "null" {
                out.push(JsonLeaf {
                    path: path.clone(),
                    start: i,
                    end,
                    string: false,
                });
            }
            Some(end)
        }
    }
}

/// The base value of a leaf: a string decoded, anything else as written.
fn json_leaf_value(text: &str, l: &JsonLeaf) -> String {
    let raw = &text[l.start..l.end];
    if l.string {
        serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_string())
    } else {
        raw.to_string()
    }
}

/// JSON values of `text` as points (nested under `parent` when given).
fn json_points(
    text: &str,
    parent: Option<&InsertionPoint>,
    array_limit: usize,
) -> Vec<InsertionPoint> {
    json_leaves(text, array_limit)
        .into_iter()
        .map(|l| {
            let name = l.path.last().cloned().unwrap_or_default();
            let value = json_leaf_value(text, &l);
            match parent {
                Some(p) => InsertionPoint::nested(p, IpKind::Json(l.path), name, value),
                None => InsertionPoint::new(IpKind::Json(l.path), name, value),
            }
        })
        .collect()
}

/// `text` with the JSON value at `path` replaced by `value` (already
/// escaped), as a byte splice: the rest of the document is sent as it was.
/// A string keeps its quotes; a number or boolean becomes a quoted string
/// (burp.Zuq.Zm / lambda$buildNestedInsertionPoint$4).
fn json_splice(text: &str, path: &[String], value: &str) -> String {
    match json_leaves(text, usize::MAX)
        .into_iter()
        .find(|l| l.path == path)
    {
        Some(l) if l.string => format!("{}{value}{}", &text[..l.start + 1], &text[l.end - 1..]),
        Some(l) => format!("{}\"{value}\"{}", &text[..l.start], &text[l.end..]),
        None => text.to_string(),
    }
}

/// burp.Zgh2, the JSON-string encoder: `"` `/` `\` backslash-escaped,
/// \b \f \n \r \t, and every other character below 0x20 as `\u00xx`.
/// Burp also writes each byte above 0x7f as `\u00xx`, so its server reads
/// several other characters for a multi-byte one and the value is no longer
/// the request's own (#1837); here such a character goes as it is.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' | '/' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// burp.Zq4.ZA (+ Zq4.Zj's length >= 4): Base64 shape over `alphabet`.
fn base64_shape(b: &[u8], alphabet: fn(u8) -> bool) -> bool {
    if b.len() < 4 || b.len() % 4 == 1 {
        return false;
    }
    let last = b[b.len() - 1];
    if if last == b'=' {
        !b.len().is_multiple_of(4)
    } else {
        b[b.len() - 2] == b'='
    } {
        return false;
    }
    let n = b.len() - 2;
    b.iter()
        .enumerate()
        .all(|(i, &c)| !(c == b'=' && i < n) && alphabet(c))
}

/// burp net.portswigger.Zyn.Za: printable ASCII, tab, CR or LF only.
fn printable(b: &[u8]) -> bool {
    b.iter()
        .all(|&c| (c >= 32 || c == b'\n' || c == b'\r' || c == b'\t') && c < 127)
}

fn base64_engine(url: bool) -> base64::engine::GeneralPurpose {
    let cfg = base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let alphabet = if url {
        &base64::alphabet::URL_SAFE
    } else {
        &base64::alphabet::STANDARD
    };
    base64::engine::GeneralPurpose::new(alphabet, cfg)
}

/// The decoded text when `s` passes Burp's Base64 test (net.portswigger.Zq0.ZC
/// for the standard alphabet, Zan.ZG for the URL-safe one): Base64 shape,
/// and the decoded bytes printable. Zan.ZR returns the input itself when
/// the URL-safe decoder fails; WebProbe treats that as "not Base64url"
/// instead (the input would then test as Base64url again, forever).
fn base64_decoded(s: &str, url: bool) -> Option<String> {
    let alphabet: fn(u8) -> bool = if url {
        |c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'='
    } else {
        |c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='
    };
    if !base64_shape(s.as_bytes(), alphabet) {
        return None;
    }
    let decoded = base64_engine(url).decode(s).ok()?;
    printable(&decoded).then(|| String::from_utf8_lossy(&decoded).into_owned())
}

/// The parameters of URL-encoded `content` in order: the name and value as
/// written, and how many of that name came before.
fn url_pairs(content: &str) -> Vec<(&str, &str, usize)> {
    let mut seen = std::collections::HashMap::<&str, usize>::new();
    content
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let n = seen.entry(k).or_default();
            *n += 1;
            (k, v, *n - 1)
        })
        .collect()
}

/// The points one level inside `node`'s value (burp.Zuq.Za over
/// Zuq.ZP's content type: XML, JSON, else URL-encoded per Zi5p).
fn nested_children(node: &InsertionPoint, array_limit: usize) -> Vec<InsertionPoint> {
    let content = node.nested_content();
    // A `query` parameter, or the whole body of an `application/graphql`
    // request: the one body that is a base point.
    if node.parent.is_none()
        && (node.name.eq_ignore_ascii_case("query") || node.kind == IpKind::EntireBody)
    {
        let args = graphql_value_args(&content, array_limit);
        if !args.is_empty() {
            return args
                .into_iter()
                .map(|arg| {
                    let kind = IpKind::GraphqlArg {
                        start: arg.start,
                        end: arg.end,
                        bare: arg.bare,
                    };
                    InsertionPoint::nested(node, kind, arg.name, arg.value)
                })
                .collect();
        }
    }
    match sniff(&content) {
        Sniff::Xml => xml_points(&content, Some(node)),
        Sniff::Json => json_points(&content, Some(node), array_limit),
        Sniff::None if looks_url_encoded(&content) => url_pairs(&content)
            .into_iter()
            .map(|(k, v, n)| {
                InsertionPoint::nested(node, IpKind::Query, k, util::url_decode(v))
                    .sent_as(v)
                    .at_occurrence(n)
            })
            .collect(),
        Sniff::None => Vec::new(),
    }
}

/// burp.Zuq.ZV: a depth-first walk below one base point. Each node's
/// value is parsed as URL-encoded / XML / JSON content and its parameters
/// become points (pushed so they come out in order); a value that parses
/// as none of these is tried as Base64, then Base64url. The base point
/// itself is already in the list.
fn nested_points(base: &InsertionPoint, sink: &mut Sink) {
    let mut stack: Vec<InsertionPoint> = vec![base.clone()];
    let mut made = 0usize;
    let mut first = true;
    while let Some(node) = stack.pop() {
        if !std::mem::take(&mut first) && !sink.offer(node.clone()) {
            return;
        }
        if made >= MAX_NESTED_PER_POINT {
            continue;
        }
        let children = nested_children(&node, array_limit(sink.config));
        if !children.is_empty() {
            made += children.len();
            stack.extend(children.into_iter().rev());
            continue;
        }
        let content = node.nested_content();
        for url in [false, true] {
            if let Some(decoded) = base64_decoded(&content, url) {
                made += 1;
                stack.push(InsertionPoint::nested(
                    &node,
                    IpKind::Base64 { url },
                    node.name.clone(),
                    decoded,
                ));
                break;
            }
        }
    }
}

/// The file extension of a request path (burp.Zhem.ZLs).
fn path_extension(path: &str) -> &str {
    let p = path.split(['?', '#']).next().unwrap_or("");
    let last = p.rsplit('/').next().unwrap_or("");
    last.rfind('.').map(|i| &last[i + 1..]).unwrap_or("")
}

/// The parameters `req` carries, for the target analyzer: the kind of place,
/// the name and the value of each, in request order. Every one of them, unlike
/// [`audit_points`]: no cap, no skip list and no values nested in values. A
/// JSON value is named after its nearest object key, so the elements of an
/// array are one parameter. The value of an uploaded file is its file name.
pub(crate) fn request_parameters(req: &[u8]) -> Vec<(IpKind, String, String)> {
    let parts = util::parse_http(req);
    let body = String::from_utf8_lossy(&req[parts.head_len.min(req.len())..]);
    let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let decode = |s: &str| util::url_decode(&s.replace('+', " "));
    let mut out: Vec<(IpKind, String, String)> = query_params_all(&parts.path)
        .into_iter()
        .map(|(name, value)| (IpKind::Query, decode(&name), decode(&value)))
        .collect();
    match body_kind(&ct, &body) {
        BodyKind::Multipart(boundary) => out.extend(
            multipart_parts(&body, &boundary)
                .into_iter()
                .enumerate()
                .map(|(index, p)| {
                    let filename = p.filename;
                    let value = filename.clone().unwrap_or_else(|| {
                        let content = body.get(p.content.0..p.content.1);
                        content.unwrap_or_default().to_string()
                    });
                    (IpKind::Multipart { index, filename }, p.name, value)
                }),
        ),
        BodyKind::Json => out.extend(json_leaves(&body, usize::MAX).into_iter().map(|l| {
            let key = l.path.iter().rev().find(|s| s.parse::<usize>().is_err());
            let name = key.cloned().unwrap_or_default();
            let value = json_leaf_value(&body, &l);
            (IpKind::Json(l.path), name, value)
        })),
        BodyKind::Xml => out.extend(
            xml_points(&body, None)
                .into_iter()
                .map(|p| (p.kind, p.name, p.value)),
        ),
        // The scanner also reads any other body with a "=" as a form; a
        // list of parameters must not name the bytes of an upload.
        BodyKind::Form => {
            let lower = ct.to_ascii_lowercase();
            if lower.trim().is_empty() || lower.contains("x-www-form-urlencoded") {
                out.extend(
                    body.trim_end()
                        .split('&')
                        .filter(|x| !x.is_empty())
                        .map(|kv| {
                            let (name, value) = kv.split_once('=').unwrap_or((kv, ""));
                            (IpKind::Body, decode(name), decode(value))
                        }),
                );
            }
        }
        BodyKind::None => {}
    }
    for (_, v) in parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
    {
        for pair in v.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            out.push((IpKind::Cookie, name.to_string(), value.to_string()));
        }
    }
    out.retain(|(_, name, _)| !name.is_empty());
    out
}

/// Every point burp.Zuq.Zs builds for `req`, offered to `sink` (vetoes,
/// cap) in its order:
/// 1. the entire body of an XML or JSON request (Zuq.ZT);
/// 2. URL parameters, then body parameters (form, multipart part, JSON
///    value, XML attribute / element) in request order (Zuq.Ze);
/// 3. cookies (Zuq.Zy); 4. every `X-*` header present (Zuq.ZP);
/// 5. nested points under each point of 2-4, base point by base point (Zuq.ZV);
/// 6. self-closing XML elements (Zuq.Za);
/// 7. parameter names: the body's (when it has URL-encoded or multipart
///    parameters), the URL's, and `/1` after a `.php` path (Zuq.Zp);
/// 8. User-Agent when present and Referer, existing or synthesised (Zuq.Zb);
/// 9. URL path folders (Zuq.ZX), 10. the URL path filename (Zuq.ZY).
///
/// Not built: Zuq.ZG's moved-parameter points (every
/// scanner.modifying_parameter_locations default is false).
fn build_points(req: &str, parts: &util::HttpParts, sink: &mut Sink) {
    let body = req.find("\r\n\r\n").map(|i| &req[i + 4..]).unwrap_or("");
    let ct_raw = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let kind = body_kind(&ct_raw, body);
    if matches!(kind, BodyKind::Json | BodyKind::Xml)
        && !sink.offer(InsertionPoint::new(IpKind::EntireBody, "", body))
    {
        return;
    }
    // #1752: a GraphQL document sent as the whole body. The body is a base
    // point, so that the values in the document become points inside it;
    // it is not read as a form, whatever `=` a default value puts in it.
    let media = ct_raw.split(';').next().unwrap_or("").trim();
    let graphql_body =
        media.eq_ignore_ascii_case("application/graphql") && starts_like_graphql(body);
    let kind = if graphql_body { BodyKind::None } else { kind };
    if graphql_body && !sink.offer_base(InsertionPoint::new(IpKind::EntireBody, "", body)) {
        return;
    }
    let query = parts.path.split('?').nth(1).unwrap_or("");
    for (name, value, n) in url_pairs(query) {
        if !sink.offer_base(InsertionPoint::new(IpKind::Query, name, value).at_occurrence(n)) {
            return;
        }
    }
    let more = match &kind {
        BodyKind::Multipart(boundary) => {
            let parts = multipart_parts(body, boundary);
            parts.iter().enumerate().all(|(index, p)| {
                sink.offer_base(InsertionPoint::new(
                    IpKind::Multipart {
                        index,
                        filename: p.filename.clone(),
                    },
                    p.name.clone(),
                    &body[p.content.0..p.content.1],
                ))
            }) && parts.iter().enumerate().all(|(index, p)| {
                // A file part's filename attribute (Montoya
                // PARAM_MULTIPART_ATTR, "the name of an uploaded file").
                p.filename.as_ref().is_none_or(|f| {
                    sink.offer_base(InsertionPoint::new(
                        IpKind::MultipartFilename { index },
                        p.name.clone(),
                        f.clone(),
                    ))
                })
            })
        }
        BodyKind::Json => json_points(body, None, array_limit(sink.config))
            .into_iter()
            .all(|p| sink.offer_base(p)),
        BodyKind::Xml => xml_points_each(body, None, &mut |p| sink.offer_base(p)),
        BodyKind::Form => url_pairs(body).into_iter().all(|(k, v, n)| {
            sink.offer_base(
                InsertionPoint::new(IpKind::Body, k, util::url_decode(v))
                    .sent_as(v)
                    .at_occurrence(n),
            )
        }),
        BodyKind::None => true,
    };
    if !more {
        return;
    }
    // Cookies, in header order (the skip-all list is a veto, applied later).
    for v in parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
        .map(|(_, v)| v)
    {
        for pair in v.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (n, val) = pair.split_once('=').unwrap_or((pair, ""));
            if !sink.offer_base(InsertionPoint::new(IpKind::Cookie, n, val)) {
                return;
            }
        }
    }
    // X-* headers present in the request, and an Authorization header that
    // carries a JWT (Burp's JSON Web Token insertion points, which its
    // active JWT check audits; R-09).
    for (k, v) in &parts.headers {
        let x_header = k.len() > 2 && k.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("x-"));
        let jwt_auth = k.eq_ignore_ascii_case("Authorization") && {
            let t = v.trim();
            webprobe_support::jwt::Jwt::parse(t.strip_prefix("Bearer ").unwrap_or(t)).is_some()
        };
        if (x_header || jwt_auth)
            && !sink.offer_base(InsertionPoint::new(IpKind::Header, k.clone(), v.clone()))
        {
            return;
        }
    }
    let base = std::mem::take(&mut sink.base);
    for p in &base {
        nested_points(p, sink);
        if sink.full() {
            return;
        }
    }
    if sniff(body) == Sniff::Xml
        && !standalone_tag_points(body)
            .into_iter()
            .all(|p| sink.offer(p))
    {
        return;
    }
    let mut tail = Vec::new();
    if base
        .iter()
        .any(|p| matches!(p.kind, IpKind::Body | IpKind::Multipart { .. }))
    {
        let site = if matches!(kind, BodyKind::Multipart(_)) {
            NameSite::Multipart
        } else {
            NameSite::Body
        };
        tail.push(InsertionPoint::new(IpKind::ParamName(site), "", "1"));
    }
    tail.push(InsertionPoint::new(
        IpKind::ParamName(NameSite::Url),
        "",
        "1",
    ));
    if path_extension(&parts.path).eq_ignore_ascii_case("php") {
        tail.push(InsertionPoint::new(
            IpKind::ParamName(NameSite::PhpPathInfo),
            "",
            "1",
        ));
    }
    if let Some(ua) = util::get_header(&parts.headers, "User-Agent") {
        tail.push(InsertionPoint::new(IpKind::Header, "User-Agent", ua));
    }
    let referer =
        util::get_header(&parts.headers, "Referer").unwrap_or_else(|| SYNTH_REFERER.to_string());
    tail.push(InsertionPoint::new(IpKind::Header, "Referer", referer));
    for (label, idx, seg) in path_insertion_points(&parts.path) {
        let kind = if label == "URL path filename" {
            IpKind::PathFilename(idx)
        } else {
            IpKind::PathFolder(idx)
        };
        tail.push(InsertionPoint::new(kind, label, seg));
    }
    for p in tail {
        if !sink.offer(p) {
            return;
        }
    }
}

// ---------------------------------------------------------------- encoders

pub use webprobe_support::util::encode_url_param;

/// burp.Zbk2 (XML_PARAM): `<` and `&` as entities, NUL / CR / LF as
/// `&#x00;` / `&#x0d;` / `&#x0a;` (net.portswigger.Zsh.Zc).
pub fn xml_text_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '&' => out.push_str("&amp;"),
            '\0' => out.push_str("&#x00;"),
            '\r' => out.push_str("&#x0d;"),
            '\n' => out.push_str("&#x0a;"),
            c => out.push(c),
        }
    }
    out
}

/// burp.Zgk9 (XML_ATTR): also `"`, `'` and `>` (net.portswigger.Zsh.ZM).
pub fn xml_attr_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '>' => out.push_str("&gt;"),
            '<' => out.push_str("&lt;"),
            '&' => out.push_str("&amp;"),
            '\0' => out.push_str("&#x00;"),
            '\r' => out.push_str("&#x0d;"),
            '\n' => out.push_str("&#x0a;"),
            c => out.push(c),
        }
    }
    out
}

/// burp.Zr87 (multipart parameter name): `"` becomes `\"`.
fn multipart_name_escape(s: &str) -> String {
    s.replace('"', "\\\"")
}

// ---------------------------------------------------------------- placement

fn splice(s: &str, start: usize, end: usize, value: &str) -> String {
    match (s.get(..start), s.get(end..)) {
        (Some(a), Some(b)) if start <= end => format!("{a}{value}{b}"),
        _ => s.to_string(),
    }
}

/// `<tag ...` + `>value</tag>` + the rest, for a standalone tag point.
fn open_tag(s: &str, close: usize, end: usize, name: &str, value: &str) -> String {
    match (s.get(..close), s.get(end..)) {
        (Some(a), Some(b)) if close <= end => format!("{a}>{value}</{name}>{b}"),
        _ => s.to_string(),
    }
}

/// `value` placed verbatim at a nested point inside its parent's content.
/// A GraphQL string literal's content: `\\` and `"` escaped, control
/// characters as `\n`, `\r`, `\t` or `\uXXXX`.
pub fn graphql_string_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Whether `text` is a GraphQL Int or Float literal.
fn is_graphql_number(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let whole = digits(i);
    // No leading zero before another digit.
    if whole == 0 || (whole > 1 && b[i] == b'0') {
        return false;
    }
    i += whole;
    if b.get(i) == Some(&b'.') {
        let frac = digits(i + 1);
        if frac == 0 {
            return false;
        }
        i += 1 + frac;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(i + 1), Some(b'+' | b'-')));
        let exp = digits(i + 1 + sign);
        if exp == 0 {
            return false;
        }
        i += 1 + sign + exp;
    }
    i == b.len()
}

/// `value` as it can stand between a GraphQL string's quotes. A value that
/// is escaped already stays as it is. In one that is not, a quote, a line
/// end and a backslash at the very end are escaped: any of them would end
/// the string early or run past its closing quote, and the server would
/// refuse the whole document.
fn graphql_string_kept(value: &str) -> std::borrow::Cow<'_, str> {
    let b = value.as_bytes();
    let last_is_lone_backslash = {
        let run = b.iter().rev().take_while(|c| **c == b'\\').count();
        run % 2 == 1
    };
    if !last_is_lone_backslash && !b.iter().any(|c| matches!(c, b'"' | b'\n' | b'\r')) {
        return value.into();
    }
    let mut out = String::with_capacity(value.len() + 8);
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // An escape, kept with what it escapes; alone at the end it is
            // a backslash that was meant.
            '\\' => match chars.next() {
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push_str("\\\\"),
            },
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.into()
}

/// The request with `value` at the insertion point, written for the
/// document the point is in. For a check that builds the whole value itself
/// and so places it with [`inject`]: inside a GraphQL document that value
/// still has to be written as GraphQL, or the server reads none of it. For
/// every other kind this is [`inject`].
pub fn inject_written(req: &str, ip: &InsertionPoint, value: &str) -> String {
    match &ip.kind {
        IpKind::GraphqlArg { .. } => inject_payload(req, ip, value),
        _ => inject(req, ip, value),
    }
}

/// Whether `text` is one whole GraphQL string literal in quotes, as
/// [`graphql_written`] makes it.
fn is_graphql_string(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        return false;
    }
    let inner = &b[1..b.len() - 1];
    let mut i = 0;
    while i < inner.len() {
        match inner[i] {
            // An escape takes the next byte with it; one at the very end
            // would take the closing quote.
            b'\\' if i + 1 < inner.len() => i += 2,
            b'\\' | b'"' | b'\n' | b'\r' => return false,
            _ => i += 1,
        }
    }
    true
}

/// A payload as it is written into a GraphQL document. In a string's
/// quotes it is escaped. In place of a number (`bare`) a number stays as it
/// is and anything else becomes a quoted string: an `ID` and many scalars
/// of a server's own take a string, and the document can still be read.
pub fn graphql_written(payload: &str, bare: bool) -> String {
    if !bare {
        graphql_string_escape(payload)
    } else if is_graphql_number(payload) {
        payload.to_string()
    } else {
        format!("\"{}\"", graphql_string_escape(payload))
    }
}

/// An argument value of a GraphQL document that a payload can take the
/// place of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphqlValueArg {
    /// The argument or input object field the value belongs to; for an item
    /// of a list, the one that holds the list.
    pub name: String,
    /// The range in the document: inside the quotes of a string, the whole
    /// literal of a number.
    pub start: usize,
    pub end: usize,
    /// The value, unescaped.
    pub value: String,
    /// A number, written without quotes.
    pub bare: bool,
}

/// The values in a GraphQL document that a payload can take the place of:
/// the strings [`graphql_string_args`] gives, the numbers written as
/// argument values (`id: 5`), and the strings and numbers of a list
/// (`tags: ["a", "b"]`), in the order they stand. Enum values, booleans,
/// variables and the default values of variables are not among them: a
/// server takes nothing else in their place. Empty for text that does not
/// start like an operation or a selection set.
///
/// Of a list, only the first `array_limit` elements are looked at, as for
/// an array of a JSON body: a list of thousands of ids is not thousands of
/// points. What is inside a later element (an input object's fields, a
/// list in the list) is left out with it.
pub fn graphql_value_args(doc: &str, array_limit: usize) -> Vec<GraphqlValueArg> {
    if !starts_like_graphql(doc) {
        return Vec::new();
    }
    let b = doc.as_bytes();
    let mut out = Vec::new();
    // The name before the last `:`, until a value or anything else follows.
    let mut named: Option<String> = None;
    // For each open `[`: the argument that holds the list, how deep in
    // braces its elements stand, and how many elements began so far.
    struct List {
        name: Option<String>,
        braces: usize,
        elements: usize,
    }
    let mut lists: Vec<List> = Vec::new();
    let mut braces = 0usize;
    let mut last_name: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        // A value, an object or a list that stands directly in a list
        // begins an element of it.
        if let Some(list) = lists.last_mut()
            && list.braces == braces
            && !(c.is_ascii_whitespace() || matches!(c, b',' | b']' | b'#' | b'}'))
        {
            list.elements += 1;
        }
        // The argument a value at this place belongs to; none inside an
        // element past the limit of any list around it.
        let owner = |named: &Option<String>, lists: &[List]| {
            if lists.iter().any(|l| l.elements > array_limit) {
                return None;
            }
            named
                .clone()
                .or_else(|| lists.last().and_then(|l| l.name.clone()))
        };
        match c {
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let (end, value, block) = graphql_string_end(doc, i);
                // A string that does not close: nothing after it can be
                // told from its content.
                if !block && end == i {
                    break;
                }
                if let (Some(name), false) = (owner(&named, &lists), block) {
                    out.push(GraphqlValueArg {
                        name,
                        start: i + 1,
                        end,
                        value,
                        bare: false,
                    });
                }
                named = None;
                last_name = None;
                i = if block { end } else { end + 1 };
            }
            b':' => {
                named = last_name.take().map(|(s, e)| doc[s..e].to_string());
                i += 1;
            }
            b'[' => {
                let name = named
                    .clone()
                    .or_else(|| lists.last().and_then(|l| l.name.clone()));
                lists.push(List {
                    name,
                    braces,
                    elements: 0,
                });
                named = None;
                last_name = None;
                i += 1;
            }
            b']' => {
                lists.pop();
                named = None;
                last_name = None;
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let mut j = i + 1;
                while j < b.len()
                    && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b'+' | b'-' | b'_'))
                {
                    // A sign belongs to the number only after an exponent.
                    if matches!(b[j], b'+' | b'-') && !matches!(b[j - 1], b'e' | b'E') {
                        break;
                    }
                    j += 1;
                }
                let text = &doc[i..j];
                if let Some(name) = owner(&named, &lists)
                    && is_graphql_number(text)
                {
                    out.push(GraphqlValueArg {
                        name,
                        start: i,
                        end: j,
                        value: text.to_string(),
                        bare: true,
                    });
                }
                named = None;
                last_name = None;
                i = j;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                // A name after `:` is a type, an enum value or an aliased
                // field: not a value to replace.
                named = None;
                last_name = Some((i, j));
                i = j;
            }
            c if c.is_ascii_whitespace() || c == b',' => i += 1,
            // A variable, with its name: one value, and never a point.
            b'$' => {
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                named = None;
                last_name = None;
            }
            b'{' | b'}' => {
                braces = if c == b'{' {
                    braces + 1
                } else {
                    braces.saturating_sub(1)
                };
                named = None;
                last_name = None;
                i += 1;
            }
            _ => {
                named = None;
                last_name = None;
                i += doc[i..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    out
}

/// Where the string that opens at `at` ends: the index of its closing
/// quote (or of the text's end when it does not close), its unescaped
/// value, and whether it is a block string, for which the index is the
/// first byte after it.
fn graphql_string_end(doc: &str, at: usize) -> (usize, String, bool) {
    let b = doc.as_bytes();
    if doc[at..].starts_with("\"\"\"") {
        let end = doc[at + 3..]
            .find("\"\"\"")
            .map_or(b.len(), |e| at + 3 + e + 3);
        return (end, String::new(), true);
    }
    let mut j = at + 1;
    let mut value = String::new();
    while j < b.len() {
        match b[j] {
            b'"' => return (j, value, false),
            b'\\' if j + 1 < b.len() => {
                match b[j + 1] {
                    b'n' => value.push('\n'),
                    b'r' => value.push('\r'),
                    b't' => value.push('\t'),
                    b'u' if j + 5 < b.len() => {
                        if let Some(c) = doc
                            .get(j + 2..j + 6)
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .and_then(char::from_u32)
                        {
                            value.push(c);
                        }
                        j += 4;
                    }
                    c => value.push(c as char),
                }
                j += 2;
            }
            b'\n' => return (at, value, false),
            _ => {
                let c = doc[j..].chars().next().unwrap_or('\0');
                value.push(c);
                j += c.len_utf8().max(1);
            }
        }
    }
    (at, value, false)
}

/// Whether `doc` starts like an operation or a selection set.
fn starts_like_graphql(doc: &str) -> bool {
    let t = doc.trim_start();
    let lead = t
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    t.starts_with('{') || matches!(lead, "query" | "mutation" | "subscription")
}

/// The string arguments of a GraphQL document: `(name, start, end,
/// value)` for each `name: "..."` (an argument or an input object field),
/// with the raw range inside the quotes and the unescaped value. Empty for
/// text that does not start like an operation or a selection set. Block
/// strings and literals that are not argument values are skipped.
pub fn graphql_string_args(doc: &str) -> Vec<(String, usize, usize, String)> {
    let t = doc.trim_start();
    let lead = t
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    if !(t.starts_with('{') || matches!(lead, "query" | "mutation" | "subscription")) {
        return Vec::new();
    }
    let b = doc.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        if doc[i..].starts_with("\"\"\"") {
            i = doc[i + 3..]
                .find("\"\"\"")
                .map_or(b.len(), |e| i + 3 + e + 3);
            continue;
        }
        let start = i + 1;
        let mut j = start;
        let mut value = String::new();
        let mut closed = false;
        while j < b.len() {
            match b[j] {
                b'"' => {
                    closed = true;
                    break;
                }
                b'\\' if j + 1 < b.len() => {
                    match b[j + 1] {
                        b'n' => value.push('\n'),
                        b'r' => value.push('\r'),
                        b't' => value.push('\t'),
                        b'u' if j + 5 < b.len() => {
                            if let Some(c) = doc
                                .get(j + 2..j + 6)
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32)
                            {
                                value.push(c);
                            }
                            j += 4;
                        }
                        c => value.push(c as char),
                    }
                    j += 2;
                    continue;
                }
                b'\n' => break,
                _ => {
                    let c = doc[j..].chars().next().unwrap_or('\0');
                    value.push(c);
                    j += c.len_utf8().max(1);
                    continue;
                }
            }
        }
        if !closed {
            break;
        }
        // The name before `:` (whitespace allowed on both sides).
        let before = doc[..i].trim_end();
        if let Some(head) = before.strip_suffix(':') {
            let head = head.trim_end();
            let name_start = head
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |k| k + 1);
            let name = &head[name_start..];
            if !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) {
                out.push((name.to_string(), start, j, value));
            }
        }
        i = j + 1;
    }
    out
}

fn place_in_content(content: &str, ip: &InsertionPoint, value: &str) -> String {
    match &ip.kind {
        IpKind::Query => replace_pair_value(content, &ip.name, ip.occurrence, value),
        IpKind::Json(path) => json_splice(content, path, value),
        IpKind::XmlParam { start, end } | IpKind::XmlAttr { start, end } => {
            splice(content, *start, *end, value)
        }
        IpKind::XmlTag { close, end } => open_tag(content, *close, *end, &ip.name, value),
        // The value arrives GraphQL-escaped (inject_payload).
        // Inside a string's quotes. The value arrives GraphQL-escaped
        // (inject_payload), or as a check wrote it; what would end the
        // string early in the second case is escaped here.
        IpKind::GraphqlArg {
            start,
            end,
            bare: false,
        } => splice(content, *start, *end, &graphql_string_kept(value)),
        // In a number's place. A check that places its value as it is, with
        // no encoding for the point, would leave a document no server
        // reads: such a value is written as a string here.
        IpKind::GraphqlArg {
            start,
            end,
            bare: true,
        } => {
            if is_graphql_number(value) || is_graphql_string(value) {
                splice(content, *start, *end, value)
            } else {
                splice(content, *start, *end, &graphql_written(value, true))
            }
        }
        // burp.Zg16 / Zmqa: the whole content, re-encoded (padded).
        IpKind::Base64 { url } => base64_engine(*url).encode(value.as_bytes()),
        // The builder never nests these kinds.
        IpKind::Body
        | IpKind::Multipart { .. }
        | IpKind::MultipartFilename { .. }
        | IpKind::Cookie
        | IpKind::Header
        | IpKind::PathFolder(_)
        | IpKind::PathFilename(_)
        | IpKind::EntireBody
        | IpKind::Extension(_)
        | IpKind::ParamName(_) => content.to_string(),
    }
}

/// The request with `content` as the new value of `parent`, encoded the
/// way the parent's own encoder encodes a payload (burp.Ziqv.ZT: the child
/// builds its content, the parent places it with flag 0, replace).
fn compose_into_parent(req: &str, parent: &InsertionPoint, content: &str) -> String {
    match &parent.kind {
        IpKind::Query | IpKind::Body | IpKind::Cookie => {
            inject(req, parent, &encode_url_param(content))
        }
        // inject() URL-decodes a header value; encode it so it decodes back.
        IpKind::Header => inject(req, parent, &encode_url_param(content)),
        IpKind::XmlParam { .. } | IpKind::XmlTag { .. } => {
            inject(req, parent, &xml_text_escape(content))
        }
        IpKind::XmlAttr { .. } => inject(req, parent, &xml_attr_escape(content)),
        // JSON escapes on its own; multipart is raw (burp.Zaa); a Base64
        // parent encodes its whole content.
        IpKind::Json(_) => inject(req, parent, &json_escape(content)),
        IpKind::Multipart { .. } | IpKind::Base64 { .. } => inject(req, parent, content),
        IpKind::MultipartFilename { .. } => inject(req, parent, &multipart_name_escape(content)),
        // A GraphQL argument holds no further points.
        IpKind::GraphqlArg { bare, .. } => inject(req, parent, &graphql_written(content, *bare)),
        // Not parents in Burp's builder (no nested pass over them).
        IpKind::PathFolder(_)
        | IpKind::PathFilename(_)
        | IpKind::EntireBody
        | IpKind::Extension(_)
        | IpKind::ParamName(_) => inject(req, parent, content),
    }
}

/// Where `payload` holds the point's base value, at its start or its end,
/// and that value as the request wrote it. None for a value that every URL
/// encoder here writes with the same meaning: only `+`, `%`, `=`, `;` and
/// characters outside ASCII are at stake. A match that would cut one of the
/// payload's own `%xx` escapes in two is the payload's text, not the value.
fn kept_value<'a>(
    ip: &'a InsertionPoint,
    payload: &[u8],
) -> Option<(std::ops::Range<usize>, &'a str)> {
    if !matches!(ip.kind, IpKind::Query | IpKind::Body | IpKind::Cookie) {
        return None;
    }
    let raw = ip.raw_value();
    let inside_escape = |at: usize| {
        (1..=2).any(|back| {
            at.checked_sub(back).is_some_and(|i| {
                payload[i] == b'%'
                    && payload
                        .get(i + 1..i + 3)
                        .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
            })
        })
    };
    for value in [ip.value.clone(), ip.decoded_value()] {
        if value.is_ascii() && !value.contains(['+', '%', '=', ';']) {
            continue;
        }
        let v = value.as_bytes();
        if payload.starts_with(v) && !inside_escape(v.len()) {
            return Some((0..v.len(), raw));
        }
        if payload.ends_with(v) && !inside_escape(payload.len() - v.len()) {
            return Some((payload.len() - v.len()..payload.len(), raw));
        }
    }
    None
}

/// `payload` through `encode`, except the base value it holds, which goes
/// as the request wrote it: a decoded `a+b` encoded again is `a b` or `a%2Bb`
/// to the server, whichever it was before (#1837).
fn encode_keeping_value(ip: &InsertionPoint, payload: &str, encode: fn(&str) -> String) -> String {
    match kept_value(ip, payload.as_bytes()) {
        Some((at, raw)) => format!(
            "{}{raw}{}",
            encode(&payload[..at.start]),
            encode(&payload[at.end..])
        ),
        None => encode(payload),
    }
}

/// The request with `payload` placed at the insertion point, encoded for
/// that kind of point: URL-encoded in the query, form body, cookie and
/// header values; as written inside a JSON string, a multipart part and a
/// path segment, which escape it their own way. A payload that is itself
/// percent-encoded (a `%2f` traversal variant) therefore reaches a JSON
/// value as written; it used to be URL-decoded into `/`. The new kinds use
/// Burp's encoders (burp.Zfw9.Zr): the entire body raw, XML escaped, a
/// parameter name URL-encoded (multipart: `"` escaped). A nested point's
/// payload is encoded for its own kind, then the parent's content is
/// encoded for the parent (burp.Ziqv.ZT).
pub fn inject_payload(req: &str, ip: &InsertionPoint, payload: &str) -> String {
    if ip.parent.is_some() {
        let encoded = match &ip.kind {
            IpKind::Query => encode_keeping_value(ip, payload, encode_url_param),
            IpKind::XmlParam { .. } | IpKind::XmlTag { .. } => xml_text_escape(payload),
            IpKind::XmlAttr { .. } => xml_attr_escape(payload),
            IpKind::Json(_) => json_escape(payload),
            IpKind::GraphqlArg { bare, .. } => graphql_written(payload, *bare),
            IpKind::Base64 { .. } => payload.to_string(),
            IpKind::MultipartFilename { .. } => multipart_name_escape(payload),
            IpKind::Body
            | IpKind::Multipart { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::Extension(_)
            | IpKind::ParamName(_) => payload.to_string(),
        };
        return inject(req, ip, &encoded);
    }
    match &ip.kind {
        IpKind::Json(_) => inject(req, ip, &json_escape(payload)),
        IpKind::Multipart { .. } | IpKind::PathFolder(_) | IpKind::PathFilename(_) => {
            inject(req, ip, payload)
        }
        IpKind::Query | IpKind::Body => inject(
            req,
            ip,
            &encode_keeping_value(ip, payload, encode_form_payload),
        ),
        IpKind::Cookie => inject(
            req,
            ip,
            &encode_keeping_value(ip, payload, encode_query_payload),
        ),
        IpKind::Header => inject(req, ip, &encode_query_payload(payload)),
        IpKind::EntireBody | IpKind::Base64 { .. } | IpKind::Extension(_) => {
            inject(req, ip, payload)
        }
        IpKind::GraphqlArg { bare, .. } => inject(req, ip, &graphql_written(payload, *bare)),
        IpKind::XmlParam { .. } | IpKind::XmlTag { .. } => {
            inject(req, ip, &xml_text_escape(payload))
        }
        IpKind::XmlAttr { .. } => inject(req, ip, &xml_attr_escape(payload)),
        IpKind::ParamName(NameSite::Multipart) | IpKind::MultipartFilename { .. } => {
            inject(req, ip, &multipart_name_escape(payload))
        }
        IpKind::ParamName(NameSite::Url | NameSite::Body | NameSite::PhpPathInfo) => {
            inject(req, ip, &encode_url_param(payload))
        }
    }
}

/// The marker [`inject_payload_bytes`] places first: letters and digits
/// only, so every point encoder leaves it as it is. A request that already
/// contains it gets a numbered variant instead.
const BYTES_MARKER: &str = "wpPayloadMarker7Q3xK9";

/// A marker that does not occur in `req`.
fn bytes_marker(req: &str) -> String {
    let mut marker = BYTES_MARKER.to_string();
    let mut n = 0u32;
    while req.contains(&marker) {
        n += 1;
        marker = format!("{BYTES_MARKER}n{n}");
    }
    marker
}

/// [`inject_payload`] for a payload given as bytes (an extension's
/// `buildRequest`, #968). The payload is not decoded as UTF-8: the request
/// is built with an ASCII marker at the point, and the marker is replaced
/// with the payload bytes encoded for the point's kind byte by byte, as
/// Burp encodes the ISO-8859-1 string of the bytes. A byte the point would
/// send as it is (a path segment, a multipart part, the entire body) is
/// sent unchanged, also when it is not valid UTF-8.
///
/// A nested point composes its content into the parent with the parent's
/// encoder (Base64, for one), which rewrites the marker; such a point takes
/// the text path with the payload decoded lossily, as before.
pub fn inject_payload_bytes(req: &str, ip: &InsertionPoint, payload: &[u8]) -> Vec<u8> {
    if let IpKind::Extension(p) = &ip.kind {
        return p.0.build(payload).unwrap_or_default();
    }
    let lossy = || inject_payload(req, ip, &String::from_utf8_lossy(payload)).into_bytes();
    if ip.parent.is_some() {
        return lossy();
    }
    let marker = bytes_marker(req);
    let built = inject_payload(req, ip, &marker);
    let mut parts = built.split(marker.as_str());
    let (Some(before), Some(after), None) = (parts.next(), parts.next(), parts.next()) else {
        return lossy();
    };
    let encoded = match kept_value(ip, payload) {
        Some((at, raw)) => {
            let raw = match ip.kind {
                IpKind::Cookie => cookie_value(raw),
                _ => raw.to_string(),
            };
            [
                encode_payload_bytes(&ip.kind, &payload[..at.start]),
                raw.into_bytes(),
                encode_payload_bytes(&ip.kind, &payload[at.end..]),
            ]
            .concat()
        }
        None => encode_payload_bytes(&ip.kind, payload),
    };
    // The text path set Content-Length for the marker; a point in the body
    // moves it by the difference between the payload and the marker.
    let before = match before.find("\r\n\r\n") {
        Some(head_end) if encoded.len() != marker.len() => {
            let delta = encoded.len() as i64 - marker.len() as i64;
            let (head, rest) = before.split_at(head_end);
            let mut lines: Vec<String> = head.split("\r\n").map(str::to_string).collect();
            for line in lines.iter_mut().skip(1) {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                if !name.trim().eq_ignore_ascii_case("content-length") {
                    continue;
                }
                if let Ok(n) = value.trim().parse::<i64>() {
                    *line = format!("{name}: {}", (n + delta).max(0));
                }
            }
            format!("{}{rest}", lines.join("\r\n"))
        }
        _ => before.to_string(),
    };
    let mut out = Vec::with_capacity(built.len() + encoded.len());
    out.extend_from_slice(before.as_bytes());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(after.as_bytes());
    out
}

/// A top-level point's encoder over bytes, matching [`inject_payload`] and
/// [`inject`] together for ASCII. Each run of ASCII bytes goes through the
/// same encoders as the text path (the point encoder, then what `inject`
/// adds for the cookie, header or path segment); each other byte is sent the
/// way Burp sends the ISO-8859-1 character of that byte: percent-encoded
/// where the point percent-encodes, as it is where the point sends text
/// as written. The escaping encoders (JSON, XML, multipart names) touch only
/// ASCII, so a run of valid UTF-8 goes through them whole.
fn encode_payload_bytes(kind: &IpKind, payload: &[u8]) -> Vec<u8> {
    /// What a byte that is not ASCII becomes.
    enum High {
        Percent,
        Raw,
    }
    let by_runs = |f: &dyn Fn(&str) -> String, high: High| {
        let mut out = Vec::with_capacity(payload.len());
        for run in payload.chunk_by(|a, b| a.is_ascii() == b.is_ascii()) {
            if run[0].is_ascii() {
                // ASCII is valid UTF-8.
                out.extend_from_slice(f(std::str::from_utf8(run).unwrap_or_default()).as_bytes());
                continue;
            }
            for &b in run {
                match high {
                    High::Percent => out.extend_from_slice(format!("%{b:02X}").as_bytes()),
                    High::Raw => out.push(b),
                }
            }
        }
        out
    };
    let escape_text = |f: fn(&str) -> String| {
        let mut out = Vec::with_capacity(payload.len());
        for chunk in payload.utf8_chunks() {
            out.extend_from_slice(f(chunk.valid()).as_bytes());
            out.extend_from_slice(chunk.invalid());
        }
        out
    };
    match kind {
        IpKind::Query | IpKind::Body => by_runs(&encode_form_payload, High::Percent),
        IpKind::Cookie => by_runs(&|s| cookie_value(&encode_query_payload(s)), High::Percent),
        // header_value decodes the query encoding back; a byte above ASCII
        // is sent as that byte, as Burp sends a header's ISO-8859-1 text.
        IpKind::Header => by_runs(&|s| header_value(&encode_query_payload(s)), High::Raw),
        // with_path_segment: the query encoding plus `/` and `?`, so the
        // payload stays inside its segment.
        IpKind::PathFolder(_) | IpKind::PathFilename(_) => by_runs(
            &|s| {
                encode_query_payload(s)
                    .replace('/', "%2F")
                    .replace('?', "%3F")
            },
            High::Percent,
        ),
        IpKind::ParamName(NameSite::Url | NameSite::Body | NameSite::PhpPathInfo) => {
            by_runs(&encode_url_param, High::Percent)
        }
        IpKind::Json(_) => escape_text(json_escape),
        IpKind::GraphqlArg { bare: false, .. } => escape_text(graphql_string_escape),
        // In place of a number: a number as it is, anything else quoted.
        IpKind::GraphqlArg { bare: true, .. } => match std::str::from_utf8(payload) {
            Ok(text) if is_graphql_number(text) => payload.to_vec(),
            _ => {
                let mut out = vec![b'"'];
                out.extend(escape_text(graphql_string_escape));
                out.push(b'"');
                out
            }
        },
        IpKind::XmlParam { .. } | IpKind::XmlTag { .. } => escape_text(xml_text_escape),
        IpKind::XmlAttr { .. } => escape_text(xml_attr_escape),
        IpKind::ParamName(NameSite::Multipart) | IpKind::MultipartFilename { .. } => {
            escape_text(multipart_name_escape)
        }
        IpKind::Multipart { .. }
        | IpKind::EntireBody
        | IpKind::Base64 { .. }
        | IpKind::Extension(_) => payload.to_vec(),
    }
}

/// The request with `value` placed verbatim at the insertion point (already
/// encoded for it; see [`inject_payload`]). For a nested point, `value` goes
/// verbatim into the parent's content, which is then encoded for the parent.
pub fn inject(req: &str, ip: &InsertionPoint, value: &str) -> String {
    if let Some(parent) = &ip.parent {
        let content = place_in_content(&parent.nested_content(), ip, value);
        return compose_into_parent(req, parent, &content);
    }
    // The extension encodes for its own point. When it cannot build this
    // request there is none: an empty one, which is not sent and gets no
    // answer (`scan_send`). The original in its place would read as the
    // answer to the payload.
    if let IpKind::Extension(p) = &ip.kind {
        return p.build_text(value.as_bytes()).unwrap_or_default();
    }
    let encoded = value;
    let parts = util::parse_http(req.as_bytes());
    let body = req.find("\r\n\r\n").map(|i| &req[i + 4..]).unwrap_or("");
    match &ip.kind {
        IpKind::Query => rebuild_with_path(
            req,
            &replace_param(&parts.path, &ip.name, ip.occurrence, encoded),
        ),
        IpKind::Body => with_body(
            req,
            &replace_pair_value(body, &ip.name, ip.occurrence, encoded),
        ),
        IpKind::Json(path) => with_body(req, &json_splice(body, path, encoded)),
        // Multipart content is sent raw, like a browser would.
        IpKind::Multipart { index, .. } => with_multipart_part(req, *index, encoded, None, None),
        // The part's content is kept; only its filename attribute changes.
        IpKind::MultipartFilename { index } => {
            let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
            let content = multipart_boundary(&ct)
                .and_then(|b| multipart_parts(body, &b).into_iter().nth(*index))
                .map(|p| body[p.content.0..p.content.1].to_string());
            match content {
                Some(c) => with_multipart_part(req, *index, &c, Some(encoded), None),
                None => req.to_string(),
            }
        }
        IpKind::Cookie => with_cookie(req, &ip.name, &cookie_value(encoded)),
        IpKind::Header => String::from_utf8_lossy(&webprobe_support::util::replace_or_add_header(
            req.as_bytes(),
            &ip.name,
            &header_value(encoded),
        ))
        .into_owned(),
        IpKind::PathFolder(idx) | IpKind::PathFilename(idx) => {
            // with_path_segment escapes what would leave the segment.
            rebuild_with_path(req, &with_path_segment(&parts.path, *idx, encoded))
        }
        IpKind::EntireBody => with_body(req, encoded),
        // Only ever nested (handled above through the parent).
        IpKind::GraphqlArg { .. } | IpKind::Extension(_) => req.to_string(),
        IpKind::XmlParam { start, end } | IpKind::XmlAttr { start, end } => {
            with_body(req, &splice(body, *start, *end, encoded))
        }
        IpKind::XmlTag { close, end } => {
            with_body(req, &open_tag(body, *close, *end, &ip.name, encoded))
        }
        // Zuq.addNewParameterNameInsertionPoint: the request with a `1=1`
        // parameter added; the point is that parameter's name.
        IpKind::ParamName(NameSite::Url) => {
            let sep = match parts.path.split_once('?') {
                None => "?",
                Some((_, q)) if q.is_empty() || q.ends_with('&') => "",
                Some(_) => "&",
            };
            rebuild_with_path(req, &format!("{}{sep}{encoded}=1", parts.path))
        }
        IpKind::ParamName(NameSite::Body) => {
            let sep = if body.is_empty() || body.ends_with('&') {
                ""
            } else {
                "&"
            };
            with_body(req, &format!("{body}{sep}{encoded}=1"))
        }
        IpKind::ParamName(NameSite::Multipart) => {
            let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
            let Some(boundary) = multipart_boundary(&ct) else {
                return req.to_string();
            };
            let part = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{encoded}\"\r\n\r\n1\r\n"
            );
            let closing = format!("--{boundary}--");
            let new_body = match body.rfind(&closing) {
                Some(i) => format!("{}{part}{}", &body[..i], &body[i..]),
                None => format!("{body}{part}"),
            };
            with_body(req, &new_body)
        }
        // Zuq.addPhpFileRequestInsertionPoint: `<path>/1`, the `1` replaced.
        IpKind::ParamName(NameSite::PhpPathInfo) => {
            let (p, q) = match parts.path.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (parts.path.as_str(), None),
            };
            let new_path = match q {
                Some(q) => format!("{p}/{encoded}?{q}"),
                None => format!("{p}/{encoded}"),
            };
            rebuild_with_path(req, &new_path)
        }
        // A Base64 point always has a parent (handled above).
        IpKind::Base64 { .. } => req.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1695: the passive audit hands [`audit_points_parsed`] the parse of
    /// the request's bytes, while the points are built over their lossy
    /// text. The points are the ones a fresh parse of the text gives, also
    /// when the head is not UTF-8 or ends with bare line feeds.
    #[test]
    fn points_from_the_parse_of_the_bytes_match_a_fresh_parse() {
        let requests: [&[u8]; 6] = [
            b"GET /a/b.php?x=1&y=2 HTTP/1.1\r\nHost: h\r\nCookie: s=1; t=2\r\nUser-Agent: u\r\n\r\n",
            b"POST /f?q=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1&b=2",
            b"POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"a\":{\"b\":[1,\"c\"]}}",
            b"GET /caf\xe9?n=\xff\xfe&m=\xe2\x82 HTTP/1.1\r\nHost: h\r\nCookie: c=\xc3\r\nX-Bad\xf0\x9f: v\xe2\r\n\r\nbody\xff",
            b"POST /x?a=1 HTTP/1.1\nHost: h\nContent-Type: text/xml\n\n<a b=\"1\">t\xff</a>",
            b"GET /only-a-head?z=\xe2 HTTP/1.1\r\nCookie: k=\xe2",
        ];
        let config = ScanConfig::default();
        for raw in requests {
            let text = String::from_utf8_lossy(raw);
            let fresh = audit_points(&text, &config);
            let shared = audit_points_parsed(&text, &util::parse_http(raw), &config);
            assert!(!fresh.is_empty());
            assert_eq!(format!("{fresh:?}"), format!("{shared:?}"), "{text}");
        }
    }

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    fn body_of(req: &str) -> &str {
        req.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")
    }

    fn summary(pts: &[InsertionPoint]) -> Vec<(PointType, String, String)> {
        pts.iter()
            .map(|p| (p.kind.point_type(), p.name.clone(), p.value.clone()))
            .collect()
    }

    /// #762: a NUL in a query payload leaves as the three bytes `%00`, so the
    /// server sees one NUL byte (what the NUL-prefixed XSS variant relies
    /// on). `<` and `/` go out as they are, as in the capture from Burp.
    #[test]
    fn a_nul_in_a_query_payload_is_written_as_percent_00() {
        let req = "GET /nullbyte/comments?comment=hello HTTP/1.1\r\nHost: t\r\n\r\n";
        let pts = insertion_points(req);
        let sent = inject_payload(req, &pts[0], "hello\0<script>x</script>");
        let target = sent.split_whitespace().nth(1).unwrap();
        assert_eq!(
            target,
            "/nullbyte/comments?comment=hello%00<script>x</script>"
        );
        assert!(
            !sent.as_bytes().contains(&0u8),
            "no raw NUL byte on the wire"
        );
    }

    fn form_request(body: &str) -> String {
        format!(
            "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// #1837: a character outside ASCII keeps its meaning in a JSON value.
    /// Burp's encoder writes each byte of it as an escape of its own, and
    /// the server then reads other text.
    #[test]
    fn a_json_value_keeps_its_characters_outside_ascii() {
        let req = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"n\":\"caf\u{e9} \u{65e5}\u{1f600}\"}";
        let p = insertion_points(req)
            .into_iter()
            .find(|p| matches!(p.kind, IpKind::Json(_)))
            .unwrap();
        for sent in [
            inject_payload(req, &p, &format!("{}'", p.value)).into_bytes(),
            inject_payload_bytes(req, &p, format!("{}'", p.value).as_bytes()),
        ] {
            let sent = String::from_utf8(sent).unwrap();
            let v: serde_json::Value = serde_json::from_str(body_of(&sent)).unwrap();
            assert_eq!(v["n"], "caf\u{e9} \u{65e5}\u{1f600}'");
        }
    }

    /// #1837: a payload that holds the base value sends that part as the
    /// request wrote it, so the server reads the value it read before.
    #[test]
    fn a_form_value_inside_a_payload_is_sent_as_it_was_written() {
        for (raw, decoded) in [
            ("a%2Bb", "a+b"),
            ("a+b", "a+b"),
            ("100%25", "100%"),
            ("a%2541", "a%41"),
            ("x%3Dy%26z", "x=y&z"),
            ("a%3Bb", "a;b"),
            ("caf%C3%A9", "caf\u{e9}"),
            ("%E6%97%A5", "\u{65e5}"),
            ("caf%E9", "caf\u{fffd}"),
        ] {
            let req = form_request(&format!("z=0&n={raw}"));
            let p = insertion_points(&req)
                .into_iter()
                .find(|p| p.name == "n" && p.parent.is_none())
                .unwrap();
            assert_eq!(p.value, decoded);
            let both = |payload: &str| {
                let text = inject_payload(&req, &p, payload);
                let bytes = inject_payload_bytes(&req, &p, payload.as_bytes());
                assert_eq!(text.as_bytes(), bytes, "{raw}: {payload:?}");
                body_of(&text).to_string()
            };
            assert_eq!(both(&format!("{decoded}'x")), format!("z=0&n={raw}'x"));
            assert_eq!(
                both(&format!("../x\0{decoded}")),
                format!("z=0&n=../x%00{raw}")
            );
        }
    }

    /// #1837: an extension is given a URL parameter's decoded value; its
    /// payload keeps the value the request had.
    #[test]
    fn a_decoded_url_or_cookie_value_inside_a_payload_is_sent_as_it_was_written() {
        let req = "GET /s?q=a%2Bb%25 HTTP/1.1\r\nHost: h\r\nCookie: c=x%2By; d=1&2\r\n\r\n";
        let pts = insertion_points(req);
        let sent = |name: &str| {
            let p = pts
                .iter()
                .find(|p| p.name == name && p.parent.is_none())
                .unwrap();
            let payload = format!("{}'", p.decoded_value());
            let out = inject_payload_bytes(req, p, payload.as_bytes());
            assert_eq!(out, inject_payload(req, p, &payload).into_bytes());
            String::from_utf8(out).unwrap()
        };
        assert!(
            sent("q").starts_with("GET /s?q=a%2Bb%25' "),
            "{}",
            sent("q")
        );
        assert!(sent("c").contains("Cookie: c=x%2By'; d"), "{}", sent("c"));
    }

    /// #2231: a server reads a bare `+` in a query or form value as a space.
    #[test]
    fn a_plus_in_a_query_or_form_payload_is_sent_encoded() {
        let req = "POST /s?q=a+b HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nn=1";
        let pts = insertion_points(req);
        let sent = |name: &str, payload: &str| {
            let p = pts
                .iter()
                .find(|p| p.name == name && p.parent.is_none())
                .unwrap();
            let out = inject_payload_bytes(req, p, payload.as_bytes());
            assert_eq!(out, inject_payload(req, p, payload).into_bytes());
            String::from_utf8(out).unwrap()
        };
        assert!(sent("n", "1'+x+'").ends_with("\r\n\r\nn=1'%2Bx%2B'"));
        assert!(sent("q", "'+x").starts_with("POST /s?q='%2Bx "));
        // The request's own `+` is its space, and stays as it was written.
        let kept = format!(
            "{}+x",
            pts.iter().find(|p| p.name == "q").unwrap().decoded_value()
        );
        assert!(sent("q", &kept).starts_with("POST /s?q=a+b%2Bx "));
    }

    /// A value inside another value (a form body in a JSON string) is
    /// treated the same way.
    #[test]
    fn a_nested_url_value_inside_a_payload_is_sent_as_it_was_written() {
        let req = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"q\":\"a=x+y&b=1\"}";
        let p = insertion_points(req)
            .into_iter()
            .find(|p| p.name == "a" && p.parent.is_some())
            .unwrap();
        let r = inject_payload(req, &p, &format!("{}'&", p.value));
        assert_eq!(body_of(&r), "{\"q\":\"a=x+y'%26&b=1\"}");
    }

    /// The percent escapes a payload brings go out as they are, also when
    /// they begin or end like the base value does.
    #[test]
    fn a_payload_keeps_its_own_percent_escapes() {
        for (raw, payload, wire) in [
            ("a%2Bb", "%2e%2e%2f", "%2e%2e%2f"),
            ("%25", "%2e%2e%2f", "%2e%2e%2f"),
            ("100%25", "100%25%26x", "100%25%26x"),
            ("e%2B", "x%2e+", "x%2e%2B"),
            ("a%2Bb", "a+b%00%0d%0aX: y", "a%2Bb%00%0d%0aX:%20y"),
            ("a%2Bb", "a+b%253cscript%253e", "a%2Bb%253cscript%253e"),
            ("1", "\u{c0}\u{ae}\u{c0}\u{af}", "%C0%AE%C0%AF"),
            ("1", "1\u{560D}\u{560A}", "1%E5%98%8D%E5%98%8A"),
        ] {
            let req = form_request(&format!("n={raw}"));
            let p = insertion_points(&req)
                .into_iter()
                .find(|p| p.name == "n")
                .unwrap();
            assert_eq!(
                body_of(&inject_payload(&req, &p, payload)),
                format!("n={wire}"),
                "{raw} {payload:?}"
            );
        }
    }

    /// #1837: of several parameters with one name, only the audited one
    /// changes; an empty pair is no parameter.
    #[test]
    fn a_payload_goes_in_one_of_the_repeated_parameters() {
        let form = "&id=1&x=9&id=1&id=3";
        let req = form_request(form).replacen("/f ", "/f?&id=1&x=9&id=1&id=3 ", 1);
        for query in [true, false] {
            let pts: Vec<InsertionPoint> = insertion_points(&req)
                .into_iter()
                .filter(|p| {
                    p.name == "id" && p.kind == if query { IpKind::Query } else { IpKind::Body }
                })
                .collect();
            let got: Vec<String> = pts
                .iter()
                .map(|p| {
                    let r = inject_payload(&req, p, "Z");
                    let (other, changed) = if query {
                        (body_of(&r), r.split(' ').nth(1).unwrap())
                    } else {
                        (r.split(' ').nth(1).unwrap(), body_of(&r))
                    };
                    assert!(other.ends_with(form), "{r}");
                    changed.trim_start_matches("/f?").to_string()
                })
                .collect();
            assert_eq!(
                got,
                [
                    "&id=Z&x=9&id=1&id=3",
                    "&id=1&x=9&id=Z&id=3",
                    "&id=1&x=9&id=1&id=Z"
                ]
            );
        }
        // The same inside a nested value.
        let json = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"q\":\"a=1&a=2\"}";
        let got: Vec<String> = insertion_points(json)
            .iter()
            .filter(|p| p.name == "a" && p.parent.is_some())
            .map(|p| body_of(&inject_payload(json, p, "Z")).to_string())
            .collect();
        assert_eq!(got, ["{\"q\":\"a=Z&a=2\"}", "{\"q\":\"a=1&a=Z\"}"]);
    }

    #[test]
    fn an_uploaded_files_name_is_an_insertion_point() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B--\r\n";
        let req = format!(
            "POST /fu/upload HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let pts = insertion_points(&req);
        let p = pts
            .iter()
            .find(|p| matches!(p.kind, IpKind::MultipartFilename { .. }))
            .expect("filename point");
        assert_eq!(p.value, "notes.txt");
        assert_eq!(p.kind.point_type().montoya_type(), "PARAM_MULTIPART_ATTR");
        let r = inject_payload(&req, p, "../x\".html");
        assert!(r.contains(r#"filename="../x\".html""#), "{r}");
        assert!(r.contains("\r\n\r\nhello\r\n--B--"), "content kept: {r}");
        // A plain field has no filename point.
        let plain = req.replace("; filename=\"notes.txt\"", "");
        assert!(
            !insertion_points(&plain)
                .iter()
                .any(|p| matches!(p.kind, IpKind::MultipartFilename { .. }))
        );
    }

    #[test]
    fn json_body_gets_the_entire_body_point_first_then_burp_order() {
        let body = r#"{"q":"a","n":5}"#;
        let req = format!(
            "POST /api/find?x=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nCookie: sid=abc\r\nX-Trace: t1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let pts = insertion_points(&req);
        let got: Vec<(PointType, &str)> = pts
            .iter()
            .map(|p| (p.kind.point_type(), p.name.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (PointType::EntireBody, ""),
                (PointType::UrlParam, "x"),
                // Request order (Burp's parser), not sorted keys.
                (PointType::JsonParam, "q"),
                (PointType::JsonParam, "n"),
                (PointType::Cookie, "sid"),
                (PointType::Header, "X-Trace"),
                (PointType::ParamNameUrl, ""),
                (PointType::Header, "Referer"),
                (PointType::PathFolder, "URL path folder 1"),
                (PointType::PathFilename, "URL path filename"),
            ]
        );
        assert_eq!(pts[0].value, body);
        // The entire body is replaced raw (burp.Zaa) and Content-Length follows.
        let r = inject_payload(&req, &pts[0], "{\"q\":\"'\"}");
        assert_eq!(body_of(&r), "{\"q\":\"'\"}");
        assert!(r.contains("Content-Length: 9\r\n"), "{r}");
        // A form body has no entire-body point (Zuq.ZT: XML and JSON only).
        let form = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1";
        assert!(
            !insertion_points(form)
                .iter()
                .any(|p| p.kind == IpKind::EntireBody)
        );
    }

    #[test]
    fn the_cap_counts_accepted_points_after_the_vetoes() {
        // 29 URL parameters, five skip-listed cookies, then a real cookie:
        // the vetoed cookies do not count, so the 30th point is `real`.
        let q: Vec<String> = (0..29).map(|i| format!("p{i}=v")).collect();
        let req = format!(
            "GET /a?{} HTTP/1.1\r\nHost: h\r\nCookie: _ga=1; _GID=2; x_ga_y=3; AWSALBCORS=4; _gat=5; real=6\r\n\r\n",
            q.join("&")
        );
        let pts = insertion_points(&req);
        assert_eq!(pts.len(), MAX_INSERTION_POINTS);
        assert_eq!(
            (pts[29].kind.clone(), pts[29].name.as_str()),
            (IpKind::Cookie, "real")
        );
    }

    #[test]
    fn base64_heuristic_follows_zq4() {
        // Positive: padded, unpadded (length % 4 == 2 or 3).
        assert_eq!(
            base64_decoded(&b64("a=1&b=2"), false).as_deref(),
            Some("a=1&b=2")
        );
        assert_eq!(base64_decoded("Zm9vYg", false).as_deref(), Some("foob"));
        assert_eq!(base64_decoded("Zm9vYmE", false).as_deref(), Some("fooba"));
        // Negative, one rule each: shorter than 4; length % 4 == 1; a final
        // '=' with length % 4 != 0; '=' second to last without a final '=';
        // '=' before the last two places; a byte outside the alphabet;
        // decoded bytes that are not printable.
        assert_eq!(base64_decoded("Zm8", false), None);
        assert_eq!(base64_decoded("Zm9vY", false), None);
        assert_eq!(base64_decoded("Zm9vYg=", false), None);
        assert_eq!(base64_decoded("Zm9vY=g", false), None);
        assert_eq!(base64_decoded("Zm=vYmFy", false), None);
        assert_eq!(base64_decoded("Zm9v YmFy", false), None);
        assert_eq!(base64_decoded("/w==", false), None, "0xff is not printable");
        assert_eq!(base64_decoded("test", false), None, "decodes to binary");
        // URL-safe alphabet only through the Base64url test (Zan.ZG).
        let url = base64::engine::general_purpose::URL_SAFE.encode("<?>~~");
        assert!(url.contains('-') || url.contains('_'), "{url}");
        assert_eq!(base64_decoded(&url, false), None);
        assert_eq!(base64_decoded(&url, true).as_deref(), Some("<?>~~"));
    }

    #[test]
    fn nested_base64_then_url_encoded_points_round_trip() {
        let inner = b64("a=1&b=2");
        let req = format!(
            "GET /p?data={} HTTP/1.1\r\nHost: h\r\n\r\n",
            inner.replace('=', "%3D")
        );
        let pts = insertion_points(&req);
        let i = pts
            .iter()
            .position(|p| p.name == "data" && p.kind == IpKind::Query)
            .unwrap();
        // Directly after the base points: the Base64 value, then a and b.
        assert_eq!(
            summary(&pts[i + 1..i + 4]),
            vec![
                (PointType::Base64, "data".into(), "a=1&b=2".into()),
                (PointType::UrlParam, "a".into(), "1".into()),
                (PointType::UrlParam, "b".into(), "2".into()),
            ]
        );
        let (b64pt, a) = (&pts[i + 1], &pts[i + 2]);
        assert_eq!(
            b64pt.describe(),
            "Base64-decoded value of the data parameter"
        );
        assert_eq!(
            a.describe(),
            "value of the a request parameter, within the Base64-decoded value of the data parameter"
        );
        // payload -> URL-encoded inside the content -> Base64 -> URL-encoded
        // in the query (burp.Ziqv.ZT).
        let r = inject_payload(&req, a, "x'&y");
        let path = r.split_whitespace().nth(1).unwrap();
        let sent = util::url_decode(path.split_once("data=").unwrap().1);
        let decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(sent)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, "a=x'%26y&b=2");
        assert_eq!(
            util::url_decode(
                decoded
                    .split('&')
                    .next()
                    .unwrap()
                    .strip_prefix("a=")
                    .unwrap()
            ),
            "x'&y"
        );
        // The Base64 point itself: the payload replaces the decoded text.
        let r = inject_payload(&req, b64pt, "<p>");
        let sent = util::url_decode(
            r.split_whitespace()
                .nth(1)
                .unwrap()
                .split_once("data=")
                .unwrap()
                .1,
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(sent)
                .unwrap(),
            b"<p>"
        );
    }

    #[test]
    fn graphql_arguments_are_nested_points() {
        let req = "POST /gql/api HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 53\r\n\r\n{\"query\":\"query{book(title:\\\"seed\\\"){title author}}\"}";
        let pts = audit_points(req, &ScanConfig::default());
        let arg = pts
            .iter()
            .find(|p| matches!(p.kind, IpKind::GraphqlArg { .. }))
            .expect("a GraphQL argument point");
        assert_eq!((arg.name.as_str(), arg.value.as_str()), ("title", "seed"));
        assert_eq!(
            arg.describe(),
            "value of the title GraphQL argument within the query JSON parameter"
        );
        let out = inject_payload(req, arg, "seed' and \"1\"='1");
        let body = &out[out.find("\r\n\r\n").unwrap() + 4..];
        let v: serde_json::Value = serde_json::from_str(body).expect("still JSON");
        assert_eq!(
            v["query"].as_str().unwrap(),
            "query{book(title:\"seed' and \\\"1\\\"='1\"){title author}}"
        );
        assert!(out.contains(&format!("Content-Length: {}", body.len())));
    }

    fn graphql_points(req: &str) -> Vec<(String, String, bool)> {
        audit_points(req, &ScanConfig::default())
            .iter()
            .filter_map(|p| match p.kind {
                IpKind::GraphqlArg { bare, .. } => Some((p.name.clone(), p.value.clone(), bare)),
                _ => None,
            })
            .collect()
    }

    fn graphql_post(query: &str) -> String {
        let body = serde_json::json!({ "query": query }).to_string();
        format!(
            "POST /gql HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// The query a request holds after a payload went into a point.
    fn query_after(req: &str, name: &str, value: &str, payload: &str) -> String {
        let pts = audit_points(req, &ScanConfig::default());
        let point = pts
            .iter()
            .find(|p| {
                matches!(p.kind, IpKind::GraphqlArg { .. }) && p.name == name && p.value == value
            })
            .unwrap_or_else(|| panic!("no point {name} = {value}"));
        let out = inject_payload(req, point, payload);
        let body = &out[out.find("\r\n\r\n").unwrap() + 4..];
        assert!(out.contains(&format!("Content-Length: {}", body.len())));
        let v: serde_json::Value = serde_json::from_str(body).expect("still JSON");
        v["query"].as_str().unwrap().to_string()
    }

    /// #1752 (GraphQL Raider): a number written into a query is a point.
    /// It was passed by: `user(id:5)` had no point inside the query.
    #[test]
    fn a_number_in_a_graphql_query_is_a_point() {
        let req = graphql_post("query{user(id:5){name}}");
        assert_eq!(
            graphql_points(&req),
            [("id".to_string(), "5".to_string(), true)]
        );
        let pts = audit_points(&req, &ScanConfig::default());
        let id = pts
            .iter()
            .find(|p| matches!(p.kind, IpKind::GraphqlArg { .. }))
            .unwrap();
        assert_eq!(
            id.describe(),
            "value of the id GraphQL argument within the query JSON parameter"
        );
        // A number takes the number's place as it is.
        assert_eq!(query_after(&req, "id", "5", "6"), "query{user(id:6){name}}");
        assert_eq!(
            query_after(&req, "id", "5", "-1.5e3"),
            "query{user(id:-1.5e3){name}}"
        );
        // Anything else goes in as a string, so that the server can still
        // read the query: an ID takes a string.
        assert_eq!(
            query_after(&req, "id", "5", "5' or \"1\"='1"),
            "query{user(id:\"5' or \\\"1\\\"='1\"){name}}"
        );
        assert_eq!(
            query_after(&req, "id", "5", "5 "),
            "query{user(id:\"5 \"){name}}"
        );
    }

    #[test]
    fn numbers_and_strings_stand_side_by_side_in_their_order() {
        let req = graphql_post(
            "mutation{add(input:{name:\"x\",age:3,ratio:0.5},first:10,order:DESC,ok:true,after:null){id}}",
        );
        let found: Vec<(String, String, bool)> = graphql_points(&req);
        let want = [
            ("name", "x", false),
            ("age", "3", true),
            ("ratio", "0.5", true),
            ("first", "10", true),
        ];
        assert_eq!(found.len(), want.len(), "{found:?}");
        for (got, want) in found.iter().zip(want) {
            assert_eq!((got.0.as_str(), got.1.as_str(), got.2), want);
        }
        // One point is changed and the rest of the query stays as it was.
        assert_eq!(
            query_after(&req, "age", "3", "x"),
            "mutation{add(input:{name:\"x\",age:\"x\",ratio:0.5},first:10,order:DESC,ok:true,after:null){id}}"
        );
        assert_eq!(
            query_after(&req, "name", "x", "y\"z"),
            "mutation{add(input:{name:\"y\\\"z\",age:3,ratio:0.5},first:10,order:DESC,ok:true,after:null){id}}"
        );
    }

    #[test]
    fn the_items_of_a_list_are_points_of_the_argument_that_holds_it() {
        let req = graphql_post(
            "query{find(tags:[\"a\",\"b\"],ids:[1, 2],grid:[[7]],by:[{k:\"v\",n:4}]){id}}",
        );
        let found: Vec<(String, String)> = graphql_points(&req)
            .into_iter()
            .map(|(name, value, _)| (name, value))
            .collect();
        let want = [
            ("tags", "a"),
            ("tags", "b"),
            ("ids", "1"),
            ("ids", "2"),
            ("grid", "7"),
            ("k", "v"),
            ("n", "4"),
        ];
        assert_eq!(found.len(), want.len(), "{found:?}");
        for (got, want) in found.iter().zip(want) {
            assert_eq!((got.0.as_str(), got.1.as_str()), want);
        }
        assert_eq!(
            query_after(&req, "tags", "b", "c"),
            "query{find(tags:[\"a\",\"c\"],ids:[1, 2],grid:[[7]],by:[{k:\"v\",n:4}]){id}}"
        );
        assert_eq!(
            query_after(&req, "ids", "2", "'"),
            "query{find(tags:[\"a\",\"b\"],ids:[1, \"'\"],grid:[[7]],by:[{k:\"v\",n:4}]){id}}"
        );
    }

    /// #1752 (GraphQL Raider): a query that is the whole body, with
    /// `Content-Type: application/graphql`, had no point inside it.
    #[test]
    fn a_query_sent_as_the_whole_body_has_its_points() {
        let post = |ct: &str, body: &str| {
            format!(
                "POST /gql HTTP/1.1\r\nHost: h\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let doc = "query Q($n: Int = 3) { book(title: \"seed\", id: 5, tags: [\"a\"]) { title } }";
        let req = post("application/graphql; charset=utf-8", doc);
        assert_eq!(
            graphql_points(&req),
            [
                ("title".to_string(), "seed".to_string(), false),
                ("id".to_string(), "5".to_string(), true),
                ("tags".to_string(), "a".to_string(), false),
            ]
        );
        let pts = audit_points(&req, &ScanConfig::default());
        let title = pts.iter().find(|p| p.name == "title").unwrap();
        assert_eq!(
            title.describe(),
            "value of the title GraphQL argument within the request body"
        );
        // The `=` of the default value does not make a form of the body.
        assert!(
            !pts.iter().any(|p| matches!(p.kind, IpKind::Body)),
            "{pts:?}"
        );
        assert!(
            !pts.iter()
                .any(|p| matches!(p.kind, IpKind::ParamName(NameSite::Body)))
        );
        // The payload goes in, the rest of the body stays, the length follows.
        let body_after = |name: &str, payload: &str| {
            let point = pts.iter().find(|p| p.name == name).unwrap();
            let out = inject_payload(&req, point, payload);
            let body = out[out.find("\r\n\r\n").unwrap() + 4..].to_string();
            assert!(
                out.contains(&format!("Content-Length: {}", body.len())),
                "{out}"
            );
            assert!(out.contains("Content-Type: application/graphql; charset=utf-8"));
            body
        };
        assert_eq!(body_after("title", "a\"b"), doc.replace("seed", "a\\\"b"));
        assert_eq!(body_after("id", "x'"), doc.replace("id: 5", "id: \"x'\""));
        assert_eq!(body_after("id", "6"), doc.replace("id: 5", "id: 6"));
        // The whole body is a point too.
        assert!(pts.iter().any(|p| p.kind == IpKind::EntireBody));
        // Another content type, or a body that is no document: as before.
        let plain = audit_points(&post("text/plain", doc), &ScanConfig::default());
        assert!(
            !plain
                .iter()
                .any(|p| matches!(p.kind, IpKind::GraphqlArg { .. }))
        );
        let odd = post("application/graphql", "a=1&b=2");
        assert!(graphql_points(&odd).is_empty());
        assert!(
            audit_points(&odd, &ScanConfig::default())
                .iter()
                .any(|p| matches!(p.kind, IpKind::Body))
        );
        // A JSON body's `query` is found as it was.
        assert_eq!(
            graphql_points(&graphql_post("query{user(id:5){name}}")).len(),
            1
        );
    }

    /// As for the arrays of a JSON body: a list of thousands of ids is not
    /// thousands of points.
    #[test]
    fn a_long_list_gives_points_for_its_first_elements_only() {
        let ids: Vec<String> = (1..=5000).map(|n| n.to_string()).collect();
        let doc = format!("query{{find(ids:[{}], after: 7){{id}}}}", ids.join(", "));
        let found = graphql_value_args(&doc, 10);
        let values: Vec<&str> = found.iter().map(|a| a.value.as_str()).collect();
        // The first ten of the list, and the argument after it.
        assert_eq!(
            values,
            ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "7"]
        );
        assert_eq!(found[10].name, "after");
        // Commas are not needed between the elements, and are not counted.
        let spaced = "{find(tags:[\"a\" \"b\",,\"c\" \"d\"])}";
        let values: Vec<String> = graphql_value_args(spaced, 3)
            .into_iter()
            .map(|a| a.value)
            .collect();
        assert_eq!(values, ["a", "b", "c"]);
        // What is not a point counts as an element too.
        let mixed = "{find(xs:[RED, $v, null, 4, 5])}";
        let values: Vec<String> = graphql_value_args(mixed, 4)
            .into_iter()
            .map(|a| a.value)
            .collect();
        assert_eq!(values, ["4"]);
        assert!(graphql_value_args("{find(ids:[1, 2])}", 0).is_empty());
        // The scan's own setting decides, through the scan's points.
        let req = graphql_post(&doc);
        let limit = array_limit(&ScanConfig::default());
        let points = graphql_points(&req);
        assert_eq!(points.len(), limit + 1, "{limit}");
    }

    #[test]
    fn a_list_of_input_objects_stops_at_the_limit_with_all_inside_it() {
        let doc = "mutation{add(items:[{id:1,tags:[\"a\",\"b\",\"c\"]},{id:2,tags:[\"d\"]},{id:3,sub:{n:9}},{id:4}],note:\"n\"){id}}";
        let got = |limit: usize| -> Vec<(String, String)> {
            graphql_value_args(doc, limit)
                .into_iter()
                .map(|a| (a.name, a.value))
                .collect()
        };
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        // Two objects of the outer list, and two tags of each inner one.
        assert_eq!(
            got(2),
            [
                pair("id", "1"),
                pair("tags", "a"),
                pair("tags", "b"),
                pair("id", "2"),
                pair("tags", "d"),
                pair("note", "n")
            ]
        );
        // The third object is in, with the object inside it; the fourth is
        // out with its field.
        assert_eq!(
            got(3),
            [
                pair("id", "1"),
                pair("tags", "a"),
                pair("tags", "b"),
                pair("tags", "c"),
                pair("id", "2"),
                pair("tags", "d"),
                pair("id", "3"),
                pair("n", "9"),
                pair("note", "n")
            ]
        );
        assert_eq!(got(100).len(), 10);
        // A list in a list: each has its own count.
        let grid = "{g(rows:[[1,2,3],[4,5,6],[7,8,9]])}";
        let values: Vec<String> = graphql_value_args(grid, 2)
            .into_iter()
            .map(|a| a.value)
            .collect();
        assert_eq!(values, ["1", "2", "4", "5"]);
    }

    #[test]
    fn what_a_server_takes_nothing_else_for_is_not_a_point() {
        // Variables, their types and defaults, enum values, booleans, null,
        // aliases, directives' flags, comments and descriptions.
        let doc = "query Q($n: Int = 5, $s: String = \"d\") @live(rate: 2) {\n  # limit: 9\n  a: user(id: $n, role: ADMIN, on: true, off: null) @include(if: true) { f2 }\n  \"\"\"text: 3\"\"\"\n}";
        let found = graphql_value_args(doc, 10);
        let got: Vec<(&str, &str)> = found
            .iter()
            .map(|a| (a.name.as_str(), a.value.as_str()))
            .collect();
        // The one number that is an argument's value: the directive's.
        assert_eq!(got, [("rate", "2")]);
        // Not numbers: nothing is taken for one.
        for odd in [
            "{a(x: 05)}",
            "{a(x: 1.)}",
            "{a(x: -)}",
            "{a(x: 1e)}",
            "{a(x: 5px)}",
            "{a(x: 0x1F)}",
        ] {
            assert!(graphql_value_args(odd, 10).is_empty(), "{odd}");
        }
        assert!(graphql_value_args("not graphql: 5", 10).is_empty());
        // Text that ends in the middle of anything does not panic.
        let whole = "query{a(x:\"s\\u00e9\",y:[1,\"é\"],z:-2.5e+3){b}}";
        for end in 0..=whole.len() {
            if whole.is_char_boundary(end) {
                let _ = graphql_value_args(&whole[..end], 10);
            }
        }
    }

    /// Every string the older search finds is still found, at the same
    /// place and with the same value.
    #[test]
    fn the_strings_found_before_are_all_still_found() {
        for doc in [
            r#"query{book(title:"seed"){title author}}"#,
            r#"mutation { add(input: { name: "a"b", note: "x
y" }) { id } }"#,
            r#"{ a(x: "1") b(y : "2", z:"3") }"#,
            "query($t: String = \"d\") { a(x: \"\\u0041\") # c: \"no\"\n }",
            r#"{ a(x: """block""", y: "after") }"#,
        ] {
            let now = graphql_value_args(doc, 10);
            for (name, start, end, value) in graphql_string_args(doc) {
                assert!(
                    now.iter().any(|a| !a.bare
                        && a.name == name
                        && (a.start, a.end) == (start, end)
                        && a.value == value),
                    "{name} of {doc}"
                );
            }
        }
    }

    /// Some checks place a value as it is, without the point's encoding
    /// (`inject`). In a number's place that left `user(id:http://x/)`, which
    /// no server reads: seen in a scan of a loopback server.
    #[test]
    fn a_value_placed_as_it_is_in_a_numbers_place_still_leaves_a_query() {
        let req = graphql_post("query{user(id:5){name}}");
        let pts = audit_points(&req, &ScanConfig::default());
        let id = pts
            .iter()
            .find(|p| matches!(p.kind, IpKind::GraphqlArg { .. }))
            .unwrap();
        let query = |value: &str| {
            let out = inject(&req, id, value);
            let body = &out[out.find("\r\n\r\n").unwrap() + 4..];
            let v: serde_json::Value = serde_json::from_str(body).expect("still JSON");
            v["query"].as_str().unwrap().to_string()
        };
        assert_eq!(
            query("http://a.test/?5"),
            "query{user(id:\"http://a.test/?5\"){name}}"
        );
        assert_eq!(
            query("5wbfq001z'\"<"),
            "query{user(id:\"5wbfq001z'\\\"<\"){name}}"
        );
        // A value that ends in a backslash cannot take the closing quote.
        assert_eq!(query("a\\"), "query{user(id:\"a\\\\\"){name}}");
        assert_eq!(query("\"a\\\""), "query{user(id:\"\\\"a\\\\\\\"\"){name}}");
        // What is a number or a whole string already stays as it is.
        assert_eq!(query("7"), "query{user(id:7){name}}");
        assert_eq!(query("\"a b\""), "query{user(id:\"a b\"){name}}");
        // The span of the point in the request is the number.
        let span = crate::scan::audit_ranges::span_of(&req, id).expect("a span");
        assert_eq!(&req[span.0..span.1], "5");
    }

    /// The fault: a check that places its value as it is put `seed'"<`
    /// between a string's quotes, and the `"` ended the string. The server
    /// refused the document, so the check tested nothing there.
    #[test]
    fn a_value_placed_as_it_is_cannot_end_a_graphql_string() {
        let req = graphql_post("query{book(title:\"seed\",n:1){title}}");
        let pts = audit_points(&req, &ScanConfig::default());
        let title = pts
            .iter()
            .find(|p| matches!(p.kind, IpKind::GraphqlArg { bare: false, .. }))
            .unwrap();
        let query = |out: String| {
            let body = &out[out.find("\r\n\r\n").unwrap() + 4..];
            let v: serde_json::Value = serde_json::from_str(body).expect("still JSON");
            v["query"].as_str().unwrap().to_string()
        };
        // Every string of the document must still be the one argument's
        // value: the document has the same points afterwards.
        let still_one_string = |q: &str| {
            let args = graphql_value_args(q, 10);
            assert_eq!(args.len(), 2, "{q}");
            assert_eq!(
                (args[0].name.as_str(), args[1].value.as_str()),
                ("title", "1"),
                "{q}"
            );
            args[0].value.clone()
        };
        for value in [
            "seedwbfq001z'\"<",
            "a\"b\"c",
            "line\nend",
            "cr\rend",
            "tail\\",
            "\"",
            "x\\\"y",
        ] {
            let q = query(inject(&req, title, value));
            still_one_string(&q);
        }
        // The quick scan's value arrives whole.
        let q = query(inject(&req, title, "seedwbfq001z'\"<"));
        assert_eq!(q, "query{book(title:\"seedwbfq001z'\\\"<\",n:1){title}}");
        assert_eq!(still_one_string(&q), "seedwbfq001z'\"<");
        // What inject_payload escaped is not escaped a second time.
        for payload in ["a\"b", "a\\b", "a\nb", "tail\\", "plain", ""] {
            let direct = query(inject_payload(&req, title, payload));
            assert_eq!(still_one_string(&direct), payload, "{payload:?}");
            let written = query(inject_written(&req, title, payload));
            assert_eq!(written, direct);
        }
        // For a point that is not in a GraphQL document nothing changes.
        let plain = "GET /a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        let pts = audit_points(plain, &ScanConfig::default());
        let x = pts.iter().find(|p| p.name == "x").unwrap();
        assert_eq!(inject_written(plain, x, "a\"b"), inject(plain, x, "a\"b"));
    }

    #[test]
    fn a_string_that_is_escaped_already_is_kept() {
        for kept in [
            "", "plain", r#"a\"b"#, r"a\\", r"a\nb", r"\u0041", "é", r#"\\\""#,
        ] {
            assert_eq!(graphql_string_kept(kept), kept, "{kept}");
        }
        assert_eq!(graphql_string_kept("a\"b"), r#"a\"b"#);
        assert_eq!(graphql_string_kept("a\\"), r"a\\");
        assert_eq!(graphql_string_kept("a\\\\\\"), r"a\\\\");
        assert_eq!(graphql_string_kept("a\nb\r"), r"a\nb\r");
        // Doing it twice changes nothing more.
        for value in ["a\"b", "x\\", "l\n", r#"a\"b"c"#] {
            let once = graphql_string_kept(value).into_owned();
            assert_eq!(graphql_string_kept(&once), once);
        }
    }

    #[test]
    fn a_payload_in_a_numbers_place_is_a_number_or_a_string() {
        for number in ["0", "7", "-7", "1.5", "-0.25", "1e9", "2E-3", "6.02e+23"] {
            assert_eq!(graphql_written(number, true), number);
        }
        for text in [
            "", " 1", "1 ", "01", "1.", ".5", "+1", "1e", "0x10", "1;drop", "true", "ADMIN", "1\n2",
        ] {
            let written = graphql_written(text, true);
            assert!(
                written.starts_with('"') && written.ends_with('"'),
                "{text}: {written}"
            );
            assert!(!written[1..written.len() - 1].contains('\n'));
        }
        assert_eq!(graphql_written("a\"b", true), r#""a\"b""#);
        // In a string's quotes nothing is added.
        assert_eq!(graphql_written("5", false), "5");
        assert_eq!(graphql_written("a\"b", false), r#"a\"b"#);
    }

    #[test]
    fn graphql_string_args_parse() {
        let doc = r####"query Q { a(x: "1", y: 2) { b(name:"o\"k" z: "\u0041") } c(note: """block""") }"####;
        let args: Vec<_> = graphql_string_args(doc)
            .into_iter()
            .map(|(n, s, e, v)| (n, doc[s..e].to_string(), v))
            .collect();
        assert_eq!(
            args,
            [
                ("x".to_string(), "1".to_string(), "1".to_string()),
                (
                    "name".to_string(),
                    r#"o\"k"#.to_string(),
                    "o\"k".to_string()
                ),
                ("z".to_string(), r"\u0041".to_string(), "A".to_string()),
            ]
        );
        assert!(graphql_string_args(r#"not graphql: "x""#).is_empty());
        assert_eq!(graphql_string_escape("a\"b\\c\n"), r#"a\"b\\c\n"#);
        // A cut-short \u escape next to a multi-byte character does not panic.
        let _ = graphql_string_args("{a(x: \"\\u00é\")}");
    }

    #[test]
    fn nested_points_compose_through_every_parent_encoder() {
        // b64("a=1&b=2") in a cookie, an X- header, a JSON string, an XML
        // element and a multipart part; the nested `a` gets a payload and
        // the parent's value must decode back to it (burp.Ziqv.ZT).
        let v = b64("a=1&b=2");
        let json = format!("{{\"t\":\"{v}\"}}");
        let xml = format!("<r><t>{v}</t></r>");
        let mp =
            format!("--B\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n{v}\r\n--B--\r\n");
        type PlacementCase = (String, Box<dyn Fn(&str) -> String>);
        let cases: Vec<PlacementCase> = vec![
            (
                format!("GET / HTTP/1.1\r\nHost: h\r\nCookie: t={v}\r\n\r\n"),
                Box::new(|r: &str| {
                    util::url_decode(
                        r.split("Cookie: t=")
                            .nth(1)
                            .unwrap()
                            .split("\r\n")
                            .next()
                            .unwrap(),
                    )
                }),
            ),
            (
                format!("GET / HTTP/1.1\r\nHost: h\r\nX-T: {v}\r\n\r\n"),
                Box::new(|r: &str| {
                    r.split("X-T: ")
                        .nth(1)
                        .unwrap()
                        .split("\r\n")
                        .next()
                        .unwrap()
                        .to_string()
                }),
            ),
            (
                format!(
                    "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{json}"
                ),
                Box::new(|r: &str| {
                    serde_json::from_str::<serde_json::Value>(body_of(r)).unwrap()["t"]
                        .as_str()
                        .unwrap()
                        .to_string()
                }),
            ),
            (
                format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml\r\n\r\n{xml}"),
                Box::new(|r: &str| {
                    util::html_decode(
                        body_of(r)
                            .split("<t>")
                            .nth(1)
                            .unwrap()
                            .split("</t>")
                            .next()
                            .unwrap(),
                    )
                }),
            ),
            (
                format!(
                    "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n{mp}"
                ),
                Box::new(|r: &str| {
                    body_of(r)
                        .split("\r\n\r\n")
                        .nth(1)
                        .unwrap()
                        .split("\r\n")
                        .next()
                        .unwrap()
                        .to_string()
                }),
            ),
        ];
        for (req, value_of) in cases {
            let pts = insertion_points(&req);
            let a = pts
                .iter()
                .find(|p| p.name == "a" && p.parent.is_some())
                .unwrap_or_else(|| panic!("no nested a in {req}"));
            let r = inject_payload(&req, a, "x'&<y>");
            let sent = value_of(&r);
            let decoded = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(&sent)
                    .unwrap(),
            )
            .unwrap();
            let got = decoded
                .split('&')
                .next()
                .unwrap()
                .strip_prefix("a=")
                .unwrap();
            assert_eq!(util::url_decode(got), "x'&<y>", "{req}");
            assert!(decoded.ends_with("&b=2"), "{decoded}");
        }
    }

    #[test]
    fn nested_json_in_a_form_value_and_quoting() {
        let body = format!("q={}&n=7", encode_url_param("{\"k\":\"v\",\"m\":3}"));
        let req = format!(
            "POST /s HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let pts = insertion_points(&req);
        let k = pts.iter().find(|p| p.name == "k").expect("nested k");
        assert!(k.parent.is_some() && matches!(k.kind, IpKind::Json(_)));
        assert_eq!(
            k.describe(),
            "value of the k JSON parameter within the q parameter"
        );
        // The unquoted number becomes a quoted string, as Zuq.Zm rewrites it.
        let m = pts.iter().find(|p| p.name == "m").unwrap();
        let r = inject_payload(&req, m, "1'");
        let q = body_of(&r)
            .split('&')
            .next()
            .unwrap()
            .strip_prefix("q=")
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&util::url_decode(q)).unwrap();
        assert_eq!((v["k"].as_str(), v["m"].as_str()), (Some("v"), Some("1'")));
        assert!(body_of(&r).ends_with("&n=7"));
    }

    #[test]
    fn xml_body_parameters_attributes_and_standalone_tags() {
        let body = "<?xml version=\"1.0\"?><r id=\"7\" xmlns:a=\"urn:x\"><name>bob &amp; co</name><e></e><b/><c x='1' /></r>";
        let req = format!(
            "POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let pts = insertion_points(&req);
        let got: Vec<(PointType, &str, &str)> = pts
            .iter()
            .take(7)
            .map(|p| (p.kind.point_type(), p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (PointType::EntireBody, "", body),
                // xmlns:a is on the skip-all list (xmlns.*).
                (PointType::XmlAttr, "id", "7"),
                (PointType::XmlParam, "name", "bob & co"),
                (PointType::XmlParam, "e", ""),
                (PointType::XmlAttr, "x", "1"),
                // Standalone tags come after the nested pass (Zuq.Za).
                (PointType::XmlParam, "b", ""),
                (PointType::XmlParam, "c", ""),
            ]
        );
        // Element text is XML-escaped (burp.Zbk2), attributes too (Zgk9).
        let r = inject_payload(&req, &pts[2], "<s>&\"");
        assert!(body_of(&r).contains("<name>&lt;s>&amp;\"</name>"), "{r}");
        let r = inject_payload(&req, &pts[1], "\"'<");
        assert!(body_of(&r).contains("id=\"&quot;&apos;&lt;\""), "{r}");
        // The empty element gets its value between the tags.
        assert!(body_of(&inject_payload(&req, &pts[3], "z")).contains("<e>z</e>"));
        // Standalone tags: `<b/>` and `<c x='1' />` open up.
        assert!(body_of(&inject_payload(&req, &pts[5], "P")).contains("<b>P</b><c"));
        assert!(body_of(&inject_payload(&req, &pts[6], "P")).contains("<c x='1'>P</c></r>"));
    }

    #[test]
    fn standalone_tag_spec_example() {
        let body = "<a><b/></a>";
        let req = format!(
            "POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let tag = insertion_points(&req)
            .into_iter()
            .find(|p| matches!(p.kind, IpKind::XmlTag { .. }))
            .unwrap();
        assert_eq!((tag.name.as_str(), tag.value.as_str()), ("b", ""));
        assert_eq!(
            body_of(&inject(&req, &tag, "PAYLOAD")),
            "<a><b>PAYLOAD</b></a>"
        );
        assert_eq!(tag.describe(), "value of the b XML parameter");
    }

    #[test]
    fn parameter_name_points() {
        let names = |req: &str| -> Vec<IpKind> {
            insertion_points(req)
                .into_iter()
                .filter(|p| matches!(p.kind, IpKind::ParamName(_)))
                .map(|p| p.kind)
                .collect()
        };
        // GET: the URL name only; `1=1` is added and its name replaced.
        let get = "GET /s?q=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(names(get), vec![IpKind::ParamName(NameSite::Url)]);
        let p = insertion_points(get)
            .into_iter()
            .find(|p| p.kind == IpKind::ParamName(NameSite::Url))
            .unwrap();
        assert_eq!((p.name.as_str(), p.value.as_str()), ("", "1"));
        assert!(inject_payload(get, &p, "a b=").starts_with("GET /s?q=1&a%20b%3D=1 HTTP/1.1\r\n"));
        assert!(inject(&get.replace("?q=1", ""), &p, "z").starts_with("GET /s?z=1 HTTP/1.1\r\n"));
        assert_eq!(
            p.describe(),
            "name of an arbitrarily supplied URL parameter"
        );
        // POST form: the body name first, then the URL name.
        let form = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1";
        assert_eq!(
            names(form),
            vec![
                IpKind::ParamName(NameSite::Body),
                IpKind::ParamName(NameSite::Url)
            ]
        );
        let p = insertion_points(form)
            .into_iter()
            .find(|p| p.kind == IpKind::ParamName(NameSite::Body))
            .unwrap();
        let r = inject_payload(form, &p, "x'");
        assert_eq!(body_of(&r), "a=1&x'=1");
        assert!(r.contains("Content-Length: 8\r\n"));
        assert_eq!(
            p.describe(),
            "name of an arbitrarily supplied body parameter"
        );
        // POST multipart: a part named by the payload, `"` escaped (burp.Zr87).
        let mp = "--B\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhi\r\n--B--\r\n";
        let req = format!(
            "POST /u HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{mp}",
            mp.len()
        );
        assert_eq!(
            names(&req),
            vec![
                IpKind::ParamName(NameSite::Multipart),
                IpKind::ParamName(NameSite::Url)
            ]
        );
        let p = insertion_points(&req)
            .into_iter()
            .find(|p| p.kind == IpKind::ParamName(NameSite::Multipart))
            .unwrap();
        let r = inject_payload(&req, &p, "a\"b");
        assert!(
            body_of(&r).ends_with(
                "hi\r\n--B\r\nContent-Disposition: form-data; name=\"a\\\"b\"\r\n\r\n1\r\n--B--\r\n"
            ),
            "{r}"
        );
        // A .php path also gets `/1` path info (typed as a URL parameter name).
        let php = "GET /app/index.PHP?x=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(
            names(php),
            vec![
                IpKind::ParamName(NameSite::Url),
                IpKind::ParamName(NameSite::PhpPathInfo)
            ]
        );
        let p = insertion_points(php)
            .into_iter()
            .find(|p| p.kind == IpKind::ParamName(NameSite::PhpPathInfo))
            .unwrap();
        assert!(
            inject_payload(php, &p, "../x")
                .starts_with("GET /app/index.PHP/..%2Fx?x=1 HTTP/1.1\r\n")
        );
    }

    #[test]
    fn vetoes_follow_zwez() {
        let inner = b64("a=1&b=2");
        let req = format!("GET /p?data={inner} HTTP/1.1\r\nHost: h\r\nCookie: _ga={inner}\r\n\r\n");
        let all = insertion_points(&req);
        // The skip-listed cookie takes its nested points with it (Zb9c).
        assert!(
            all.iter()
                .all(|p| p.chain().iter().all(|q| q.name != "_ga"))
        );
        assert!(all.iter().any(|p| p.kind == IpKind::Base64 { url: false }));
        // Nested points off: no Base64 / nested points.
        let mut cfg = ScanConfig::default();
        cfg.disabled_insertion
            .insert(crate::scan_config::NESTED_KEY.into());
        assert!(audit_points(&req, &cfg).iter().all(|p| p.parent.is_none()));
        // URL parameters off: the parameter and everything nested in it go
        // (Zgai checks the parent), the nested toggle notwithstanding.
        let mut cfg = ScanConfig::default();
        cfg.disabled_insertion.insert("url".into());
        let pts = audit_points(&req, &cfg);
        assert!(
            pts.iter()
                .all(|p| p.kind != IpKind::Query && p.parent.is_none()),
            "{:?}",
            summary(&pts)
        );
        // The new types have their own switches.
        let mut cfg = ScanConfig::default();
        cfg.disabled_insertion.insert("param_name".into());
        assert!(
            !audit_points(&req, &cfg)
                .iter()
                .any(|p| matches!(p.kind, IpKind::ParamName(_)))
        );
        // A configuration saved before D-11 (no new keys) has them on.
        let old = ScanConfig {
            disabled_insertion: ["header".to_string()].into_iter().collect(),
            ..Default::default()
        };
        let pts = audit_points(&req, &old);
        assert!(
            pts.iter().any(|p| matches!(p.kind, IpKind::ParamName(_)))
                && pts.iter().any(|p| p.parent.is_some())
        );
    }

    #[test]
    fn wording_follows_zsg0() {
        let pt = |kind: IpKind, name: &str| InsertionPoint::new(kind, name, "v");
        assert_eq!(
            pt(IpKind::Query, "q").describe(),
            "value of the q request parameter"
        );
        assert_eq!(
            pt(IpKind::Query, "q").describe_short(true),
            "<b>q</b> parameter"
        );
        assert_eq!(
            pt(IpKind::Cookie, "sid").describe(),
            "value of the sid cookie"
        );
        assert_eq!(
            pt(IpKind::Header, "User-Agent").describe_short(false),
            "User-Agent HTTP header"
        );
        assert_eq!(
            pt(IpKind::Json(vec!["k".into()]), "k").describe(),
            "value of the k JSON parameter"
        );
        assert_eq!(
            pt(IpKind::XmlAttr { start: 0, end: 0 }, "id").describe(),
            "value of the id XML attribute"
        );
        assert_eq!(
            pt(IpKind::EntireBody, "").describe(),
            "value of the request body"
        );
        assert_eq!(
            pt(IpKind::EntireBody, "").describe_short(false),
            "request body"
        );
        assert_eq!(
            pt(IpKind::ParamName(NameSite::Multipart), "").describe(),
            "name of an arbitrarily supplied body parameter"
        );
        assert_eq!(
            pt(IpKind::PathFolder(0), "URL path folder 1").describe(),
            "value of the URL path folder 1"
        );
        assert_eq!(
            pt(IpKind::PathFilename(1), "URL path filename").describe(),
            "value of the URL path filename"
        );
        // Two levels: " within the " (or " of the " after a Base64 level).
        let parent = pt(IpKind::Cookie, "c");
        let child = InsertionPoint::nested(&parent, IpKind::Query, "a", "1");
        assert_eq!(
            child.describe(),
            "value of the a request parameter within the c cookie"
        );
        let b = InsertionPoint::nested(&parent, IpKind::Base64 { url: true }, "c", "x");
        assert_eq!(
            b.describe_short(false),
            "Base64Url-decoded value of the c cookie"
        );
    }

    #[test]
    fn hostile_xml_and_nesting_never_panic() {
        for body in [
            "<",
            "<a",
            "<a b=\"",
            "<a b='x' c",
            "</",
            "<!--",
            "<![CDATA[x",
            "<a/><b / ><é x=\"é\"/>",
            "<a>é</a",
            "<>",
            "< / >",
        ] {
            let req = format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml\r\n\r\n{body}");
            for p in insertion_points(&req) {
                let _ = inject_payload(&req, &p, "<x>");
            }
        }
        // Base64 of Base64 of ...: the walk ends and stays bounded.
        let mut v = "a=1&b=2".to_string();
        for _ in 0..12 {
            v = b64(&v);
        }
        let req = format!("GET /?d={v} HTTP/1.1\r\nHost: h\r\n\r\n");
        let pts = insertion_points(&req);
        assert!(
            pts.len() <= MAX_INSERTION_POINTS
                && pts.iter().filter(|p| p.parent.is_some()).count() >= 12
        );
        for p in &pts {
            let _ = inject_payload(&req, p, "'");
        }
    }

    /// Burp 2026.11's create_insertion_points_for_all_array_elements: off,
    /// the first five elements of an array get points; on, all of them,
    /// and a payload lands in a late element.
    #[test]
    fn all_array_elements_gives_points_past_the_fifth() {
        let req = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"a\":[1,2,3,4,5,6,7,8]}";
        let json = |c: &ScanConfig| {
            audit_points(req, c)
                .into_iter()
                .filter(|p| matches!(p.kind, IpKind::Json(_)))
                .collect::<Vec<_>>()
        };
        let mut c = ScanConfig::default();
        assert_eq!(json(&c).len(), 5);
        c.all_array_elements = true;
        let pts = json(&c);
        assert_eq!(pts.len(), 8);
        let r = inject_payload(req, &pts[7], "x'");
        assert_eq!(body_of(&r), "{\"a\":[1,2,3,4,5,6,7,\"x'\"]}");
    }

    #[test]
    fn json_points_keep_request_order_and_injection_keeps_the_body() {
        let body = "{ \"z\": \"a\",\n  \"b\": [1, true, null, \"s\"], \"m\": {\"y\": 2.5, \"x\": \"\\u00e9\"} }";
        let req =
            format!("POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{body}");
        let pts: Vec<InsertionPoint> = insertion_points(&req)
            .into_iter()
            .filter(|p| matches!(p.kind, IpKind::Json(_)))
            .collect();
        let got: Vec<(&str, &str)> = pts
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("z", "a"),
                ("0", "1"),
                ("1", "true"),
                ("3", "s"),
                ("y", "2.5"),
                ("x", "\u{e9}")
            ]
        );
        // Only the value changes: spacing, key order and the other values
        // are sent as they were (a byte splice, not a re-serialisation).
        let r = inject_payload(&req, &pts[0], "q\"/\u{e9}");
        assert_eq!(body_of(&r), body.replacen("\"a\"", "\"q\\\"\\/\u{e9}\"", 1));
        // A number becomes a quoted string (burp.Zuq.Zm).
        let r = inject_payload(&req, &pts[4], "x'");
        assert!(body_of(&r).contains("{\"y\": \"x'\", \"x\""), "{r}");
        let v: serde_json::Value = serde_json::from_str(body_of(&r)).unwrap();
        assert_eq!(v["m"]["y"], "x'");
        // burp.Zgh2: `"` `/` `\` escaped, controls named; a character
        // outside ASCII as it is (#1837).
        assert_eq!(
            json_escape("a\"/\\\n\u{1}\u{e9}"),
            "a\\\"\\/\\\\\\n\\u0001\u{e9}"
        );
    }

    #[test]
    fn a_huge_body_stops_the_builder_at_the_cap() {
        let items: String = (0..20_000)
            .map(|i| format!("<i a=\"{i}\">{}</i>", b64("a=1&b=2")))
            .collect();
        let body = format!("<r>{items}</r>");
        let req = format!("POST /soap HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml\r\n\r\n{body}");
        let t0 = std::time::Instant::now();
        let pts = insertion_points(&req);
        assert_eq!(pts.len(), MAX_INSERTION_POINTS);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            t0.elapsed()
        );
    }

    /// #968: an extension's payload bytes reach the request unaltered where
    /// the point sends them as they are, and percent-encoded byte by byte
    /// where it encodes; bytes that are not UTF-8 are not replaced.
    #[test]
    fn extension_payload_bytes_are_placed_without_a_utf8_round_trip() {
        let req = "POST /a/file.php?q=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"k\":\"v\"}";
        let points = insertion_points(req);
        let find = |pred: &dyn Fn(&IpKind) -> bool| {
            points
                .iter()
                .find(|p| p.parent.is_none() && pred(&p.kind))
                .expect("point")
        };
        let payload: &[u8] = &[b'x', 0xa0, 0xff, b'"', b'&'];
        let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);

        // A path segment percent-encodes like the text path, so `/`, `?`
        // and spaces cannot leave the segment.
        let file = find(&|k| matches!(k, IpKind::PathFilename(_)));
        let out = inject_payload_bytes(req, file, payload);
        assert!(
            contains(&out, b"/a/x%A0%FF\"%26?q=1 "),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
        let out = inject_payload_bytes(req, file, b"../x?y z\xe9");
        assert!(
            contains(&out, b"/a/..%2Fx%3Fy%20z%E9?q=1 "),
            "{:?}",
            String::from_utf8_lossy(&out)
        );

        let query = find(&|k| matches!(k, IpKind::Query));
        let out = inject_payload_bytes(req, query, &[b'x', 0xa0, 0xc3, 0xa9, b'&']);
        assert!(
            contains(&out, b"q=x%A0%C3%A9%26 "),
            "{:?}",
            String::from_utf8_lossy(&out)
        );

        let json = find(&|k| matches!(k, IpKind::Json(_)));
        let out = inject_payload_bytes(req, json, payload);
        assert!(
            contains(&out, b"x\xa0\xff\\\"&"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );

        // With a binary payload, Content-Length still matches the body.
        for p in points.iter() {
            let out = inject_payload_bytes(req, p, &[0xa0, 0xff, b'z']);
            let split = out
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or_else(|| panic!("{}: no end of headers", p.name));
            let head = String::from_utf8_lossy(&out[..split]).to_ascii_lowercase();
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or_else(|| panic!("{}: no Content-Length", p.name));
            assert_eq!(cl, out.len() - split - 4, "{}", p.name);
        }
        // An ASCII payload builds the same request as the text path, also
        // with every delimiter a point encoder or inject() treats specially.
        for ascii in ["ab<c", "a b&c;d,e/f?g%41h#\"<>'=\\\t\r\n"] {
            for p in points.iter() {
                assert_eq!(
                    String::from_utf8_lossy(&inject_payload_bytes(req, p, ascii.as_bytes())),
                    inject_payload(req, p, ascii),
                    "{}: {ascii:?}",
                    p.name
                );
            }
        }
    }

    /// #968 review: cookie and header points escape a byte payload as the
    /// text path does, and a request that holds the marker still gets the
    /// payload bytes exactly.
    #[test]
    fn extension_payload_bytes_keep_cookie_header_and_marker_rules() {
        let req = "GET /p?wpPayloadMarker7Q3xK9=1 HTTP/1.1\r\nHost: h\r\nCookie: s=1; t=2\r\nX-A: b\r\n\r\n";
        let points = insertion_points(req);
        let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        let show = |out: &[u8]| String::from_utf8_lossy(out).into_owned();

        let cookie = points
            .iter()
            .find(|p| matches!(p.kind, IpKind::Cookie) && p.name == "s")
            .expect("cookie point");
        let out = inject_payload_bytes(req, cookie, b"a;b,c\xe9");
        assert!(contains(&out, b"s=a%3Bb%2Cc%E9; t=2"), "{}", show(&out));

        let header = points
            .iter()
            .find(|p| matches!(p.kind, IpKind::Header))
            .expect("header point");
        let out = inject_payload_bytes(req, header, b"a b%c\r\n\xe9");
        let mut want = format!("{}: a b%c%0D%0A", header.name).into_bytes();
        want.push(0xe9);
        assert!(contains(&out, &want), "{}", show(&out));

        let query = points
            .iter()
            .find(|p| matches!(p.kind, IpKind::Query))
            .expect("query point");
        let out = inject_payload_bytes(req, query, &[0xff, 0xfe]);
        assert!(
            contains(&out, b"?wpPayloadMarker7Q3xK9=%FF%FE "),
            "{}",
            show(&out)
        );
    }

    /// Burp 2026.7.1's insertionPointCount for each request shape of the
    /// montoya-scanner golden (count.* lines), Host header only otherwise.
    #[test]
    fn burp_point_count_matches_the_golden() {
        let cases: &[(&str, &str, usize)] = &[
            ("root", "GET / HTTP/1.1\r\nHost: h\r\n\r\n", 2),
            ("file", "GET /page HTTP/1.1\r\nHost: h\r\n\r\n", 3),
            ("dirs", "GET /d1/d2/page HTTP/1.1\r\nHost: h\r\n\r\n", 5),
            ("dirslash", "GET /d1/d2/ HTTP/1.1\r\nHost: h\r\n\r\n", 4),
            ("q1", "GET /page?p=1 HTTP/1.1\r\nHost: h\r\n\r\n", 6),
            ("q2", "GET /page?p=1&q=2 HTTP/1.1\r\nHost: h\r\n\r\n", 9),
            (
                "cookie",
                "GET /page HTTP/1.1\r\nHost: h\r\nCookie: c=3\r\n\r\n",
                6,
            ),
            (
                "cookie2",
                "GET /page HTTP/1.1\r\nHost: h\r\nCookie: c=3; d=4\r\n\r\n",
                9,
            ),
            (
                "ua",
                "GET /page HTTP/1.1\r\nHost: h\r\nUser-Agent: corpus\r\n\r\n",
                4,
            ),
            (
                "referer",
                "GET /page HTTP/1.1\r\nHost: h\r\nReferer: http://h/\r\n\r\n",
                3,
            ),
            (
                "origin",
                "GET /page HTTP/1.1\r\nHost: h\r\nOrigin: http://h\r\n\r\n",
                3,
            ),
            (
                "form",
                "POST /page HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=1",
                8,
            ),
            (
                "form2",
                "POST /page HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nx=1&y=2",
                12,
            ),
            (
                "json",
                "POST /page HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"k\":\"v\"}",
                5,
            ),
            (
                "xml",
                "POST /page HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\nContent-Length: 12\r\n\r\n<a>text</a>\n",
                5,
            ),
            (
                "plain",
                "POST /page HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
                8,
            ),
            ("ext", "GET /d1/page.php?p=1 HTTP/1.1\r\nHost: h\r\n\r\n", 8),
            (
                "active",
                "GET /scan?a=1&b=two HTTP/1.1\r\nHost: h\r\nCookie: c=3\r\n\r\n",
                12,
            ),
            (
                "nested",
                "GET /d1/d2/file?z=1 HTTP/1.1\r\nHost: h\r\n\r\n",
                8,
            ),
        ];
        let config = ScanConfig::default();
        let got: Vec<(&str, usize)> = cases
            .iter()
            .map(|(n, r, _)| (*n, burp_point_count(r, &config)))
            .collect();
        let want: Vec<(&str, usize)> = cases.iter().map(|(n, _, c)| (*n, *c)).collect();
        assert_eq!(got, want);
    }
}
