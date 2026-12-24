//! Burp's response-variation engine, ported from build 52685.
//!
//! Burp's differential checks (LDAP injection, boolean SQL injection, ...)
//! decide "these two kinds of request get different responses" with this
//! machinery, not with a length threshold:
//!
//! * `fingerprint` = burp.Zx33: each response is reduced to integer
//!   attributes (burp.Zb6a). String attributes are java.util.zip.CRC32 over
//!   the low byte of each char (CRC32.update(int) keeps the low 8 bits), as
//!   in burp.Zsgf.ZB.
//! * `Side` = burp.Zr2x: attribute values seeded from one sample; a sample
//!   of the same side removes attributes that changed (ZO), a sample of the
//!   other side removes attributes that are equal (Ze).
//! * `Comparator` = burp.Zsnr: two sides; distinguishable while either side
//!   keeps an attribute (ZK). CREDIT_CARD_COUNT, SOCIAL_SECURITY_NUMBER_COUNT,
//!   EMAIL_ADDRESS_COUNT and JSON_NODE_COUNT are excluded (Zsnr.Zk) and are
//!   not computed here.
//! * `differential` = burp.Zmaq: n rounds (4/6/10 for minimise false
//!   negatives / normal / minimise false positives, Zmaq.ZA; NORMAL is
//!   Burp's default scan_accuracy), alternating which side gets the next
//!   sample, failing as soon as the sides become indistinguishable.
//!
//! The six navigation-model attributes (POTENTIAL_ACTION_COUNT,
//! POTENTIAL_ACTION_TAG_NAMES, ANCHOR_LABELS, INPUT_SUBMIT_LABELS,
//! INPUT_IMAGE_LABELS, NON_HIDDEN_FORM_INPUT_TYPES) come from Burp's
//! browser navigation model (burp.Zxpm implementations over Zb6n); they are
//! approximated from anchors, forms and inputs here.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Attr {
    StatusCode,
    EtagHeader,
    LastModifiedHeader,
    ContentType,
    ContentTypeCharset,
    ContentLength,
    CookieNames,
    TagNames,
    TagIds,
    DivIds,
    BodyContent,
    VisibleText,
    WordCount,
    VisibleWordCount,
    Comments,
    InitialContent,
    CanonicalLink,
    PageTitle,
    FirstHeaderTag,
    HeaderTags,
    AnchorLabels,
    InputSubmitLabels,
    ButtonSubmitLabels,
    CssClasses,
    LineCount,
    LimitedBodyContent,
    PotentialActionCount,
    PotentialActionTagNames,
    InputImageLabels,
    ContentLocation,
    Location,
    NonHiddenFormInputTypes,
    ColonCount,
    HeadersNames,
}

pub type Fingerprint = BTreeMap<Attr, i32>;

/// burp.Zsgf: CRC32 fed with the low byte of each char.
#[derive(Default)]
struct Crc(flate2::Crc);

impl Crc {
    fn str(&mut self, s: &str) {
        let b: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
        self.0.update(&b);
    }
    fn byte(&mut self, b: u8) {
        self.0.update(&[b]);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    fn value(&self) -> i32 {
        self.0.sum() as i32
    }
}

fn crc_of(s: &str) -> i32 {
    let mut c = Crc::default();
    c.bytes(s.as_bytes());
    c.value()
}

/// Java's `byte <= 32` on a signed byte: control/space and every byte >= 0x80.
fn java_space(b: u8) -> bool {
    (b as i8) <= 32
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Start(String, Vec<(String, String)>),
    End(String),
    Comment(String),
    Text(String),
    SelfClose(String, Vec<(String, String)>),
}

impl Tok {
    /// burp.Zbpq.ZGU token type codes.
    fn code(&self) -> u8 {
        match self {
            Tok::Start(..) => 0,
            Tok::End(_) => 1,
            Tok::Comment(_) => 2,
            Tok::Text(_) => 3,
            Tok::SelfClose(..) => 4,
        }
    }
    fn name(&self) -> &str {
        match self {
            Tok::Start(n, _) | Tok::End(n) | Tok::SelfClose(n, _) => n,
            _ => "",
        }
    }
    fn attr(&self, key: &str) -> Option<&str> {
        match self {
            Tok::Start(_, a) | Tok::SelfClose(_, a) => {
                a.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
            }
            _ => None,
        }
    }
    fn is_open(&self, name: &str) -> bool {
        matches!(self, Tok::Start(n, _) if n == name)
    }
    fn is_close(&self, name: &str) -> bool {
        matches!(self, Tok::End(n) if n == name)
    }
    fn is_start_or_self(&self) -> bool {
        matches!(self, Tok::Start(..) | Tok::SelfClose(..))
    }
}

fn parse_attrs(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let ks = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if ks == i {
            break;
        }
        let key = s[ks..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                val = s[vs..i].to_string();
                i += 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                val = s[vs..i].to_string();
            }
        }
        out.push((key, val));
    }
    out
}

/// HTML void elements, as Burp's tokenizer lists them (burp.Zws9).
const VOID_ELEMENTS: [&str; 14] = [
    "hr", "img", "embed", "meta", "br", "area", "base", "input", "col", "source", "link", "track",
    "wbr", "param",
];

/// A small HTML tokenizer producing Burp's five token kinds. Script and
/// style bodies are one raw text token.
fn tokenize(html: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = html.len();
    while i < n {
        let Some(lt) = html[i..].find('<').map(|x| x + i) else {
            out.push(Tok::Text(html[i..].to_string()));
            break;
        };
        if lt > i {
            out.push(Tok::Text(html[i..lt].to_string()));
        }
        let rest = &html[lt..];
        if let Some(body) = rest.strip_prefix("<!--") {
            let end = body.find("-->").unwrap_or(body.len());
            out.push(Tok::Comment(body[..end].to_string()));
            i = (lt + end + 7).min(n);
            continue;
        }
        let Some(gt) = rest.find('>') else {
            out.push(Tok::Text(rest.to_string()));
            break;
        };
        let inner = &rest[1..gt];
        i = lt + gt + 1;
        if inner.starts_with('!') || inner.starts_with('?') {
            continue;
        }
        if let Some(name) = inner.strip_prefix('/') {
            out.push(Tok::End(name.trim().to_ascii_lowercase()));
            continue;
        }
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let name = inner[..name_end].to_ascii_lowercase();
        if name.is_empty() {
            out.push(Tok::Text(rest[..gt + 1].to_string()));
            continue;
        }
        let attrs = parse_attrs(&inner[name_end..]);
        // A void element's opening tag is self-closing with or without the
        // slash (burp.Zws9, burp.Zh1g); its end tag stays an end tag.
        if inner.trim_end().ends_with('/') || VOID_ELEMENTS.contains(&name.as_str()) {
            out.push(Tok::SelfClose(name, attrs));
        } else {
            let raw = name == "script" || name == "style";
            out.push(Tok::Start(name.clone(), attrs));
            if raw {
                let close = format!("</{name}");
                let end = webprobe_support::util::find_ci(&html[i..], &close).map_or(n, |x| x + i);
                if end > i {
                    out.push(Tok::Text(html[i..end].to_string()));
                }
                i = end;
            }
        }
    }
    out
}

const HEADER_TAGS: [&str; 6] = ["h1", "h2", "h3", "h4", "h5", "h6"];

fn is_header_open(t: &Tok) -> bool {
    matches!(t, Tok::Start(n, _) if HEADER_TAGS.contains(&n.as_str()))
}
fn is_header_close(t: &Tok) -> bool {
    matches!(t, Tok::End(n) if HEADER_TAGS.contains(&n.as_str()))
}

/// Montoya's `AttributeType` names, in the API's order, with the attribute
/// of Burp's engine each one reads (Burp maps one onto the other, burp.Zb6a,
/// and its `ResponseVariationsAnalyzer` (burp.Zm7a) compares these integers).
pub const MONTOYA_ATTRIBUTES: [(&str, Attr); 33] = [
    ("STATUS_CODE", Attr::StatusCode),
    ("ETAG_HEADER", Attr::EtagHeader),
    ("LAST_MODIFIED_HEADER", Attr::LastModifiedHeader),
    ("CONTENT_TYPE", Attr::ContentType),
    ("CONTENT_LENGTH", Attr::ContentLength),
    ("COOKIE_NAMES", Attr::CookieNames),
    ("TAG_NAMES", Attr::TagNames),
    ("TAG_IDS", Attr::TagIds),
    ("DIV_IDS", Attr::DivIds),
    ("BODY_CONTENT", Attr::BodyContent),
    ("VISIBLE_TEXT", Attr::VisibleText),
    ("WORD_COUNT", Attr::WordCount),
    ("VISIBLE_WORD_COUNT", Attr::VisibleWordCount),
    ("COMMENTS", Attr::Comments),
    ("INITIAL_CONTENT", Attr::InitialContent),
    ("CANONICAL_LINK", Attr::CanonicalLink),
    ("PAGE_TITLE", Attr::PageTitle),
    ("FIRST_HEADER_TAG", Attr::FirstHeaderTag),
    ("HEADER_TAGS", Attr::HeaderTags),
    ("ANCHOR_LABELS", Attr::AnchorLabels),
    ("INPUT_SUBMIT_LABELS", Attr::InputSubmitLabels),
    ("BUTTON_SUBMIT_LABELS", Attr::ButtonSubmitLabels),
    ("CSS_CLASSES", Attr::CssClasses),
    ("LINE_COUNT", Attr::LineCount),
    ("LIMITED_BODY_CONTENT", Attr::LimitedBodyContent),
    ("OUTBOUND_EDGE_COUNT", Attr::PotentialActionCount),
    ("OUTBOUND_EDGE_TAG_NAMES", Attr::PotentialActionTagNames),
    ("INPUT_IMAGE_LABELS", Attr::InputImageLabels),
    ("CONTENT_LOCATION", Attr::ContentLocation),
    ("LOCATION", Attr::Location),
    ("NON_HIDDEN_FORM_INPUT_TYPES", Attr::NonHiddenFormInputTypes),
    ("COLON_COUNT", Attr::ColonCount),
    ("HEADER_NAMES", Attr::HeadersNames),
];

/// A response's attributes under Montoya's names, every type present: one
/// the engine does not record for this response (no ETag header, no cookies)
/// is 0 (WebProbe's choice; Burp's value for an absent attribute was not
/// measured).
pub fn montoya_attributes(resp: &[u8]) -> Vec<(&'static str, i32)> {
    let fp = fingerprint(resp);
    MONTOYA_ATTRIBUTES
        .iter()
        .map(|(name, attr)| (*name, fp.get(attr).copied().unwrap_or(0)))
        .collect()
}

/// The ten attributes Burp's ANOMALY ranking compares (burp.Zbrx.Zq), in
/// its order.
pub const RANK_ATTRIBUTES: [Attr; 10] = [
    Attr::StatusCode,
    Attr::ContentLength,
    Attr::BodyContent,
    Attr::VisibleText,
    Attr::WordCount,
    Attr::VisibleWordCount,
    Attr::LineCount,
    Attr::TagNames,
    Attr::HeadersNames,
    Attr::ColonCount,
];

/// Montoya `rankingUtils().rank` with `RankingAlgorithm.ANOMALY`, ported
/// from Burp (burp.Zbrx, burp.Zs00, burp.Zcr8, burp.Zuy3, burp.Z_f). One
/// rank per entry, in the order given; an entry without a response is -1.
///
/// For each of the ten [`RANK_ATTRIBUTES`], every response's value is
/// counted; each attribute's weight starts at 1.0 and is multiplied by 0.9
/// each time a value is seen for the first time. Only attributes with more
/// than one distinct value take part. A response's rank is
/// round(10000 * sum(weight / number of responses with its value)): rare
/// values score high, and an attribute where every value is new (no
/// pattern) counts for little. Identical responses all rank 0.
pub fn anomaly_ranks(responses: &[Option<&[u8]>]) -> Vec<i32> {
    let values: Vec<Option<[i32; 10]>> = responses
        .iter()
        .map(|r| {
            r.map(|raw| {
                let fp = fingerprint(raw);
                RANK_ATTRIBUTES.map(|a| fp.get(&a).copied().unwrap_or(0))
            })
        })
        .collect();
    let mut counts: [BTreeMap<i32, usize>; 10] = Default::default();
    let mut weight = [1.0f64; 10];
    for v in values.iter().flatten() {
        for (i, value) in v.iter().enumerate() {
            let n = counts[i].entry(*value).or_insert(0);
            *n += 1;
            if *n == 1 {
                weight[i] *= 0.9;
            }
        }
    }
    values
        .iter()
        .map(|v| match v {
            None => -1,
            Some(v) => {
                let mut sum = 0.0f64;
                for (i, value) in v.iter().enumerate() {
                    if counts[i].len() > 1 {
                        sum += weight[i] / counts[i][value] as f64;
                    }
                }
                // Java Math.round: floor(x + 0.5).
                (sum * 10000.0 + 0.5).floor() as i32
            }
        })
        .collect()
}

/// Montoya `HttpResponse.keywordCounts` as Burp counts (burp.Ziwz over
/// burp.Zpbf): each keyword's low bytes (Java chars cut to 8 bits, burp
/// net.portswigger.Zhs.Zq) searched in the whole response, ASCII case
/// ignored, each search resuming at the end of the last match, so matches do
/// not overlap. An empty keyword counts every position, length + 1, as
/// measured on real Burp 2026.11.2 (docs/parity/2026-11-22-real-burp).
/// Case folding beyond ASCII was not measured and is not done.
pub fn keyword_counts(resp: &[u8], keywords: &[String]) -> Vec<usize> {
    keywords
        .iter()
        .map(|k| {
            let needle: Vec<u8> = k.chars().map(|c| c as u32 as u8).collect();
            count_ignore_ascii_case(resp, &needle)
        })
        .collect()
}

fn count_ignore_ascii_case(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return hay.len() + 1;
    }
    let (mut n, mut i) = (0, 0);
    while i + needle.len() <= hay.len() {
        if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

/// burp.Zx33: the response attributes Burp compares.
pub fn fingerprint(resp: &[u8]) -> Fingerprint {
    let mut fp = Fingerprint::new();
    let p = webprobe_support::util::parse_http(resp);
    let body = &resp[p.head_len.min(resp.len())..];

    // status (ZY)
    fp.insert(
        Attr::StatusCode,
        p.status.trim().parse::<i32>().unwrap_or(0),
    );

    // headers (Ze): first value of each tracked header, CRC32 of the trimmed value
    let first = |name: &str| {
        p.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
    };
    for (name, attr) in [
        ("Location", Attr::Location),
        ("Content-Location", Attr::ContentLocation),
        ("ETag", Attr::EtagHeader),
        ("Last-Modified", Attr::LastModifiedHeader),
    ] {
        if let Some(v) = first(name) {
            fp.insert(attr, crc_of(&v));
        }
    }
    // Content-Length header, else the body length (Zhat)
    let cl = first("Content-Length")
        .map(|v| v.parse::<i32>().unwrap_or(0))
        .unwrap_or(body.len() as i32);
    fp.insert(Attr::ContentLength, cl);
    // Set-Cookie names, sorted and unique (Zhhh); only when there are any
    let cookies: BTreeSet<String> = p
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        .filter_map(|(_, v)| v.split_once('=').map(|(n, _)| n.trim_start().to_string()))
        .collect();
    if !cookies.is_empty() {
        let mut c = Crc::default();
        cookies.iter().for_each(|n| c.str(n));
        fp.insert(Attr::CookieNames, c.value());
    }
    // header names in order (Zb8s)
    let mut hn = Crc::default();
    p.headers.iter().for_each(|(k, _)| hn.str(k));
    fp.insert(Attr::HeadersNames, hn.value());
    // content type and charset (ZS)
    if let Some(ct) = first("Content-Type") {
        let mut parts = ct.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        fp.insert(Attr::ContentType, crc_of(&media));
        if let Some(cs) = parts.find_map(|x| {
            x.trim()
                .strip_prefix("charset=")
                .map(|v| v.trim_matches('"').to_ascii_lowercase())
        }) {
            fp.insert(Attr::ContentTypeCharset, crc_of(&cs));
        }
    }
    if let Some(link) = first("Link")
        && (link.to_ascii_lowercase().contains("rel=\"canonical\"")
            || link.to_ascii_lowercase().contains("rel=canonical"))
        && let Some(u) = link
            .split('>')
            .next()
            .and_then(|x| x.trim().strip_prefix('<'))
    {
        fp.insert(Attr::CanonicalLink, crc_of(u));
    }

    // raw-body attributes (ZJ)
    let mut bc = Crc::default();
    bc.bytes(body);
    fp.insert(Attr::BodyContent, bc.value());
    let mut lc = Crc::default();
    if body.len() < 2048 {
        lc.bytes(body);
    } else {
        lc.bytes(&body[..1024]);
        lc.bytes(&body[body.len() - 1024..]);
    }
    fp.insert(Attr::LimitedBodyContent, lc.value());
    let mut ic = Crc::default();
    ic.bytes(
        &body[..body
            .iter()
            .position(|b| java_space(*b))
            .unwrap_or(body.len())],
    );
    fp.insert(Attr::InitialContent, ic.value());
    let mut lines = body.iter().filter(|b| **b == b'\n').count() as i32;
    if body.last().is_some_and(|b| *b != b'\n') {
        lines += 1;
    }
    fp.insert(Attr::LineCount, lines);
    let mut words = 0i32;
    let mut in_word = false;
    for b in body {
        if java_space(*b) {
            if in_word {
                words += 1;
                in_word = false;
            }
        } else {
            in_word = true;
        }
    }
    if in_word {
        words += 1;
    }
    fp.insert(Attr::WordCount, words);
    // colons over the whole message (Z_ / Zxqy)
    fp.insert(
        Attr::ColonCount,
        resp.iter().filter(|b| **b == b':').count() as i32,
    );

    // HTML attributes (Zr), only for real markup (Zx33.ZU)
    let html: String = body.iter().map(|b| *b as char).collect();
    let toks = tokenize(&html);
    let markup = !(toks.is_empty() || toks.len() == 1 && matches!(toks[0], Tok::Text(_)));
    if markup {
        html_attributes(&toks, &mut fp);
    }
    fp
}

fn html_attributes(toks: &[Tok], fp: &mut Fingerprint) {
    let (mut tag_names, mut tag_ids, mut div_ids, mut comments) = (
        Crc::default(),
        Crc::default(),
        Crc::default(),
        Crc::default(),
    );
    let mut classes = BTreeSet::new();
    let (mut title, mut first_h, mut headers, mut vis, mut buttons) = (
        Crc::default(),
        Crc::default(),
        Crc::default(),
        Crc::default(),
        Crc::default(),
    );
    let (mut in_title, mut title_done, mut in_fh, mut fh_done, mut in_h) =
        (false, false, false, false, false);
    let (mut skip_title, mut skip_script, mut vis_words) = (false, false, 0i32);
    let (mut in_form, mut in_button) = (false, false);
    let mut canonical: Option<String> = None;
    // navigation-model approximations (see module docs)
    let (
        mut actions,
        mut action_tags,
        mut anchor_labels,
        mut input_submit,
        mut input_image,
        mut input_types,
    ) = (
        0i32,
        Crc::default(),
        Crc::default(),
        Crc::default(),
        Crc::default(),
        Crc::default(),
    );
    let (mut in_anchor, mut first_anchor_label) = (false, true);

    for t in toks {
        // TAG_NAMES (Zcux): start/end/self-closing tags, name + type code
        if matches!(t, Tok::Start(..) | Tok::End(_) | Tok::SelfClose(..)) {
            tag_names.str(t.name());
            tag_names.byte(t.code());
        }
        if t.is_start_or_self() {
            if let Some(id) = t.attr("id") {
                tag_ids.str(id);
                if t.name() == "div" {
                    div_ids.str(id);
                }
            }
            if let Some(c) = t.attr("class") {
                classes.insert(c.to_string());
            }
            if canonical.is_none()
                && t.name() == "link"
                && matches!(t, Tok::SelfClose(..))
                && t.attr("rel") == Some("canonical")
            {
                canonical = t.attr("href").map(str::to_string);
            }
            match t.name() {
                "a" if t.attr("href").is_some() => {
                    actions += 1;
                    action_tags.str("a");
                }
                "form" => {
                    actions += 1;
                    action_tags.str("form");
                }
                "input" => {
                    let ty = t.attr("type").unwrap_or("text").to_ascii_lowercase();
                    if ty == "submit" {
                        input_submit.str(t.attr("value").unwrap_or(""));
                    }
                    if ty == "image" {
                        let label = t
                            .attr("alt")
                            .filter(|a| !a.trim().is_empty())
                            .or(t.attr("src"))
                            .unwrap_or("");
                        input_image.str(label);
                    }
                    if ty != "hidden" {
                        input_types.str(&ty);
                    }
                }
                _ => {}
            }
        }
        if t.is_open("a") {
            in_anchor = true;
        } else if t.is_close("a") {
            in_anchor = false;
        }
        if let Tok::Comment(c) = t {
            comments.str(c);
        }
        // PAGE_TITLE (Zfhr): text inside the first <title>
        if !title_done {
            if in_title {
                if t.is_close("title") {
                    in_title = false;
                    title_done = true;
                } else if let Tok::Text(x) = t {
                    title.str(x);
                }
            } else if t.is_open("title") {
                in_title = true;
            }
        }
        // FIRST_HEADER_TAG (Zijw) and HEADER_TAGS (Zpov)
        if !fh_done {
            if in_fh {
                if is_header_close(t) {
                    in_fh = false;
                    fh_done = true;
                } else if let Tok::Text(x) = t {
                    first_h.str(x);
                }
            } else if is_header_open(t) {
                in_fh = true;
            }
        }
        if in_h {
            if is_header_close(t) {
                in_h = false;
            } else if let Tok::Text(x) = t {
                headers.str(x);
            }
        } else if is_header_open(t) {
            in_h = true;
        }
        // BUTTON_SUBMIT_LABELS (Zbih): <button type=submit> text inside a form
        if in_form {
            if t.is_close("form") {
                in_form = false;
            } else if in_button {
                if t.is_close("button") {
                    in_button = false;
                } else if let Tok::Text(x) = t {
                    buttons.str(x);
                }
            } else if t.is_open("button") && t.attr("type") == Some("submit") {
                in_button = true;
            }
        } else if t.is_open("form") {
            in_form = true;
        }
        // VISIBLE_TEXT / VISIBLE_WORD_COUNT (Zeso): text outside title/script
        if skip_title {
            if t.is_close("title") {
                skip_title = false;
            }
        } else if skip_script {
            if t.is_close("script") {
                skip_script = false;
            }
        } else if let Tok::Text(x) = t {
            let chars: Vec<char> = x.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if !chars[i].is_whitespace() {
                    vis.byte(chars[i] as u32 as u8);
                    i += 1;
                } else {
                    vis.byte(32);
                    while i < chars.len() && chars[i].is_whitespace() {
                        i += 1;
                    }
                }
            }
            let mut j = 0;
            while j < chars.len() {
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() {
                    vis_words += 1;
                }
                while j < chars.len() && !chars[j].is_whitespace() {
                    j += 1;
                }
            }
            if in_anchor {
                if !first_anchor_label {
                    anchor_labels.str(" ");
                }
                anchor_labels.str(x);
                first_anchor_label = false;
            }
        } else if t.is_open("title") {
            skip_title = true;
        } else if t.is_open("script") {
            skip_script = true;
        }
    }
    let mut css = Crc::default();
    classes.iter().for_each(|c| css.str(c));
    for (attr, crc) in [
        (Attr::TagNames, tag_names),
        (Attr::TagIds, tag_ids),
        (Attr::DivIds, div_ids),
        (Attr::Comments, comments),
        (Attr::CssClasses, css),
        (Attr::PageTitle, title),
        (Attr::FirstHeaderTag, first_h),
        (Attr::HeaderTags, headers),
        (Attr::VisibleText, vis),
        (Attr::ButtonSubmitLabels, buttons),
        (Attr::PotentialActionTagNames, action_tags),
        (Attr::AnchorLabels, anchor_labels),
        (Attr::InputSubmitLabels, input_submit),
        (Attr::InputImageLabels, input_image),
        (Attr::NonHiddenFormInputTypes, input_types),
    ] {
        fp.insert(attr, crc.value());
    }
    fp.insert(Attr::VisibleWordCount, vis_words);
    fp.insert(Attr::PotentialActionCount, actions);
    if let Some(c) = canonical {
        let mut x = Crc::default();
        x.str(&c);
        fp.insert(Attr::CanonicalLink, x.value());
    }
}

const ALL: [Attr; 34] = [
    Attr::StatusCode,
    Attr::EtagHeader,
    Attr::LastModifiedHeader,
    Attr::ContentType,
    Attr::ContentTypeCharset,
    Attr::ContentLength,
    Attr::CookieNames,
    Attr::TagNames,
    Attr::TagIds,
    Attr::DivIds,
    Attr::BodyContent,
    Attr::VisibleText,
    Attr::WordCount,
    Attr::VisibleWordCount,
    Attr::Comments,
    Attr::InitialContent,
    Attr::CanonicalLink,
    Attr::PageTitle,
    Attr::FirstHeaderTag,
    Attr::HeaderTags,
    Attr::AnchorLabels,
    Attr::InputSubmitLabels,
    Attr::ButtonSubmitLabels,
    Attr::CssClasses,
    Attr::LineCount,
    Attr::LimitedBodyContent,
    Attr::PotentialActionCount,
    Attr::PotentialActionTagNames,
    Attr::InputImageLabels,
    Attr::ContentLocation,
    Attr::Location,
    Attr::NonHiddenFormInputTypes,
    Attr::ColonCount,
    Attr::HeadersNames,
];

/// burp.Zeua.Za: an attribute that was never set reads as 0.
fn get(fp: &Fingerprint, a: Attr) -> i32 {
    fp.get(&a).copied().unwrap_or(0)
}

/// burp.Zr2x.
#[derive(Clone, Debug)]
struct Side(BTreeMap<Attr, i32>);

impl Side {
    fn seed(fp: &Fingerprint) -> Self {
        Side(ALL.iter().map(|a| (*a, get(fp, *a))).collect())
    }
    /// ZO: same-side sample; drop attributes that changed.
    fn own(&mut self, fp: &Fingerprint) {
        self.0.retain(|a, v| *v == get(fp, *a));
    }
    /// Ze: other-side sample; drop attributes that are equal.
    fn other(&mut self, fp: &Fingerprint) {
        self.0.retain(|a, v| *v != get(fp, *a));
    }
}

/// burp.Zsnr.
#[derive(Clone, Debug)]
pub struct Comparator {
    a: Side,
    b: Side,
}

impl Comparator {
    pub fn new(a: &Fingerprint, b: &Fingerprint) -> Self {
        let mut c = Comparator {
            a: Side::seed(a),
            b: Side::seed(b),
        };
        c.add_a(a);
        c.add_b(b);
        c
    }
    /// Zsnr.Zz
    pub fn add_a(&mut self, fp: &Fingerprint) {
        self.a.own(fp);
        self.b.other(fp);
    }
    /// Zsnr.ZE
    pub fn add_b(&mut self, fp: &Fingerprint) {
        self.b.own(fp);
        self.a.other(fp);
    }
    /// Zsnr.ZK
    pub fn distinguishable(&self) -> bool {
        !self.a.0.is_empty() || !self.b.0.is_empty()
    }
    /// The attributes that still separate the two sides (Zsnr.Ze report).
    pub fn attributes(&self) -> Vec<Attr> {
        let mut v: Vec<Attr> = self.a.0.keys().chain(self.b.0.keys()).copied().collect();
        v.sort();
        v.dedup();
        v
    }
}

/// burp.Zgnf / Zmaq.ZA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accuracy {
    MinimizeFalseNegatives,
    Normal,
    MinimizeFalsePositives,
}

impl Accuracy {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Accuracy::MinimizeFalseNegatives,
            2 => Accuracy::MinimizeFalsePositives,
            _ => Accuracy::Normal,
        }
    }
    pub fn rounds(self) -> usize {
        match self {
            Accuracy::MinimizeFalseNegatives => 4,
            Accuracy::Normal => 6,
            Accuracy::MinimizeFalsePositives => 10,
        }
    }
    /// Control/attack pairs a time-based payload must pass (51467 `Zwj_.ZO`).
    /// Not the same table as [`Accuracy::rounds`].
    pub fn timing_repeats(self) -> usize {
        match self {
            Accuracy::MinimizeFalseNegatives => 2,
            Accuracy::Normal => 3,
            Accuracy::MinimizeFalsePositives => 6,
        }
    }
}

/// burp.Zmaq.Zq/ZP: the differential driver. `positive` and `negative`
/// each send the next payload of their kind (callers vary payloads per
/// call, as Burp does) and return the raw response. With a baseline, the
/// baseline seeds the positive side. Returns the distinguishing attributes
/// when the sides stayed distinguishable for every round.
pub fn differential(
    baseline: Option<&[u8]>,
    accuracy: Accuracy,
    mut positive: impl FnMut() -> Option<Vec<u8>>,
    mut negative: impl FnMut() -> Option<Vec<u8>>,
) -> Option<Vec<Attr>> {
    let mut cmp: Option<Comparator> = None;
    let mut flip = false;
    for _ in 0..accuracy.rounds() {
        let ok = match cmp.as_mut() {
            None => {
                let first = match baseline {
                    Some(b) => fingerprint(b),
                    None => fingerprint(&positive()?),
                };
                let mut c = Comparator::new(&first, &fingerprint(&negative()?));
                let ok = c.distinguishable()
                    && (baseline.is_none() || {
                        c.add_a(&fingerprint(&positive()?));
                        c.distinguishable()
                    });
                cmp = Some(c);
                ok
            }
            Some(c) => {
                let mut step = |pos: bool, c: &mut Comparator| -> Option<bool> {
                    if pos {
                        c.add_a(&fingerprint(&positive()?));
                    } else {
                        c.add_b(&fingerprint(&negative()?));
                    }
                    Some(c.distinguishable())
                };
                // Zmaq: Zu ? (ZV && Zn) : (Zn && ZV); ZV = positive, Zn = negative
                let (x, y) = if flip { (true, false) } else { (false, true) };
                step(x, c)? && step(y, c)?
            }
        };
        if !ok {
            return None;
        }
        flip = !flip;
    }
    cmp.map(|c| c.attributes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn montoya_attributes_name_every_type_once_from_the_engine() {
        let r = resp(
            200,
            "<html><head><title>Hi</title></head><body><h1>x</h1></body></html>",
        );
        let got = montoya_attributes(&r);
        assert_eq!(got.len(), 33);
        let names: std::collections::BTreeSet<&str> = got.iter().map(|(n, _)| *n).collect();
        assert_eq!(names.len(), 33, "no name twice");
        let fp = fingerprint(&r);
        for (name, attr) in MONTOYA_ATTRIBUTES {
            let v = got.iter().find(|(n, _)| *n == name).unwrap().1;
            assert_eq!(v, fp.get(&attr).copied().unwrap_or(0), "{name}");
        }
        let status = got.iter().find(|(n, _)| *n == "STATUS_CODE").unwrap().1;
        assert_eq!(status, 200);
        // No ETag header: recorded as 0.
        assert_eq!(got.iter().find(|(n, _)| *n == "ETAG_HEADER").unwrap().1, 0);
    }

    #[test]
    fn many_style_elements_are_read_once() {
        let page = "<STYLE>a</Style>".repeat(200_000);
        let started = std::time::Instant::now();
        let tokens = tokenize(&page);
        assert_eq!(tokens.len(), 600_000);
        assert!(matches!(&tokens[1], Tok::Text(t) if t == "a"));
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn anomaly_ranks_follow_burps_formula() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Home</title><body>hello</body></html>".as_slice();
        let odd = b"HTTP/1.1 500 Error\r\nContent-Type: application/json\r\nSet-Cookie: e=1\r\n\r\n{\"error\":\"boom\"}".as_slice();
        // One response, or identical ones: nothing varies, rank 0.
        assert_eq!(anomaly_ranks(&[Some(ok)]), vec![0]);
        assert_eq!(anomaly_ranks(&[Some(ok), Some(ok)]), vec![0, 0]);
        let r = anomaly_ranks(&[Some(ok), Some(ok), None, Some(odd), Some(ok)]);
        assert_eq!(r[2], -1, "no response");
        assert!(r[0] == r[1] && r[1] == r[4]);
        // By hand: every varying attribute has two values (weight 0.81);
        // the odd one is alone (0.81 / 1), the others share (0.81 / 3).
        let fo = fingerprint(odd);
        let fk = fingerprint(ok);
        let varying = RANK_ATTRIBUTES
            .iter()
            .filter(|a| fo.get(a).copied().unwrap_or(0) != fk.get(a).copied().unwrap_or(0))
            .count() as f64;
        assert_eq!(r[3], (varying * 0.81 * 10000.0 + 0.5).floor() as i32);
        assert_eq!(r[0], (varying * 0.27 * 10000.0 + 0.5).floor() as i32);
    }

    #[test]
    fn keyword_counts_follow_burps_search() {
        let r = b"HTTP/1.1 200 OK\r\nX-Flag: on\r\n\r\ntoken TOKEN Token aaaaa";
        let k = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Case ignored, as measured on real Burp.
        assert_eq!(keyword_counts(r, &k(&["token"])), vec![3]);
        assert_eq!(keyword_counts(r, &k(&["x-flag", "absent"])), vec![1, 0]);
        // Non-overlapping: "aa" in "aaaaa" is 2, not 4.
        assert_eq!(keyword_counts(r, &k(&["aa"])), vec![2]);
        // Empty keyword: length + 1.
        assert_eq!(keyword_counts(r, &k(&[""])), vec![r.len() + 1]);
        // Chars are cut to their low byte, as Burp does.
        assert_eq!(keyword_counts(b"\xe9t\xe9", &k(&["\u{e9}t"])), vec![1]);
    }

    #[test]
    fn crc_matches_java_char_semantics() {
        // java.util.zip.CRC32 over "abc" = 0x352441c2
        let mut c = Crc::default();
        c.str("abc");
        assert_eq!(c.value() as u32, 0x352441c2);
        // a char above 0xFF contributes only its low byte (CRC32.update(int))
        let mut d = Crc::default();
        d.str("\u{0161}");
        let mut e = Crc::default();
        e.byte(0x61);
        assert_eq!(d.value(), e.value());
        assert!(java_space(b' ') && java_space(0xC3) && !java_space(b'a'));
    }

    #[test]
    fn fingerprint_reads_burp_attributes() {
        let r = resp(
            200,
            "<html><head><title>Hi there</title></head><body><h1>Top</h1><div id=\"d\" class=\"x\">one two</div><!--c--><form><button type=\"submit\">Go</button></form></body></html>",
        );
        let fp = fingerprint(&r);
        assert_eq!(fp[&Attr::StatusCode], 200);
        assert_eq!(
            fp[&Attr::ContentLength] as usize,
            r.len() - r.windows(4).position(|w| w == b"\r\n\r\n").unwrap() - 4
        );
        assert_eq!(
            fp[&Attr::VisibleWordCount],
            4,
            "Top one two Go (title excluded)"
        );
        assert_ne!(fp[&Attr::PageTitle], 0);
        assert_ne!(fp[&Attr::ButtonSubmitLabels], 0);
        // plain text: no HTML attributes at all
        let t = fingerprint(&resp(200, "just words"));
        assert!(!t.contains_key(&Attr::TagNames));
        assert_eq!(t[&Attr::WordCount], 2);
        assert_eq!(t[&Attr::LineCount], 1);
    }

    #[test]
    fn comparator_follows_zr2x_rules() {
        let a = fingerprint(&resp(200, "<p>found 3 entries</p>"));
        let b = fingerprint(&resp(200, "<p>no entries</p>"));
        let mut c = Comparator::new(&a, &b);
        assert!(c.distinguishable());
        // same pages on both sides: nothing distinguishes them
        let mut same = Comparator::new(&a, &a);
        assert!(!same.distinguishable());
        same.add_b(&b);
        assert!(!same.distinguishable());
        // a second, different positive sample removes attributes that changed
        c.add_a(&fingerprint(&resp(200, "<p>found 4 entries</p>")));
        assert!(
            c.distinguishable(),
            "word count still separates 3 words from 2"
        );
        assert!(c.attributes().contains(&Attr::WordCount));
        assert!(
            !c.a.0.contains_key(&Attr::BodyContent),
            "body varied within the positive side"
        );
        // ...but the negative side's body is still constant and unlike every positive sample
        assert!(c.b.0.contains_key(&Attr::BodyContent));
    }

    #[test]
    fn differential_needs_consistent_separation() {
        let t = || Some(resp(200, "<ul><li>alice</li><li>bob</li></ul>"));
        let f = || Some(resp(200, "<p>none</p>"));
        let attrs = differential(Some(&t().unwrap()), Accuracy::Normal, t, f)
            .expect("true/false differ consistently");
        assert!(attrs.contains(&Attr::TagNames));
        // random noise on one side: no stable distinguishing attribute
        let mut n = 0;
        let noisy = move || {
            n += 1;
            Some(resp(200, &format!("<p>{}</p>", "x ".repeat(n))))
        };
        assert!(differential(None, Accuracy::Normal, noisy, noisy).is_none());
        // a request failure aborts
        assert!(differential(None, Accuracy::Normal, || None, f).is_none());
    }
}
