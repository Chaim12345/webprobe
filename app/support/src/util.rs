// Utilities: codecs, HTTP parsing, PNG writing. No external crates.

/// The time now in milliseconds since the Unix epoch.
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- Base64 ----------
/// Standard base64 with padding (the `base64` crate).
pub fn b64_encode(data: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, data)
}

/// [`b64_encode`] onto the end of `out`.
pub fn b64_encode_onto(out: &mut String, data: &[u8]) {
    base64::Engine::encode_string(&base64::engine::general_purpose::STANDARD, data, out);
}

/// Lenient standard base64, for text a user pastes or a server sends:
/// whitespace and `=` are ignored wherever they are, padding is optional
/// and a dangling final character is dropped. Any other character outside
/// the alphabet is an error.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let mut cleaned: String = s
        .chars()
        .filter(|c| *c != '=' && !c.is_whitespace())
        .collect();
    if let Some(bad) = cleaned
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '+' || *c == '/'))
    {
        return Err(format!("not a base64 character: {bad}"));
    }
    // One character alone carries six bits: not a byte.
    if cleaned.len() % 4 == 1 {
        cleaned.pop();
    }
    base64::Engine::decode(&LENIENT, cleaned).map_err(|e| e.to_string())
}

// ---------- Hex ----------
pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err("hex string has an odd number of digits".into());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("bad hex at {i}"))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("bad hex at {}", i + 1))?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

// ---------- URL ----------

/// Intruder > Payload processing > Encode > URL-encode key characters, as
/// Burp does it (#894, Burp Suite Professional 2026.7.3, 2026-12-09): only
/// `# % & + : ; = ? @` become lowercase `%xx`, a space becomes `+`, and
/// everything else, non-ASCII included, stays as it is. It is the same rule
/// as the legacy extension API's `urlEncode` (#1193).
pub fn url_encode_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            ' ' => out.push('+'),
            '#' | '%' | '&' | '+' | ':' | ';' | '=' | '?' | '@' => {
                out.push_str(&format!("%{:02x}", ch as u32));
            }
            _ => out.push(ch),
        }
    }
    out
}

pub fn url_decode(s: &str) -> String {
    String::from_utf8_lossy(&url_decode_bytes(s.as_bytes())).into_owned()
}

/// [`url_decode`] of bytes, to the bytes they stand for.
pub fn url_decode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Work on bytes: slicing the &str at i+1..i+3 panicked when a
        // multi-byte character followed the '%' (found by the fuzz test).
        if bytes[i] == b'%'
            && i + 3 <= bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hex(bytes[i + 1]) << 4 | hex(bytes[i + 2]));
            i += 3;
        } else if bytes[i] == b'%' {
            out.push(b'%');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// The longest text between `<` and `>` of a safe tag: the longest name plus
/// room for a slash and a space ("strong /", "/strong"), derived from
/// [`SAFE_TAGS`] so adding a longer tag widens the search window for its '>'
/// with it (#979, #981).
const MAX_TAG_INNER: usize = {
    let mut max = 0;
    let mut k = 0;
    while k < SAFE_TAGS.len() {
        if SAFE_TAGS[k].len() > max {
            max = SAFE_TAGS[k].len();
        }
        k += 1;
    }
    max + 2
};

/// The longest entity name kept between `&` and `;`: HTML's longest named
/// entity, CounterClockwiseContourIntegral, has 31 letters (#981).
const MAX_ENTITY: usize = 32;

/// Tags an extension's issue text may keep, with no attributes.
const SAFE_TAGS: &[&str] = &[
    "p", "b", "i", "u", "em", "strong", "br", "ul", "ol", "li", "code", "pre", "h1", "h2", "h3",
    "h4",
];

/// Make HTML from outside (an extension's issue detail) safe to render: the
/// plain formatting tags in [`SAFE_TAGS`], written without attributes, stay;
/// every other `<` and `>` is encoded, so script, event handlers, links and
/// frames show as text. A `&` that starts a complete entity is kept, others
/// are encoded.
pub fn sanitize_issue_html(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 8);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'<' => {
                // A safe tag is at most MAX_TAG_INNER bytes between the
                // brackets, so look only that far for the '>': an unbounded
                // search made a run of unmatched '<' quadratic (#979). A longer
                // '<...>' could never be a safe tag, so the result is the same.
                let end = b[i + 1..b.len().min(i + 2 + MAX_TAG_INNER)]
                    .iter()
                    .position(|&c| c == b'>')
                    .map(|e| i + 1 + e);
                let tag = end.and_then(|e| {
                    // Space before the closing bracket or the self-closing slash
                    // ("<br />", "<p >") is harmless and common (#981).
                    let inner = s[i + 1..e].trim_end();
                    let (closing, name) = match inner.strip_prefix('/') {
                        Some(n) => (true, n.trim_end()),
                        None => (false, inner.strip_suffix('/').map_or(inner, str::trim_end)),
                    };
                    let lower = name.to_ascii_lowercase();
                    (SAFE_TAGS.contains(&lower.as_str())
                        && name.chars().all(|c| c.is_ascii_alphanumeric()))
                    .then(|| {
                        if closing {
                            format!("</{lower}>")
                        } else {
                            format!("<{lower}>")
                        }
                    })
                });
                match (tag, end) {
                    (Some(t), Some(e)) => {
                        out.push_str(&t);
                        i = e + 1;
                        continue;
                    }
                    _ => out.push_str("&lt;"),
                }
            }
            b'>' => out.push_str("&gt;"),
            b'"' => out.push_str("&quot;"),
            b'\'' => out.push_str("&#39;"),
            b'&' => {
                // An entity is at most MAX_ENTITY bytes before its ';' (#979:
                // the search is bounded, not a scan of the rest of the input).
                let rest = &s[i + 1..];
                let ent = rest.as_bytes()[..rest.len().min(MAX_ENTITY + 1)]
                    .iter()
                    .position(|&c| c == b';')
                    .filter(|&e| {
                        e > 0
                            && e <= MAX_ENTITY
                            && rest[..e]
                                .chars()
                                .enumerate()
                                .all(|(k, c)| c.is_ascii_alphanumeric() || (k == 0 && c == '#'))
                    });
                match ent {
                    Some(e) => {
                        out.push_str(&s[i..i + e + 2]);
                        i += e + 2;
                        continue;
                    }
                    None => out.push_str("&amp;"),
                }
            }
            _ => {
                let c = s[i..].chars().next().unwrap_or(' ');
                out.push(c);
                i += c.len_utf8();
                continue;
            }
        }
        i += 1;
    }
    out
}

// ---------- HTML entities ----------
pub fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) > 127 => out.push_str(&format!("&#{:04};", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn html_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            // The longest name is `thetasym`; a number may have leading zeros.
            && let Some(end) = bytes[i..].iter().take(34).position(|&b| b == b';')
        {
            let entity = &s[i + 1..i + end];
            let decoded = if let Some(num) = entity.strip_prefix('#') {
                let (digits, radix) =
                    if num.len() > 1 && (num.starts_with('x') || num.starts_with('X')) {
                        (&num[1..], 16u32)
                    } else {
                        (num, 10u32)
                    };
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
            } else {
                match entity {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" => Some("'".to_string()),
                    name => crate::html_entities::named(name).map(String::from),
                }
            };
            if let Some(d) = decoded {
                out.push_str(&d);
                i += end + 1;
                continue;
            }
        }
        let c = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

// ---------- HTTP parsing ----------
#[derive(Clone, Debug, Default)]
pub struct HttpParts {
    pub first: String,
    pub method: String,
    pub path: String,
    pub status: String,
    pub headers: Vec<(String, String)>,
    pub head_len: usize,
}

/// Calls of [`parse_http`] in this process, counted in debug builds only
/// (#1695): tests use it to show how often one exchange is parsed. Release
/// builds have no counter.
#[cfg(debug_assertions)]
pub static PARSE_HTTP_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn parse_http(raw: &[u8]) -> HttpParts {
    #[cfg(debug_assertions)]
    PARSE_HTTP_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut p = HttpParts::default();
    let head_end = find_sub(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or_else(|| find_sub(raw, b"\n\n").map(|i| i + 2).unwrap_or(raw.len()));
    p.head_len = head_end.min(raw.len());
    let head = String::from_utf8_lossy(&raw[..p.head_len]);
    let mut lines = head.lines();
    if let Some(first) = lines.next() {
        p.first = first.trim().to_string();
        let mut it = p.first.split_whitespace();
        let t1 = it.next().unwrap_or("");
        let t2 = it.next().unwrap_or("");
        if t1.starts_with("HTTP/") {
            p.status = t2.to_string();
            p.method = "RESPONSE".into();
        } else {
            p.method = t1.to_string();
            p.path = t2.to_string();
            p.status = String::new();
        }
    }
    let mut last_header: Option<usize> = None;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        // Obsolete line folding (RFC 9112 §5.2): a continuation line belongs to
        // the previous header, separated by a single space.
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last_header {
                let extra = line.trim();
                p.headers[i].1.push(' ');
                p.headers[i].1.push_str(extra);
            }
            continue;
        }
        if let Some(colon) = line.find(':') {
            p.headers.push((
                line[..colon].trim().to_string(),
                line[colon + 1..].trim().to_string(),
            ));
            last_header = Some(p.headers.len() - 1);
        }
    }
    p
}

/// Whether `s` is an absolute URL (`scheme://...`): the `://` must come
/// before any query or fragment, so `/go?next=https://x/y` stays relative.
pub fn is_absolute_url(s: &str) -> bool {
    let head = s.split(['?', '#']).next().unwrap_or(s);
    !head.starts_with('/') && head.contains("://")
}

/// The path and query of a request target: an absolute URL without its scheme
/// and authority, anything else as it is.
pub fn target_path(target: &str) -> std::borrow::Cow<'_, str> {
    let Some((_, rest)) = target.split_once("://").filter(|_| is_absolute_url(target)) else {
        return target.into();
    };
    match rest.find(['/', '?', '#']) {
        Some(i) if rest[i..].starts_with('/') => rest[i..].into(),
        Some(i) => format!("/{}", &rest[i..]).into(),
        None => "/".into(),
    }
}

pub fn get_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

pub fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    // SIMD substring search: this runs over every message.
    memchr::memmem::find(hay, needle)
}

/// Where `needle` starts in `hay`, whatever the case of its ASCII letters.
/// For a search repeated along a text: lower-casing the rest of it each time
/// reads the whole rest, however near the match is.
pub fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let needle = needle.as_bytes();
    hay.as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The next place of something at or after a position, for a loop that only
/// moves forward: the last answer is kept while it still holds, so a text
/// without the thing looked for is read once and not once per question.
pub struct NextAt<F> {
    find: F,
    last: Option<(usize, Option<usize>)>,
}

impl<F: Fn(usize) -> Option<usize>> NextAt<F> {
    /// `find` gives the first place at or after the position it is handed.
    pub fn new(find: F) -> NextAt<F> {
        NextAt { find, last: None }
    }

    pub fn at(&mut self, from: usize) -> Option<usize> {
        match self.last {
            Some((asked, found)) if from >= asked && found.is_none_or(|f| f >= from) => found,
            _ => {
                let found = (self.find)(from);
                self.last = Some((from, found));
                found
            }
        }
    }
}

/// Byte offset just past the CRLFCRLF (or LFLF) that ends the message head.
pub fn find_head_end(raw: &[u8]) -> Option<usize> {
    find_sub(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| find_sub(raw, b"\n\n").map(|i| i + 2))
}

/// The head of a message as its own bytes: what is not changed on purpose
/// goes out as it came in, bytes that are not UTF-8 and bare line feeds
/// included.
pub struct RawHead<'a> {
    first: &'a [u8],
    /// Each header with its line end and the folded lines that continue it.
    pub fields: Vec<&'a [u8]>,
    blank: &'a [u8],
    body: &'a [u8],
    /// The line end of the first line, for lines that are added.
    pub eol: &'static [u8],
}

impl<'a> RawHead<'a> {
    pub fn of(raw: &'a [u8]) -> Self {
        let (head, body) = raw.split_at(find_head_end(raw).unwrap_or(raw.len()));
        let blank = if head.ends_with(b"\n\r\n") {
            2
        } else {
            usize::from(head.ends_with(b"\n\n"))
        };
        let (lines, blank) = head.split_at(head.len() - blank);
        let first_end = lines
            .iter()
            .position(|b| *b == b'\n')
            .map_or(lines.len(), |i| i + 1);
        let (first, lines) = lines.split_at(first_end);
        let mut fields = Vec::new();
        let (mut start, mut end) = (0, 0);
        for line in lines.split_inclusive(|b| *b == b'\n') {
            if end > start && !line.starts_with(b" ") && !line.starts_with(b"\t") {
                fields.push(&lines[start..end]);
                start = end;
            }
            end += line.len();
        }
        if end > start {
            fields.push(&lines[start..end]);
        }
        let bare = first.ends_with(b"\n") && !first.ends_with(b"\r\n");
        RawHead {
            first,
            fields,
            blank,
            body,
            eol: if bare { b"\n" } else { b"\r\n" },
        }
    }

    /// The message with `fields` in place of its headers. Lines and the head
    /// are ended where the message did not end them.
    pub fn with_fields<F: AsRef<[u8]>>(&self, fields: impl IntoIterator<Item = F>) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.first.len()
                + self.fields.iter().map(|f| f.len()).sum::<usize>()
                + 64
                + self.body.len(),
        );
        let mut line = |bytes: &[u8]| {
            out.extend_from_slice(bytes);
            if !bytes.ends_with(b"\n") {
                out.extend_from_slice(self.eol);
            }
        };
        line(self.first);
        for field in fields {
            line(field.as_ref());
        }
        line(self.blank);
        out.extend_from_slice(self.body);
        out
    }
}

/// Whether a header line of [`RawHead`] has this name.
pub fn field_is(field: &[u8], name: &str) -> bool {
    field
        .split_at_checked(name.len())
        .is_some_and(|(n, rest)| n.eq_ignore_ascii_case(name.as_bytes()) && rest.starts_with(b":"))
}

/// Replace or add an arbitrary request header. The other lines keep their
/// bytes.
pub fn patch_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let head = RawHead::of(raw);
    let added = format!("{name}: {value}");
    let kept = head.fields.iter().copied().filter(|f| !field_is(f, name));
    head.with_fields(kept.chain([added.as_bytes()]))
}

/// Whether a request path belongs to the site map branch `branch`: a
/// folder (ending in `/`, or the root) holds everything under it; an item
/// holds itself and its query-string variants and sub-paths, not siblings
/// that merely share a prefix (`/api` is not the branch of `/apiv2`).
pub fn path_in_branch(path: &str, branch: &str) -> bool {
    if branch.is_empty() || branch.ends_with('/') {
        return path.starts_with(branch) || (branch.is_empty() && path.is_empty());
    }
    match path.strip_prefix(branch) {
        Some(rest) => rest.is_empty() || rest.starts_with(['?', '/', '#']),
        None => false,
    }
}

/// The words of the first line of a message, as ranges of its bytes.
pub fn first_line_words(raw: &[u8]) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let end = raw.iter().position(|b| *b == b'\n').unwrap_or(raw.len());
    let mut at = 0;
    std::iter::from_fn(move || {
        let start = at + raw[at..end].iter().position(|b| !b.is_ascii_whitespace())?;
        at = raw[start..end]
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .map_or(end, |n| start + n);
        Some(start..at)
    })
}

/// Convert an absolute-form request URI (proxy form) to origin form before
/// sending to an origin server (HTTP/1.1 spec §5.3.2). Only the scheme and
/// the authority are taken out; every other byte stays.
pub fn origin_form(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    const SCHEME: &[u8] = b"http://";
    if !raw.contains(&b'\n') {
        return raw.into();
    }
    let mut words = first_line_words(raw);
    let (Some(method), Some(uri)) = (words.next(), words.next()) else {
        return raw.into();
    };
    if raw[method].eq_ignore_ascii_case(b"CONNECT") || !raw[uri.clone()].starts_with(SCHEME) {
        return raw.into();
    }
    let authority = uri.start + SCHEME.len();
    let path = raw[authority..uri.end]
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .map_or(uri.end, |i| authority + i);
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..uri.start]);
    if path == uri.end || raw[path] != b'/' {
        out.push(b'/');
    }
    out.extend_from_slice(&raw[path..uri.end]);
    if words.next().is_none() {
        out.extend_from_slice(b" HTTP/1.1");
    }
    out.extend_from_slice(&raw[uri.end..]);
    out.into()
}

// ---------- Hex viewer ----------
pub fn hex_view(data: &[u8], limit: usize) -> String {
    let data = &data[..data.len().min(limit)];
    let mut s = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        s.push_str(&format!("{:04x}  ", i * 16));
        for b in chunk {
            s.push_str(&format!("{b:02x} "));
        }
        let pad = 16 - chunk.len();
        for _ in 0..pad {
            s.push_str("   ");
        }
        s.push_str(" |");
        for b in chunk {
            let c = if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            };
            s.push(c);
        }
        s.push_str("|\n");
    }
    s
}

// ---------- PNG writer ----------
/// Encode an RGBA8 image as a compressed PNG (the `png` crate). A buffer
/// shorter than `w * h * 4` is padded with transparent pixels; an image
/// with no pixels gives no bytes.
pub fn encode_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    if w == 0 || h == 0 {
        return Vec::new();
    }
    let mut pixels = rgba.to_vec();
    pixels.resize(w as usize * h as usize * 4, 0);
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, w, h);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let written = encoder
        .write_header()
        .and_then(|mut writer| writer.write_image_data(&pixels));
    match written {
        Ok(()) => out,
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanitize_issue_html_is_linear_on_unmatched_delimiters() {
        // #979: each unmatched '<' or '&' used to rescan the rest of the input.
        // At this size a quadratic scan takes minutes, a linear one well under
        // a second, so the limit is generous and a slow or loaded host passes.
        let n = 1_500_000;
        for unit in ["<", "&", "<a", "&a"] {
            let input = unit.repeat(n);
            let started = std::time::Instant::now();
            let out = sanitize_issue_html(&input);
            assert!(out.len() >= input.len());
            assert!(
                started.elapsed() < std::time::Duration::from_secs(60),
                "{unit:?} x {n} took {:?}",
                started.elapsed()
            );
        }
        // Unchanged meaning: a far '>' or ';' is not a tag or an entity.
        assert_eq!(sanitize_issue_html("<b>x</b>"), "<b>x</b>");
        assert_eq!(
            sanitize_issue_html("&amp; <script>"),
            "&amp; &lt;script&gt;"
        );
        let far = format!("<{}>", "b".repeat(50));
        assert_eq!(
            sanitize_issue_html(&far),
            format!("&lt;{}&gt;", "b".repeat(50))
        );
        let far_entity = format!("&{};", "a".repeat(40));
        assert_eq!(
            sanitize_issue_html(&far_entity),
            format!("&amp;{};", "a".repeat(40))
        );
    }

    #[test]
    fn sanitize_issue_html_keeps_plain_tags_and_encodes_the_rest() {
        assert_eq!(
            sanitize_issue_html("<P>a <B>b</B><br/><br>c</p>"),
            "<p>a <b>b</b><br><br>c</p>"
        );
        assert_eq!(
            sanitize_issue_html(
                "<script>x</script><a href=\"j\">l</a><b onclick=1>t</b><img src=x>"
            ),
            "&lt;script&gt;x&lt;/script&gt;&lt;a href=&quot;j&quot;&gt;l&lt;/a&gt;&lt;b onclick=1&gt;t</b>&lt;img src=x&gt;"
        );
        assert_eq!(
            sanitize_issue_html("a & b &amp; c &#39; d &bogus e < f"),
            "a &amp; b &amp; c &#39; d &amp;bogus e &lt; f"
        );
        assert_eq!(sanitize_issue_html("unterminated <b"), "unterminated &lt;b");
        // #981: a space before the closing bracket or the slash is harmless;
        // a space inside the name, or an attribute, is not.
        assert_eq!(
            sanitize_issue_html("a<br />b<p >c</p >d<b / >e"),
            "a<br>b<p>c</p>d<b>e"
        );
        assert_eq!(sanitize_issue_html("< b>x<b y>"), "&lt; b&gt;x&lt;b y&gt;");
        // #981: long named entities are kept (up to the longest HTML has).
        assert_eq!(
            sanitize_issue_html(
                "&CounterClockwiseContourIntegral; &notanentitynamethatisfarlongerthanany;"
            ),
            "&CounterClockwiseContourIntegral; &amp;notanentitynamethatisfarlongerthanany;"
        );
        assert_eq!(sanitize_issue_html("naïve <é>"), "naïve &lt;é&gt;");
    }

    fn binary_request(path: &str, body: &[u8]) -> Vec<u8> {
        let mut raw = format!("POST {path} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    /// The editor text of a captured request: what a tool shows and sends back.
    fn editor_text(raw: &[u8]) -> Vec<u8> {
        String::from_utf8_lossy(raw).into_owned().into_bytes()
    }

    /// AR-09: two binary bodies whose lossy text is the same (`ff` and `fe`
    /// both read as one replacement character) come back as their own bytes
    /// when their requests differ, not as whichever was captured last.
    #[test]
    fn binary_bodies_with_the_same_lossy_text_keep_their_own_bytes() {
        let a = binary_request("/ar09-collide-a", &[0xff]);
        let b = binary_request("/ar09-collide-b", &[0xfe]);
        remember_binary_body(&a);
        remember_binary_body(&b);
        assert_eq!(
            editor_text(&a)[editor_text(&a).len() - 3..],
            editor_text(&b)[editor_text(&b).len() - 3..]
        );
        assert_eq!(restore_binary_body(&editor_text(&a)), a);
        assert_eq!(restore_binary_body(&editor_text(&b)), b);
        assert_eq!(binary_body_of(&editor_text(&a)), Some(vec![0xff]));
        // Edit the head of one: it still gets a body (the newest for that text).
        let edited = editor_text(&binary_request("/ar09-collide-edited", &[0xff]));
        assert_eq!(restore_binary_body(&edited).last(), Some(&0xfe));
    }

    /// AR-09: a project with many binary tabs (each remembered again on load)
    /// keeps every tab's bytes; the table is not a 64-entry cache.
    #[test]
    fn many_binary_bodies_are_all_remembered() {
        let raws: Vec<Vec<u8>> = (0..300)
            .map(|i| binary_request(&format!("/ar09-many-{i}"), &[0xff, 0x80 + (i % 100) as u8]))
            .collect();
        for raw in &raws {
            remember_binary_body(raw);
        }
        for raw in &raws {
            assert_eq!(restore_binary_body(&editor_text(raw)), *raw);
        }
    }
    use super::*;

    #[test]
    fn content_length_is_restamped() {
        assert_eq!(
            update_content_length(b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nabc"),
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc".to_vec()
        );
        assert_eq!(
            update_content_length(b"POST / HTTP/1.1\r\nHost: h\r\n\r\nab"),
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nab".to_vec()
        );
        assert_eq!(
            update_content_length(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"),
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()
        );
    }

    /// #1788: only the length is written, whatever the rest of the head is.
    #[test]
    fn content_length_leaves_every_other_byte() {
        let odd = b"POST  /a b HTTP/1.1\r\nHost : h\r\nno colon\r\nX: 1\n\
            Y:\t\xff\xfe  \r\nFolded: a\r\n\tb\r\n";
        for (line, stamped) in [
            ("Content-Length: 9\r\n", "Content-Length: 3\r\n"),
            ("content-length :9 \r\n", "content-length :3 \r\n"),
            ("Content-Length:\r\n 9\r\n", "Content-Length:\r\n 3\r\n"),
            ("Content-Length:\r\n", "Content-Length: 3\r\n"),
            ("Content-Length: \r\n", "Content-Length: 3 \r\n"),
            ("", "Content-Length: 3\r\n"),
            // The first of two that are both wrong.
            (
                "Content-Length: 9\r\nContent-Length: 8\r\n",
                "Content-Length: 3\r\nContent-Length: 8\r\n",
            ),
            // One that is right is left alone, as it is written.
            ("Content-Length: 003\r\n", "Content-Length: 003\r\n"),
            (
                "Content-Length: 9\r\nContent-Length: 3\r\n",
                "Content-Length: 9\r\nContent-Length: 3\r\n",
            ),
            // Chunked, also where the header is malformed.
            (
                "Transfer-Encoding : chunked\r\n",
                "Transfer-Encoding : chunked\r\n",
            ),
            (
                "Transfer-Encoding:\r\n\tChunked\r\nContent-Length: 9\r\n",
                "Transfer-Encoding:\r\n\tChunked\r\nContent-Length: 9\r\n",
            ),
        ] {
            let message = |line: &str| [&odd[..], line.as_bytes(), b"\r\nabc"].concat();
            assert_eq!(
                update_content_length(&message(line))
                    .escape_ascii()
                    .to_string(),
                message(stamped).escape_ascii().to_string(),
                "{line:?}"
            );
        }
        // Text that looks like a header in the first line is not one.
        assert_eq!(
            update_content_length(b"Content-Length: 9\r\n\r\nabc"),
            b"Content-Length: 9\r\nContent-Length: 3\r\n\r\nabc".to_vec()
        );
    }

    /// A-04: obsolete line folding (RFC 9112 §5.2) is joined into one value.
    #[test]
    fn folded_header_lines_are_joined() {
        let raw =
            b"HTTP/1.1 200 OK\r\nX-Long: first\r\n\tsecond\r\n  third\r\nContent-Length: 0\r\n\r\n";
        let p = parse_http(raw);
        let long = get_header(&p.headers, "X-Long").unwrap();
        assert_eq!(long, "first second third");
        assert_eq!(get_header(&p.headers, "Content-Length").unwrap(), "0");
    }

    /// A-04: repeated headers are all preserved in order (get_header reads the first).
    #[test]
    fn duplicate_headers_are_preserved() {
        let raw = b"GET / HTTP/1.1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nHost: x\r\n\r\n";
        let p = parse_http(raw);
        let cookies: Vec<&str> = p
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies, ["a=1", "b=2"]);
        assert_eq!(get_header(&p.headers, "Set-Cookie").unwrap(), "a=1");
    }

    /// A-04: absolute-form is reduced to origin-form for the upstream.
    #[test]
    fn a_target_keeps_the_query_right_after_the_host() {
        for (target, path) in [
            ("https://h.test/a?b=1", "/a?b=1"),
            ("http://h.test?b=/1", "/?b=/1"),
            ("http://h.test", "/"),
            ("/go?next=https://x/y", "/go?next=https://x/y"),
            ("*", "*"),
        ] {
            assert_eq!(target_path(target), path);
        }
    }

    #[test]
    fn absolute_form_becomes_origin_form() {
        let raw = b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let out = origin_form(raw);
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("GET /path?q=1 HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com"));
        // A query may follow the authority at once (#1793).
        for (target, path) in [
            ("http://h?x=/1", "/?x=/1"),
            ("http://h:81/?x=1", "/?x=1"),
            ("http://h", "/"),
        ] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            let expected = format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n");
            assert_eq!(&*origin_form(raw.as_bytes()), expected.as_bytes());
        }
        // origin-form input passes through untouched
        let direct = b"POST /submit HTTP/1.1\r\nHost: x\r\n\r\nbody";
        assert_eq!(&*origin_form(direct), &direct[..]);
        // No path, and a query with no path before it.
        assert_eq!(
            &*origin_form(b"GET http://h:81 HTTP/1.1\r\n\r\n"),
            b"GET / HTTP/1.1\r\n\r\n"
        );
        assert_eq!(
            &*origin_form(b"GET http://h?q=/1 HTTP/1.1\r\n\r\n"),
            b"GET /?q=/1 HTTP/1.1\r\n\r\n"
        );
    }

    /// What is not changed on purpose keeps its bytes (#1821).
    #[test]
    fn head_edits_keep_bytes_that_are_not_utf8_and_bare_line_feeds() {
        assert_eq!(
            &*origin_form(b"GET http://h/caf\xE9?x=\xFF HTTP/1.1\nX: Jos\xE9\n\n"),
            b"GET /caf\xE9?x=\xFF HTTP/1.1\nX: Jos\xE9\n\n"
        );
        assert_eq!(
            patch_header(
                b"GET /\xE9 HTTP/1.1\nX: \xE9\nA: 1\n folded\nB: 2\n\nA: body\xE9",
                "a",
                "3"
            ),
            b"GET /\xE9 HTTP/1.1\nX: \xE9\nB: 2\na: 3\n\nA: body\xE9"
        );
        assert_eq!(
            patch_header(b"GET / HTTP/1.1\r\nA: 1", "B", "2"),
            b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n"
        );
    }

    #[test]
    fn millis_text_is_whole_above_a_millisecond_and_decimal_below() {
        use std::time::Duration;
        assert_eq!(millis_text(Duration::from_millis(21)), "21");
        assert_eq!(millis_text(Duration::from_micros(1_999)), "1");
        assert_eq!(millis_text(Duration::from_millis(1)), "1");
        assert_eq!(millis_text(Duration::from_micros(400)), "0.4");
        assert_eq!(millis_text(Duration::from_micros(960)), "1.0");
        assert_eq!(millis_text(Duration::from_micros(30)), "0.1");
        assert_eq!(millis_text(Duration::ZERO), "0.1");
    }
}

/// Start a child in its own process group, so it and everything it forks
/// (a browser's zygotes, renderers, GPU and crash handlers) can be ended
/// together. Killing only the main browser process leaves the rest orphaned
/// and running: dozens of processes and gigabytes per browser.
pub fn own_process_group(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// Linux: the child is killed when the thread that starts it ends, however
/// it ends, so a WebProbe that was killed leaves no browser behind (#1829).
/// Only for a child its own thread waits for. Elsewhere this does nothing.
pub fn end_with_parent(cmd: &mut std::process::Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let parent = rustix::process::getpid();
        // SAFETY: the closure runs in the forked child before exec. It makes
        // two system calls, prctl(2) and getppid(2); it does not allocate or
        // lock.
        unsafe {
            cmd.pre_exec(move || {
                rustix::process::set_parent_process_death_signal(Some(
                    rustix::process::Signal::KILL,
                ))?;
                // The parent ended before the call: no signal will come.
                if rustix::process::getppid() != Some(parent) {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

/// The two ends this program keeps of a browser's DevTools pipe.
#[cfg(unix)]
pub struct DebugPipe {
    /// What is written here, the child reads on its descriptor 3.
    pub to_child: std::io::PipeWriter,
    /// What the child writes on its descriptor 4.
    pub from_child: std::io::PipeReader,
}

/// Give the child of `cmd` a pipe to read on descriptor 3 and one to write on
/// descriptor 4, which is where Chromium's `--remote-debugging-pipe` looks.
/// Nothing listens anywhere: only this program and the child hold the pipes,
/// so no other local user or program can connect, as one could to a port.
///
/// The child's ends stay open in `cmd`. Drop `cmd` after the start, or the
/// reader never sees the child close its end.
///
/// The child writes over whatever it has as descriptors 3 and 4. In a
/// program with few open files that can be the standard library's own pipe
/// for telling of a start that failed; the start then looks as if it had
/// worked. A caller with few open files should watch the child for an early
/// end, as the browser launch does.
#[cfg(unix)]
pub fn debug_pipe(cmd: &mut std::process::Command) -> std::io::Result<DebugPipe> {
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let (child_reads, to_child) = std::io::pipe()?;
    let (from_child, child_writes) = std::io::pipe()?;
    // Copies numbered 5 or more, so that the two moves in the child cannot
    // overwrite one of their own sources.
    let child_reads = rustix::io::fcntl_dupfd_cloexec(child_reads.as_fd(), 5)?;
    let child_writes = rustix::io::fcntl_dupfd_cloexec(child_writes.as_fd(), 5)?;
    // SAFETY: the closure runs in the forked child before exec. It makes two
    // dup2(2) calls; it does not allocate or lock. Descriptors 3 and 4 are
    // named only there, in the child, and are not closed by it: `forget`
    // keeps the two handles from closing them.
    unsafe {
        cmd.pre_exec(move || {
            for (from, number) in [(&child_reads, 3), (&child_writes, 4)] {
                let mut to = OwnedFd::from_raw_fd(number);
                // The copy is not closed when the child starts the browser.
                let moved = rustix::io::dup2(from, &mut to);
                std::mem::forget(to);
                moved?;
            }
            Ok(())
        });
    }
    Ok(DebugPipe {
        to_child,
        from_child,
    })
}

/// Whether a process with this id is there, whoever owns it. Off Unix
/// nothing can be told, so the answer is yes.
pub fn process_exists(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Some(pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            return false;
        };
        rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Kill every other process whose command line contains `marker`.
pub fn kill_marked(marker: &str) {
    #[cfg(unix)]
    for p in processes_with(marker) {
        if let Some(pid) = unix_pid(p) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    let _ = marker;
}

#[cfg(unix)]
fn unix_pid(pid: u32) -> Option<rustix::process::Pid> {
    // Not 0: that is this process's own group.
    rustix::process::Pid::from_raw(i32::try_from(pid).ok()?)
}

/// End a process group started with `own_process_group` (SIGTERM, then
/// SIGKILL after `grace`), plus any stragglers that still carry `marker` in
/// their command line (a browser's unique --user-data-dir), which catches
/// helpers that moved to another group. The rest get no more time once the
/// process itself has ended. On Windows the process and those it started are
/// ended at once.
pub fn kill_process_tree(pid: u32, marker: Option<&str>, grace: std::time::Duration) {
    #[cfg(unix)]
    {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        // Left for the one that waits for it: until then the group is there,
        // and a wait for its end would always last the whole time.
        let ended = || {
            let look = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            unix_pid(pid).is_some_and(|pid| matches!(waitid(WaitId::Pid(pid), look), Ok(Some(_))))
        };
        end_group(pid, marker, grace, ended);
    }
    #[cfg(windows)]
    {
        let _ = (marker, grace);
        // Part of every Windows; by its path, so no other program of that
        // name is run.
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let taskkill = std::path::Path::new(&system).join("System32\\taskkill.exe");
        let _ = crate::program::command(taskkill)
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (pid, marker, grace);
}

/// SIGTERM to a process group, and SIGKILL to what is left of it after
/// `grace` or when `done` says so; then the stragglers with `marker`.
#[cfg(unix)]
fn end_group(
    pid: u32,
    marker: Option<&str>,
    grace: std::time::Duration,
    mut done: impl FnMut() -> bool,
) {
    use rustix::process::{Signal, kill_process_group, test_kill_process_group};
    if let Some(group) = unix_pid(pid) {
        let _ = kill_process_group(group, Signal::TERM);
        let t0 = std::time::Instant::now();
        loop {
            let done = done() || t0.elapsed() >= grace;
            // A group that is gone gets no signal: its number is free again.
            if test_kill_process_group(group).is_err() || !alive_in_group(pid) {
                break;
            }
            if done {
                let _ = kill_process_group(group, Signal::KILL);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    if let Some(m) = marker {
        kill_marked(m);
    }
}

/// Whether a process of the group still runs. One that has ended and that
/// nobody collects, as in a container whose first process does not, still
/// takes signals. Where that cannot be told, the group is taken for alive.
#[cfg(unix)]
fn alive_in_group(group: u32) -> bool {
    // The group's first process is the likely one, and one file to read.
    if group_and_state(group).is_some_and(|(of, state)| of == group && !ended(state)) {
        return true;
    }
    let Ok(all) = std::fs::read_dir("/proc") else {
        return true;
    };
    let mut known = false;
    for (of, state) in all
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter_map(group_and_state)
    {
        known = true;
        if of == group && !ended(state) {
            return true;
        }
    }
    !known
}

#[cfg(unix)]
fn ended(state: char) -> bool {
    matches!(state, 'Z' | 'X')
}

/// The process group and the state of a process, from Linux's `/proc`.
#[cfg(unix)]
fn group_and_state(pid: u32) -> Option<(u32, char)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // "pid (name) state parent group …"; the name can hold anything.
    let mut fields = stat[stat.rfind(')')? + 1..].split_whitespace();
    let state = fields.next()?.chars().next()?;
    Some((fields.nth(1)?.parse().ok()?, state))
}

/// [`kill_process_tree`] for a child of this process, which is waited for.
/// The child itself is killed in any case, so the wait ends. The processes it
/// started have all of `grace` to end, also after it.
pub fn end_child(
    child: &mut std::process::Child,
    marker: Option<&str>,
    grace: std::time::Duration,
) {
    // Waited for as soon as it has ended: until then its group is there.
    #[cfg(unix)]
    end_group(child.id(), marker, grace, || {
        let _ = child.try_wait();
        false
    });
    #[cfg(not(unix))]
    kill_process_tree(child.id(), marker, grace);
    let _ = child.kill();
    let _ = child.wait();
}

/// Other processes whose command line contains `marker`: from /proc where
/// there is one (Linux), else from `ps` (macOS and the BSDs).
#[cfg(unix)]
fn processes_with(marker: &str) -> Vec<u32> {
    let me = std::process::id();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        return entries
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|p| *p != me)
            .filter(|p| {
                let c = std::fs::read(format!("/proc/{p}/cmdline")).unwrap_or_default();
                String::from_utf8_lossy(&c).contains(marker)
            })
            .collect();
    }
    let Ok(out) = crate::program::command("ps")
        .args(["-axo", "pid=,command="])
        .output()
    else {
        return Vec::new();
    };
    ps_matches(&String::from_utf8_lossy(&out.stdout), marker, me)
}

/// The pids in `ps -axo pid=,command=` output whose command contains
/// `marker`, `me` left out.
#[cfg(unix)]
fn ps_matches(text: &str, marker: &str, me: u32) -> Vec<u32> {
    text.lines()
        .filter_map(|l| {
            let (pid, cmd) = l.trim_start().split_once(' ')?;
            let pid: u32 = pid.parse().ok()?;
            (pid != me && cmd.contains(marker)).then_some(pid)
        })
        .collect()
}

#[cfg(all(test, unix))]
mod ps_tests {
    #[test]
    fn ps_output_is_matched_by_command_line() {
        let text = "    1 /sbin/launchd\n  412 /Applications/Chrome --user-data-dir=/tmp/wp-7 --type=gpu\n  413 grep wp-7\n  999 /x --user-data-dir=/tmp/wp-7\nbad line\n";
        assert_eq!(
            super::ps_matches(text, "--user-data-dir=/tmp/wp-7", 999),
            vec![412]
        );
    }
}

#[cfg(test)]
mod end_child_tests {
    /// #1791: the wait after it ends on every system.
    #[test]
    fn an_ended_child_does_not_keep_the_wait() {
        let mut cmd = if cfg!(windows) {
            let mut cmd = std::process::Command::new("cmd");
            cmd.args(["/C", "ping -n 120 127.0.0.1"]);
            cmd
        } else {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("120");
            cmd
        };
        cmd.stdout(std::process::Stdio::piped());
        super::own_process_group(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        let mut out = child.stdout.take().unwrap();
        if cfg!(windows) {
            // `ping` runs once it has written something. Before that `cmd` can
            // be ended while it starts it, and nothing ties the two together
            // (#2263).
            std::io::Read::read_exact(&mut out, &mut [0]).unwrap();
        }
        let t0 = std::time::Instant::now();
        super::end_child(&mut child, None, std::time::Duration::from_millis(200));
        // The pipe closes once the last process that holds it is gone.
        std::io::Read::read_to_end(&mut out, &mut Vec::new()).unwrap();
        assert!(t0.elapsed() < std::time::Duration::from_secs(60));
    }
}

// The tests read process state from /proc, which only Linux has.
#[cfg(all(test, target_os = "linux"))]
mod process_tree_tests {
    fn alive_with(marker: &str) -> usize {
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|p| *p != std::process::id())
            .filter(|p| {
                let c = std::fs::read(format!("/proc/{p}/cmdline")).unwrap_or_default();
                let st = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
                String::from_utf8_lossy(&c).contains(marker) && !st.contains(") Z ")
            })
            .count()
    }

    fn live_in_group(pgid: u32) -> usize {
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|p| *p != std::process::id())
            .filter(|p| {
                let st = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
                let Some(rest) = st.rfind(')').map(|i| &st[i + 1..]) else {
                    return false;
                };
                let mut fields = rest.split_whitespace();
                let state = fields.next().unwrap_or("");
                let _ppid = fields.next();
                let pgrp: u32 = fields.next().unwrap_or("0").parse().unwrap_or(0);
                pgrp == pgid && state != "Z"
            })
            .count()
    }

    /// It ends at the first signal, so nothing waits for the rest of `grace`:
    /// each closed browser of a crawl cost two seconds.
    #[test]
    fn a_child_that_ends_when_asked_is_not_waited_for() {
        let start = |script: &str| {
            let mut cmd = std::process::Command::new("sh");
            cmd.args(["-c", script]);
            super::own_process_group(&mut cmd);
            cmd.spawn().unwrap()
        };
        let long = std::time::Duration::from_secs(60);
        let t0 = std::time::Instant::now();
        super::end_child(&mut start("sleep 300"), None, long);
        // Its helper ends with it.
        super::end_child(&mut start("sleep 300 & sleep 300"), None, long);
        let mut child = start("sleep 300");
        super::kill_process_tree(child.id(), None, long);
        let _ = child.wait();
        assert!(t0.elapsed() < long / 2, "{:?}", t0.elapsed());
    }

    /// One that takes its time to end has it, and so has its helper.
    #[test]
    fn a_child_has_the_time_to_end() {
        let dir = std::env::temp_dir().join(format!("wp-ended-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tidy = |name: &str, after: &str| {
            format!(
                "trap 'sleep {after}; touch {0}; exit' TERM; touch {0}.on; while :; do sleep 0.05; done",
                dir.join(name).display()
            )
        };
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            &format!("({}) & {}", tidy("helper", "0.9"), tidy("main", "0.3")),
        ]);
        super::own_process_group(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        let there = |name: &str| dir.join(name).exists();
        let t0 = std::time::Instant::now();
        while !(there("helper.on") && there("main.on")) {
            assert!(t0.elapsed() < std::time::Duration::from_secs(30));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        super::end_child(&mut child, None, std::time::Duration::from_secs(30));
        let ended = (there("main"), there("helper"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ended, (true, true));
    }

    #[test]
    fn a_forking_child_is_ended_with_all_its_descendants() {
        let marker = format!("wp-tree-test-{}", std::process::id());
        // dash has no `exec -a`; bash does. Prefer a shell that can set
        // argv[0], and skip where none can rather than fail on the shell.
        let Some(shell) = ["bash", "sh"].into_iter().find(|s| {
            std::process::Command::new(s)
                .args(["-c", "exec -a wp-probe true"])
                .status()
                .map(|st| st.success())
                .unwrap_or(false)
        }) else {
            eprintln!("skipping: no shell supports `exec -a`");
            return;
        };
        let mut cmd = std::process::Command::new(shell);
        cmd.args([
            "-c",
            &format!("sleep 300 & sleep 300 & exec -a {marker} sleep 300"),
        ]);
        super::own_process_group(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        super::kill_process_tree(child.id(), Some(&marker), std::time::Duration::from_secs(2));
        let _ = child.wait();
        // Killed orphans reparented to a PID 1 that does not reap stay as
        // zombies; a zombie still answers `kill -0`, so count live members.
        assert_eq!(
            live_in_group(child.id()),
            0,
            "the background sleeps must be gone too"
        );
        assert_eq!(alive_with(&marker), 0);
    }
}

/// Burp's "Update Content-Length": restamp the header to the body length
/// (added when the message has a body but no header). Messages without a
/// head/body separator are returned unchanged.
///
/// Only the length itself is written. Every other byte of the head stays as
/// it was typed, also where it is malformed on purpose (#1788). A header
/// that is right already is kept as it is, and of a repeated one that is
/// nowhere right the first is changed.
pub fn update_content_length(raw: &[u8]) -> Vec<u8> {
    let Some(head_end) = find_sub(raw, b"\r\n\r\n").map(|i| i + 4) else {
        return raw.to_vec();
    };
    let body_len = raw.len() - head_end;
    let fields = header_fields(&raw[..head_end - 2]);
    let named = |name: &str| {
        let name = name.as_bytes().to_vec();
        fields
            .iter()
            .filter(move |(n, _)| raw[n.clone()].eq_ignore_ascii_case(&name))
            .map(|(_, value)| value.clone())
    };
    let chunked = named("Transfer-Encoding").any(|value| {
        raw[value]
            .to_ascii_lowercase()
            .windows(b"chunked".len())
            .any(|w| w == b"chunked")
    });
    let right = |value: std::ops::Range<usize>| {
        std::str::from_utf8(&raw[value]).is_ok_and(|v| v.parse::<usize>() == Ok(body_len))
    };
    if chunked || named("Content-Length").any(right) {
        return raw.to_vec();
    }
    let (at, text) = match named("Content-Length").next() {
        // An empty value stands right behind the colon.
        Some(v) if v.is_empty() => (v, format!(" {body_len}")),
        Some(v) => (v, body_len.to_string()),
        None if body_len == 0 => return raw.to_vec(),
        None => (
            head_end - 2..head_end - 2,
            format!("Content-Length: {body_len}\r\n"),
        ),
    };
    [&raw[..at.start], text.as_bytes(), &raw[at.end..]].concat()
}

/// Where the name and the value of each header line of `head` (first line,
/// then header lines) stand, without the white space around them. A folded
/// value goes on to its last line. Lines without a colon are left out.
fn header_fields(head: &[u8]) -> Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    let trimmed = |mut at: std::ops::Range<usize>| {
        // The end first: a value of white space only is empty at its colon.
        while at.start < at.end && head[at.end - 1].is_ascii_whitespace() {
            at.end -= 1;
        }
        while at.start < at.end && head[at.start].is_ascii_whitespace() {
            at.start += 1;
        }
        at
    };
    let mut fields: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> = Vec::new();
    // Whether the line before was a header, which a folded line goes on.
    let mut open = false;
    let mut start = 0;
    for (n, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        let end = start + line.len();
        if n > 0 && matches!(line.first(), Some(b' ' | b'\t')) {
            if open && let Some((_, value)) = fields.last_mut() {
                let more = trimmed(start..end);
                if value.start == value.end && !more.is_empty() {
                    *value = more;
                } else if !more.is_empty() {
                    value.end = more.end;
                }
            }
        } else if n > 0 {
            let colon = line.iter().position(|&b| b == b':');
            open = colon.is_some();
            if let Some(colon) = colon {
                fields.push((
                    trimmed(start..start + colon),
                    trimmed(start + colon + 1..end),
                ));
            }
        }
        start = end;
    }
    fields
}

/// Read until EOF, at most `cap` bytes: more is an error naming `what`
/// ("<what> exceeded N bytes"), so a peer, child process or file that
/// keeps sending cannot grow memory without bound. Bytes read before an
/// error other than the cap come back as Ok when there are any and the
/// error is an unexpected EOF (servers closing without TLS close_notify).
pub fn read_capped<R: std::io::Read + ?Sized>(
    r: &mut R,
    cap: usize,
    what: &str,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() + n > cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{what} exceeded {cap} bytes"),
                    ));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok(out);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Default ceiling for local JSON, text resource and request-seed files.
pub const MAX_TEXT_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Read a UTF-8 file with a hard allocation ceiling. The metadata check
/// rejects oversized regular files before reading; `read_capped` still
/// enforces the limit if the file grows or is not a regular file.
pub fn read_text_file_capped(path: &std::path::Path, cap: usize) -> std::io::Result<String> {
    let what = path.display().to_string();
    let mut file = std::fs::File::open(path)?;
    if file.metadata()?.len() > cap as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{what} exceeded {cap} bytes"),
        ));
    }
    let bytes = read_capped(&mut file, cap, &what)?;
    String::from_utf8(bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{what} is not UTF-8: {e}"),
        )
    })
}

#[cfg(test)]
mod bounded_file_tests {
    #[test]
    fn text_file_limit_rejects_before_reading_and_allows_exact_limit() {
        let path =
            std::env::temp_dir().join(format!("webprobe-bounded-file-{}", std::process::id()));
        std::fs::write(&path, b"1234").unwrap();
        assert_eq!(super::read_text_file_capped(&path, 4).unwrap(), "1234");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(
            super::read_text_file_capped(&path, 4).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let _ = std::fs::remove_file(path);
    }
}

/// Lines from a reader (LF-terminated, CR dropped), each cut at `cap`
/// bytes: the rest of an over-long line is skipped up to its newline, so a
/// process writing without newlines cannot grow memory. Ends at EOF or on
/// an error.
pub fn capped_lines<R: std::io::BufRead>(r: R, cap: usize) -> CappedLines<R> {
    CappedLines {
        r,
        cap,
        done: false,
    }
}

pub struct CappedLines<R> {
    r: R,
    cap: usize,
    done: bool,
}

impl<R: std::io::BufRead> Iterator for CappedLines<R> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        if self.done {
            return None;
        }
        let mut line: Vec<u8> = Vec::new();
        loop {
            let (used, end) = match self.r.fill_buf() {
                Ok([]) => {
                    self.done = true;
                    return (!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned());
                }
                Ok(buf) => {
                    let (take, end) = match buf.iter().position(|&b| b == b'\n') {
                        Some(i) => (i, Some(i + 1)),
                        None => (buf.len(), None),
                    };
                    let room = self.cap.saturating_sub(line.len());
                    line.extend_from_slice(&buf[..take.min(room)]);
                    (end.unwrap_or(buf.len()), end.is_some())
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.done = true;
                    return (!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned());
                }
            };
            self.r.consume(used);
            if end {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
        }
    }
}

/// The worker threads now running: every thread started through
/// [`spawn_named`] is entered here and leaves when its closure returns or
/// panics (AR-06). The condition variable is signalled on every exit.
/// The acceptance bar is the shipped behaviour (a project switch ends the
/// old session's work), not one shared cancel-token type.
struct Workers {
    live: std::sync::Mutex<Vec<(u64, String, std::time::Instant)>>,
    left: std::sync::Condvar,
}

static WORKERS: Workers = Workers {
    live: std::sync::Mutex::new(Vec::new()),
    left: std::sync::Condvar::new(),
};
static NEXT_WORKER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Leaves the registry when dropped, so a panicking worker leaves too.
struct WorkerEntry(u64);

impl Drop for WorkerEntry {
    fn drop(&mut self) {
        WORKERS
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|w| w.0 != self.0);
        WORKERS.left.notify_all();
    }
}

/// Enter the calling thread in the worker registry under `name` until the
/// returned guard is dropped: for threads not started by [`spawn_named`]
/// (scoped threads).
pub fn enter_worker(name: &str) -> impl Drop + use<> {
    let id = NEXT_WORKER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    WORKERS
        .live
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((id, name.to_owned(), std::time::Instant::now()));
    WorkerEntry(id)
}

/// The running workers as (name, time since it started), oldest first.
pub fn live_workers() -> Vec<(String, std::time::Duration)> {
    WORKERS
        .live
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(_, name, since)| (name.clone(), since.elapsed()))
        .collect()
}

/// [`live_workers`] as one line, same-named workers counted together:
/// "net x3, passive-audit, ui".
pub fn live_workers_summary() -> String {
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for (name, _) in live_workers() {
        *counts.entry(name).or_default() += 1;
    }
    let parts: Vec<String> = counts
        .into_iter()
        .map(|(name, n)| if n == 1 { name } else { format!("{name} x{n}") })
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

/// Block until no running worker has a name `wanted` accepts, or `at_most`
/// passes; true when they are all gone. This is the join of a worker whose
/// handle was not kept: it waits on the exit signal, it does not poll.
pub fn wait_for_workers(wanted: impl Fn(&str) -> bool, at_most: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + at_most;
    let mut live = WORKERS
        .live
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        if !live.iter().any(|w| wanted(&w.1)) {
            return true;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        live = WORKERS
            .left
            .wait_timeout(live, left)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}

/// Spawn a thread with a name (visible in debuggers, panic messages and
/// `ps -L`) and enter it in the worker registry ([`live_workers`]). Like
/// `std::thread::spawn`, failing to create it panics.
pub fn spawn_named<F, T>(name: &str, f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    try_spawn_named(name, f).expect("failed to spawn thread")
}

/// [`spawn_named`] for callers that handle the thread not being created
/// (the proxy sheds the connection, a save runs on the calling thread).
pub fn try_spawn_named<F, T>(name: &str, f: F) -> std::io::Result<std::thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // Entered before the thread starts, so a caller that spawns and then
    // waits cannot miss it.
    let id = NEXT_WORKER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    WORKERS
        .live
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((id, name.to_owned(), std::time::Instant::now()));
    let entry = WorkerEntry(id);
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let _entry = entry;
            f()
        })
}

#[cfg(test)]
mod worker_registry_tests {
    use super::*;

    /// AR-06: a spawned worker is listed while it runs, leaves when it
    /// returns or panics, and can be waited for without its handle.
    #[test]
    fn workers_are_listed_while_running_and_can_be_waited_for() {
        let name = "ar06-registry-test";
        let mine = |n: &str| n == name;
        let count = || live_workers().iter().filter(|w| w.0 == name).count();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let held = spawn_named(name, move || {
            let _ = wait.recv();
        });
        let panics = spawn_named(name, || panic!("contained by the test"));
        assert!(panics.join().is_err());
        assert_eq!(count(), 1, "the panicked worker left, the held one runs");
        assert!(live_workers_summary().contains(name));
        assert!(!wait_for_workers(
            mine,
            std::time::Duration::from_millis(30)
        ));
        go.send(()).unwrap();
        assert!(wait_for_workers(mine, std::time::Duration::from_secs(5)));
        assert_eq!(count(), 0);
        held.join().unwrap();
    }
}

/// Spawn a worker thread that contains panics (panic policy "contain and
/// continue", issue #32): a panicking closure is logged as a warning and the
/// thread ends, instead of the panic going unnoticed or poisoning shared
/// state. The policy's loud part: every containment raises a notice.
pub fn spawn_contained<F>(name: &'static str, f: F) -> std::thread::JoinHandle<()>
where
    F: FnOnce() + Send + 'static,
{
    spawn_named(name, move || {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
            crate::notice::toast(
                crate::notice::Level::Warn,
                format!("worker thread '{name}' panicked; the thread ended, the session continues"),
            );
        }
    })
}

/// Insert or replace a header in a raw HTTP message, keeping head order and
/// the body intact. Public: the scanner's header-manipulation probe reuses it.
/// (Moved from net/match_replace.rs in the Stage A split, #37.)
pub fn replace_or_add_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let p = parse_http(raw);
    let body = &raw[p.head_len.min(raw.len())..];
    let mut out = String::with_capacity(raw.len() + name.len() + value.len() + 4);
    out.push_str(&p.first);
    out.push_str("\r\n");
    let mut replaced = false;
    for (k, v) in &p.headers {
        if k.eq_ignore_ascii_case(name) {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            replaced = true;
        } else {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
        }
        out.push_str("\r\n");
    }
    if !replaced {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// `raw` without the header `name` (all occurrences), framing unchanged.
/// The entity-expansion probe drops Content-Encoding / Transfer-Encoding
/// this way before sending its raw XML body.
pub fn remove_header(raw: &[u8], name: &str) -> Vec<u8> {
    let p = parse_http(raw);
    let body = &raw[p.head_len.min(raw.len())..];
    let mut out = String::with_capacity(raw.len());
    out.push_str(&p.first);
    out.push_str("\r\n");
    for (k, v) in &p.headers {
        if k.eq_ignore_ascii_case(name) {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// A random id in the a-z0-9 alphabet (the id Burp's Zie.ZS hands out when
/// no Collaborator rewrites it). Moved from core active_checks (L8, #38).
/// An elapsed time as Repeater's result line prints it before "millis":
/// whole milliseconds, and one decimal below a millisecond (`0.4`, never
/// `0.0`), so a request that finished in microseconds does not read as a
/// missing measurement (#384).
pub fn millis_text(elapsed: std::time::Duration) -> String {
    let ms = elapsed.as_secs_f64() * 1000.0;
    if ms >= 1.0 {
        elapsed.as_millis().to_string()
    } else {
        format!("{:.1}", ms.max(0.1))
    }
}

pub fn rnd_id(n: usize) -> String {
    use rand::Rng;
    const ALNUM36: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut g = rand::thread_rng();
    (0..n)
        .map(|_| ALNUM36[g.gen_range(0..ALNUM36.len())] as char)
        .collect()
}

/// [`write_private_atomic`], for files that hold credentials (API keys).
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    write_private_atomic(path, bytes)
}

/// Bodies that are not valid UTF-8, remembered when a captured request is
/// turned into editor text (AR-09). The tools edit text; the lossy text of
/// such a body is not the body. A send looks its body text up here and puts
/// the captured bytes back, so an unedited binary body reaches the wire
/// exactly, whatever was edited in the head. An edited body no longer
/// matches: the tool that shows it applies the edit to the bytes
/// ([`crate::text_edit`]) and has the result remembered
/// ([`remember_edited_body`]), else it is sent as typed.
///
/// Two different binary bodies can have the same lossy text (`ff` and `fe`
/// both read "\u{fffd}"), so an entry also keeps the head of the request it
/// came from: a lookup prefers the entry whose head matches the request being
/// sent, and falls back to the newest entry for that body text (the head may
/// have been edited since).
struct BinaryBody {
    head: Vec<u8>,
    text: String,
    body: Vec<u8>,
    /// Made by an edit: one for each head, or typing in an upload would push
    /// every other body out.
    edited: bool,
}

impl BinaryBody {
    /// The bytes it takes in memory.
    fn size(&self) -> usize {
        self.head.len() + self.text.len() + self.body.len()
    }
}

static BINARY_BODIES: std::sync::Mutex<std::collections::VecDeque<BinaryBody>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
/// Bounds on what is remembered: enough for every tab of a large project
/// (each persisted tab is remembered again when the project loads), without
/// letting captured traffic grow without limit. The oldest entries go first.
const BINARY_BODIES_MAX_ENTRIES: usize = 4096;
const BINARY_BODIES_MAX_BYTES: usize = 64 << 20;

fn body_start(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

pub use crate::files::write_private_atomic;

/// Make `dir` for this user alone (0700 on Unix). One that is there already
/// is taken only when it is this user's and closed to others: in a shared
/// temporary directory anyone can be first with a name that is expected.
pub fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg_attr(not(unix), expect(unused_mut, reason = "the mode is set on Unix"))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        made => return made,
    }
    let found = std::fs::symlink_metadata(dir)?;
    if !found.is_dir() {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A new file in it has this user's id.
        let probe = dir.join(format!(".wp-{}", rnd_id(16)));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)?;
        let ours = file.metadata()?.uid();
        std::fs::remove_file(&probe)?;
        if found.uid() != ours || found.mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is open to other users", dir.display()),
            ));
        }
    }
    Ok(())
}

/// The body of raw request bytes when it is binary (its text view would
/// lose bytes), else `None`. Used where the exact wire bytes are at hand,
/// so a saved entry keeps its own body instead of a lookup by text.
pub fn binary_body_of_raw(raw: &[u8]) -> Option<Vec<u8>> {
    let start = body_start(raw)?;
    let body = &raw[start..];
    (!body.is_empty() && std::str::from_utf8(body).is_err()).then(|| body.to_vec())
}

/// Remember `raw`'s body when its text form would lose bytes.
pub fn remember_binary_body(raw: &[u8]) {
    remember_body(raw, false);
}

/// As [`remember_binary_body`], for a body the user is editing: it takes the
/// place of the one before the last change.
pub fn remember_edited_body(raw: &[u8]) {
    remember_body(raw, true);
}

fn remember_body(raw: &[u8], edited: bool) {
    let Some(start) = body_start(raw) else { return };
    let body = &raw[start..];
    // Text that itself holds U+FFFD is remembered too: without an entry of
    // its own, a lookup would hand it the bytes of a binary body that reads
    // the same.
    if body.is_empty() || std::str::from_utf8(body).is_ok_and(|t| !t.contains('\u{fffd}')) {
        return;
    }
    let text = String::from_utf8_lossy(body).into_owned();
    let head = raw[..start].to_vec();
    let mut known = BINARY_BODIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The same head and text: this capture replaces the earlier one.
    known.retain(|k| !(k.head == head && (k.text == text || edited && k.edited)));
    known.push_back(BinaryBody {
        head,
        text,
        body: body.to_vec(),
        edited,
    });
    let mut bytes: usize = known.iter().map(BinaryBody::size).sum();
    while known.len() > BINARY_BODIES_MAX_ENTRIES
        || (bytes > BINARY_BODIES_MAX_BYTES && known.len() > 1)
    {
        if let Some(old) = known.pop_front() {
            bytes -= old.size();
        }
    }
}

/// The remembered entry for `request` (editor text as bytes), when its body
/// is the lossy view of a binary body that was captured: the newest entry
/// whose head is the request's own head, else the newest for that body text.
fn lookup_binary_body(request: &[u8]) -> Option<(usize, Vec<u8>)> {
    let start = body_start(request)?;
    let text = std::str::from_utf8(&request[start..]).ok()?;
    if !text.contains('\u{fffd}') {
        return None;
    }
    let known = BINARY_BODIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let same_text = || known.iter().rev().filter(|k| k.text == text);
    same_text()
        .find(|k| k.head == request[..start])
        .or_else(|| same_text().next())
        .map(|k| (start, k.body.clone()))
}

/// The remembered bytes of `request`'s body, when its text is the lossy view
/// of a binary body that was captured. Used to store those bytes with a
/// saved tab, so they survive a restart.
pub fn binary_body_of(request: &[u8]) -> Option<Vec<u8>> {
    lookup_binary_body(request).map(|(_, body)| body)
}

/// `request` (editor text as bytes) with a remembered binary body put back.
pub fn restore_binary_body(request: &[u8]) -> Vec<u8> {
    match lookup_binary_body(request) {
        Some((start, body)) => [&request[..start], body.as_slice()].concat(),
        None => request.to_vec(),
    }
}

/// Java's `Matcher.replaceAll` replacement syntax in the `regex` crate's:
/// `$n` takes as many digits as name an existing group (`$1abc` is group 1
/// then "abc", where the crate would read a group named "1abc"), `\x` is a
/// literal x, `${name}` stays.
pub fn java_replacement(rep: &str, groups: usize) -> String {
    let b: Vec<char> = rep.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\\' if i + 1 < b.len() => {
                if b[i + 1] == '$' {
                    out.push_str("$$");
                } else {
                    out.push(b[i + 1]);
                }
                i += 2;
            }
            '$' if i + 1 < b.len() && b[i + 1].is_ascii_digit() => {
                let mut n = b[i + 1].to_digit(10).unwrap_or(0) as usize;
                let mut j = i + 2;
                while j < b.len() && b[j].is_ascii_digit() {
                    let next = n * 10 + b[j].to_digit(10).unwrap_or(0) as usize;
                    if next >= groups {
                        break;
                    }
                    n = next;
                    j += 1;
                }
                out.push_str(&format!("${{{n}}}"));
                i = j;
            }
            '$' if i + 1 < b.len() && b[i + 1] == '{' => {
                out.push('$');
                i += 1;
            }
            '$' => {
                out.push_str("$$");
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// burp.Zc1o, the URL-parameter encoder (URL / body parameters, cookies and
/// parameter names): space " # % & + , / : ; < = > ? \ ^ ` { | } and every
/// byte outside printable ASCII are percent-encoded. Its "leave as is" set
/// (Zc1o.Zr) is configuration Burp fills at runtime; WebProbe assumes it
/// empty. Used for the new point kinds and for nested content; the existing
/// kinds keep [`encode_query_payload`].
pub fn encode_url_param(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let special = matches!(
            b,
            b' ' | b'"'
                | b'#'
                | b'%'
                | b'&'
                | b'+'
                | b','
                | b'/'
                | b':'
                | b';'
                | b'<'
                | b'='
                | b'>'
                | b'?'
                | b'\\'
                | b'^'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
        );
        if special || !(0x21..0x7f).contains(&b) {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

#[cfg(test)]
mod next_at_tests {
    use super::{NextAt, find_ci};

    #[test]
    fn a_kept_place_answers_until_it_is_passed() {
        let calls = std::cell::Cell::new(0);
        let text = b"..x...x...";
        let mut next = NextAt::new(|from| {
            calls.set(calls.get() + 1);
            (from..text.len()).find(|&i| text[i] == b'x')
        });
        let all: Vec<_> = (0..text.len()).map(|i| next.at(i)).collect();
        let want: Vec<_> = (0..text.len())
            .map(|i| (i..text.len()).find(|&k| text[k] == b'x'))
            .collect();
        assert_eq!(all, want);
        assert_eq!(calls.get(), 3, "once per place, and once for none left");
        // A step back asks again.
        assert_eq!(next.at(0), Some(2));
    }

    #[test]
    fn find_ci_gives_the_place_in_the_text_itself() {
        assert_eq!(find_ci("é</ScRipt>", "</script"), Some(2));
        assert_eq!(find_ci("</scrip", "</script"), None);
    }
}

#[cfg(test)]
mod private_write_tests {
    use super::write_private_atomic;

    #[cfg(unix)]
    #[test]
    fn a_private_directory_is_0700_and_an_open_one_is_refused() {
        use super::private_dir;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wp-private-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // Again: it is this user's, and the check leaves nothing in it.
        private_dir(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_dir(&dir).is_err());
        // Nor is a link to a directory taken for one.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(private_dir(&link).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Session tokens are saved privately, atomically, and never through a
    /// symlink.
    #[test]
    fn a_private_write_is_0600_replaces_symlinks_and_keeps_the_old_file_on_failure() {
        let dir = std::env::temp_dir().join(format!("wp-private-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tokens.txt");
        write_private_atomic(&file, b"one\n").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"one\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Replacing an existing file works.
        write_private_atomic(&file, b"two\n").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two\n");
        // A symlink at the path is replaced; its target is not written.
        #[cfg(unix)]
        {
            let victim = dir.join("victim");
            std::fs::write(&victim, b"keep").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            write_private_atomic(&link, b"secret\n").unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            assert_eq!(std::fs::read(&link).unwrap(), b"secret\n");
            assert!(
                !std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
        // A failure (the destination is a directory) leaves the old data
        // and no temp file behind.
        let target = dir.join("is-a-dir");
        std::fs::create_dir(&target).unwrap();
        assert!(write_private_atomic(&target, b"x").is_err());
        assert!(target.is_dir());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // A very long destination name does not make the temp name too long,
        // and a taken temp name is not an error.
        let long = dir.join("n".repeat(240));
        write_private_atomic(&long, b"long").unwrap();
        assert_eq!(std::fs::read(&long).unwrap(), b"long");
        for i in 0..3 {
            write_private_atomic(&dir.join(format!("again-{i}")), b"x").unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Command-line arguments with `--name=value` split into `--name`, `value`,
/// as Burp writes its flags (`--project-file=/path/project.burp`). Words
/// that do not start with `--`, and `--` itself, are kept as given; a word
/// after a bare `--` is never split.
pub fn split_flag_values(args: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut literal = false;
    for a in args {
        if literal || a == "--" {
            literal = true;
            out.push(a);
            continue;
        }
        match a.strip_prefix("--").and_then(|rest| rest.split_once('=')) {
            Some((name, value)) if !name.is_empty() => {
                out.push(format!("--{name}"));
                out.push(value.to_string());
            }
            _ => out.push(a),
        }
    }
    out
}

#[cfg(test)]
mod split_flag_values_tests {
    use super::split_flag_values;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn burp_style_flags_are_split_at_the_first_equals() {
        assert_eq!(
            split_flag_values(s(&[
                "--project-file=/tmp/a b.burp",
                "--config-file",
                "c.json",
                "--header=X-A=1",
                "http://h/?q=1",
                "--unpause-spider-and-scanner",
                "--",
                "--not=split",
            ])),
            s(&[
                "--project-file",
                "/tmp/a b.burp",
                "--config-file",
                "c.json",
                "--header",
                "X-A=1",
                "http://h/?q=1",
                "--unpause-spider-and-scanner",
                "--",
                "--not=split",
            ])
        );
        assert_eq!(
            split_flag_values(s(&["--=x", "-a=b"])),
            s(&["--=x", "-a=b"])
        );
    }
}

#[cfg(test)]
mod is_absolute_url_tests {
    use super::is_absolute_url;

    #[test]
    fn a_url_in_the_query_does_not_make_a_path_absolute() {
        assert!(is_absolute_url("https://a.test/x"));
        assert!(is_absolute_url("HTTP://a.test"));
        assert!(!is_absolute_url("/profile?website=https://example.com/x"));
        assert!(!is_absolute_url("go?next=http://x/"));
        assert!(!is_absolute_url("#u=http://x"));
        assert!(!is_absolute_url("/a"));
    }
}

/// Turn each "(s)" in a finished message into "" or "s", by the count that
/// stands before it: "1 issue(s)" is "1 issue", "3 issue(s)" is "3 issues".
/// The count is the nearest whole number before the "(s)" (so "2 active and
/// 1 passive scan check(s)" is singular); with no number before it, plural.
pub fn plurals(text: impl Into<String>) -> String {
    let text = text.into();
    if !text.contains("(s)") {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("(s)") {
        let before = &rest[..at];
        out.push_str(before);
        // The nearest run of digits in everything written so far.
        let bytes = out.as_bytes();
        let end = bytes.iter().rposition(u8::is_ascii_digit).map(|i| i + 1);
        let one = end.is_some_and(|end| {
            let start = bytes[..end]
                .iter()
                .rposition(|b| !b.is_ascii_digit())
                .map_or(0, |i| i + 1);
            // "1", but not the tail of "1.1", "2,001" or "0x1".
            &out[start..end] == "1"
                && !(start > 0
                    && matches!(bytes[start - 1], b'.' | b',' | b'x')
                    && start > 1
                    && bytes[start - 2].is_ascii_alphanumeric())
        });
        if !one {
            out.push('s');
        }
        rest = &rest[at + 3..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod plurals_tests {
    use super::plurals;

    #[test]
    fn the_count_before_decides() {
        assert_eq!(plurals("Deleted 1 item(s)"), "Deleted 1 item");
        assert_eq!(plurals("Deleted 3 item(s)"), "Deleted 3 items");
        assert_eq!(plurals("Deleted 0 item(s)"), "Deleted 0 items");
        assert_eq!(plurals("Deleted 11 item(s)"), "Deleted 11 items");
        assert_eq!(plurals("21 row(s)"), "21 rows");
    }

    #[test]
    fn each_noun_takes_its_own_count() {
        assert_eq!(
            plurals("1 request(s), 2 issue(s), 1 Repeater tab(s); saved today; 4 KB"),
            "1 request, 2 issues, 1 Repeater tab; saved today; 4 KB"
        );
        assert_eq!(
            plurals("2 active and 1 passive scan check(s)"),
            "2 active and 1 passive scan check"
        );
    }

    #[test]
    fn a_decimal_or_grouped_number_is_not_one() {
        assert_eq!(plurals("2,001 row(s)"), "2,001 rows");
        assert_eq!(plurals("took 0.1 second(s)"), "took 0.1 seconds");
    }

    #[test]
    fn text_without_the_marker_or_a_count_is_left_readable() {
        assert_eq!(plurals("nothing to do"), "nothing to do");
        assert_eq!(plurals("item(s) removed"), "items removed");
    }
}
