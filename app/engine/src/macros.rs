// Macros: recorded request sequences replayed by session handling.
//
// A macro is kept as text so it can be read and edited directly. One request
// is a macro on its own (the original format). Several requests are separated
// by step lines:
//
//     ### https derive=csrf,token
//     POST /login HTTP/1.1
//     Host: app.test
//
//     user=a&csrf=placeholder
//
// `https` sends the step over TLS. `derive=` lists parameters whose values
// are taken from a prior response (Burp's "Derive from prior response"): a
// hidden form field, a JSON value or a Set-Cookie of that name replaces the
// parameter in this step's query string, form body or JSON body. `csrf`
// reads the previous step's response, `csrf@1` step 1's. `preset=user:bob`
// sets a parameter to a fixed value (Burp's "Use preset value"; no spaces).
// `nocookies` sends the step without the session cookie jar's cookies and
// `noaccept` keeps its response's cookies out of the jar (Burp's two per-item
// cookie switches, both on by default).
// `capture=token:expression` takes a value from this step's response (Burp's
// custom parameter): what the expression's first group matches, or all it
// matches without a group. A later `derive=token`, `{token}` in a session
// rule and the request a rule updates after the macro read it by its name,
// before a field, member or cookie of that name. `(?i)` ignores case, and
// blanks, `,` and `%` are written as %XX.
//
// A body stands as it is sent, with its own line ends; the line feed before
// the next step line is not part of it. A body line that would read as a step
// line has a backslash before its `###`.

use crate::plain::plain;

/// One request of a macro.
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    /// The request with CRLF line ends and a terminated head.
    pub request: Vec<u8>,
    pub https: bool,
    /// Parameters filled from a prior response (Burp's "Derive from prior
    /// response"): the name, and the 1-based number of the step whose
    /// response is read, or None for the step just before this one.
    pub derive: Vec<(String, Option<usize>)>,
    /// Parameters set to a fixed value (Burp's "Use preset value").
    pub preset: Vec<(String, String)>,
    /// Burp's per-item "Use cookies from the session handling cookie jar".
    pub use_cookies: bool,
    /// Burp's per-item "Add cookies received in responses to the session
    /// handling cookie jar".
    pub accept_cookies: bool,
    /// Burp's custom parameters: a name, and the expression that finds its
    /// value in this step's response.
    pub capture: Vec<(String, String)>,
}

/// A step's response with the values its custom parameters took from it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    /// The response as [`plain`] gives it.
    pub response: Vec<u8>,
    pub captured: Vec<(String, String)>,
}

impl Answer {
    pub fn of(step: &Step, response: &[u8]) -> Self {
        let response = plain(response);
        let mut captured = Vec::new();
        if !step.capture.is_empty() {
            let text = String::from_utf8_lossy(&response);
            for (name, expression) in &step.capture {
                if let Some(value) = capture(&text, expression) {
                    captured.push((name.clone(), value));
                }
            }
        }
        Self { response, captured }
    }

    /// The custom parameter `name`, else [`extract_value`].
    pub fn value(&self, name: &str) -> Option<String> {
        self.captured
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .or_else(|| extract_value(&self.response, name))
    }
}

/// A response no custom parameters were looked for in.
impl From<&[u8]> for Answer {
    fn from(response: &[u8]) -> Self {
        Self {
            response: plain(response),
            captured: Vec::new(),
        }
    }
}

/// What a custom parameter's expression finds in a response's text. An empty
/// or invalid expression finds nothing.
fn capture(text: &str, expression: &str) -> Option<String> {
    if expression.is_empty() {
        return None;
    }
    let found = regex::Regex::new(expression).ok()?.captures(text)?;
    let value = found.get(1).or_else(|| found.get(0))?;
    Some(value.as_str().to_string())
}

const STEP_MARK: &str = "###";

/// The lines of a request's head without their line ends, whether one of them
/// ended in CRLF, and the body.
fn split_head(text: &str) -> (Vec<&str>, bool, &str) {
    let mut lines = Vec::new();
    let mut crlf = false;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        at += line.len();
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare.is_empty() {
            break;
        }
        crlf |= line.ends_with("\r\n");
        lines.push(bare);
    }
    (lines, crlf, &text[at..])
}

/// The request a text stands for. `closed` says that a line feed was put
/// after the body to end it.
fn normalise(text: &str, closed: bool) -> Vec<u8> {
    let (lines, crlf, body) = split_head(text.trim_start_matches(['\r', '\n']));
    let mut out = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    let body = body_of(&out, body, crlf, closed);
    out.extend_from_slice(body.as_bytes());
    out
}

/// `body` without the line ends that only separate it from what follows in
/// the text. A Content-Length that leaves nothing but line ends out says
/// where the body ends. Without one, line feeds at the end were typed, and a
/// CRLF belongs to the body unless the whole text has such line ends.
fn body_of<'a>(head: &[u8], body: &'a str, crlf: bool, closed: bool) -> &'a str {
    use webprobe_support::util;
    let mut body = body;
    if closed && crlf {
        body = body.strip_suffix("\r\n").unwrap_or(body);
    } else if closed && !body.ends_with("\r\n") {
        body = body.strip_suffix('\n').unwrap_or(body);
    }
    let headers = util::parse_http(head).headers;
    if let Some(length) =
        util::get_header(&headers, "Content-Length").and_then(|v| v.trim().parse::<usize>().ok())
        && let Some(rest) = body.get(length..)
        && rest.bytes().all(|b| matches!(b, b'\r' | b'\n'))
    {
        return &body[..length];
    }
    if crlf && util::get_header(&headers, "Transfer-Encoding").is_none() {
        return body.trim_end_matches(['\r', '\n']);
    }
    while body.ends_with('\n') && !body.ends_with("\r\n") {
        body = &body[..body.len() - 1];
    }
    body
}

/// The line reads as a step line, or would without its backslashes.
fn looks_like_a_step(line: &str) -> bool {
    line.trim_start_matches('\\').starts_with(STEP_MARK)
}

/// A request below its step line, ended with a line feed.
fn block(mark: &str, request: &[u8]) -> String {
    let text = String::from_utf8_lossy(request);
    let (lines, _, body) = split_head(&text);
    let mut out = format!("{mark}\n{}\n", lines.join("\n"));
    if !body.is_empty() {
        out.push('\n');
        for line in body.split_inclusive('\n') {
            if looks_like_a_step(line) {
                out.push('\\');
            }
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// The options on a step line: `https`, `derive=a,b@1`, `preset=name:value`,
/// `nocookies`, `noaccept`. Unknown words are ignored.
fn step_options(rest: &str) -> Step {
    let mut s = Step {
        request: Vec::new(),
        https: false,
        derive: Vec::new(),
        preset: Vec::new(),
        use_cookies: true,
        accept_cookies: true,
        capture: Vec::new(),
    };
    for word in rest.split_whitespace() {
        if word.eq_ignore_ascii_case("https") {
            s.https = true;
        } else if word.eq_ignore_ascii_case("nocookies") {
            s.use_cookies = false;
        } else if word.eq_ignore_ascii_case("noaccept") {
            s.accept_cookies = false;
        } else if let Some(list) = word.strip_prefix("derive=") {
            for item in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                let (name, at) = match item.rsplit_once('@') {
                    Some((n, i)) if i.parse::<usize>().is_ok_and(|i| i > 0) => (n, i.parse().ok()),
                    _ => (item, None),
                };
                s.derive.push((name.to_string(), at));
            }
        } else if let Some(list) = word.strip_prefix("preset=") {
            for item in list.split(',').filter(|n| !n.is_empty()) {
                if let Some((name, value)) = item.split_once(':') {
                    s.preset.push((name.to_string(), percent_decode(value)));
                }
            }
        } else if let Some(list) = word.strip_prefix("capture=") {
            for item in list.split(',') {
                if let Some((name, expression)) = item.split_once(':') {
                    s.capture
                        .push((percent_decode(name), percent_decode(expression)));
                }
            }
        }
    }
    s
}

/// `%XX` sequences decoded (a preset value in the text form carries spaces
/// and commas that way); invalid sequences stay as written.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A preset value as the text form writes it: `%`, `,`, whitespace and
/// control characters are percent-encoded so the step line stays one word.
fn percent_encode_preset(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if (ch as u32) <= 0x20 || ch == ',' || ch == '%' || ch == '\u{7f}' {
            out.push_str(&format!("%{:02X}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Where `name` sits in `request`, as Burp's macro parameter types name it,
/// with its current value: the query string (`url`), a URL-encoded form body
/// (`body_url_encoded`) or a JSON body member (`json`). None when the
/// request does not carry it in any of those.
pub fn param_location(request: &[u8], name: &str) -> Option<(&'static str, String)> {
    let parts = webprobe_support::util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let head = String::from_utf8_lossy(&request[..head_len]);
    let pair_value = |pairs: &str| {
        pairs.split('&').find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k == name).then(|| v.to_string())
        })
    };
    if let Some(target) = head.lines().next().and_then(|l| l.split(' ').nth(1))
        && let Some((_, query)) = target.split_once('?')
        && let Some(v) = pair_value(query)
    {
        return Some(("url", v));
    }
    let ct = webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let media = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let body = String::from_utf8_lossy(&request[head_len..]);
    if media == "application/x-www-form-urlencoded" {
        return pair_value(&body).map(|v| ("body_url_encoded", v));
    }
    if media == "application/json" || media.ends_with("+json") {
        let json: serde_json::Value = serde_json::from_str(&body).ok()?;
        return json.get(name).map(|v| {
            (
                "json",
                v.as_str().map_or_else(|| v.to_string(), str::to_string),
            )
        });
    }
    None
}

/// The parameters a macro step can set in `request`, in order and without
/// repeats: the query string's, then a URL-encoded form body's or a JSON
/// body's top-level members.
pub fn param_names(request: &[u8]) -> Vec<String> {
    let parts = webprobe_support::util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let head = String::from_utf8_lossy(&request[..head_len]);
    let mut names: Vec<String> = Vec::new();
    let mut add = |n: &str| {
        if !n.is_empty() && !names.iter().any(|x| x == n) {
            names.push(n.to_string());
        }
    };
    let mut pairs = |text: &str| {
        for p in text.split('&') {
            add(p.split_once('=').map_or(p, |(k, _)| k));
        }
    };
    if let Some(target) = head.lines().next().and_then(|l| l.split(' ').nth(1))
        && let Some((_, query)) = target.split_once('?')
    {
        pairs(query);
    }
    let ct = webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let media = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let body = String::from_utf8_lossy(&request[head_len..]);
    if media == "application/x-www-form-urlencoded" {
        pairs(body.trim());
    } else if (media == "application/json" || media.ends_with("+json"))
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&body)
    {
        for k in map.keys() {
            add(k);
        }
    }
    names
}

/// A macro's steps as its text form.
pub fn to_text(steps: &[Step]) -> String {
    steps.iter().map(step_block).collect()
}

/// A whole step in the text form: its step line and request.
pub fn step_block(step: &Step) -> String {
    let mut mark = String::from(STEP_MARK);
    if step.https {
        mark.push_str(" https");
    }
    if !step.derive.is_empty() {
        let list: Vec<String> = step
            .derive
            .iter()
            .map(|(n, at)| match at {
                Some(i) => format!("{n}@{i}"),
                None => n.clone(),
            })
            .collect();
        mark.push_str(&format!(" derive={}", list.join(",")));
    }
    if !step.preset.is_empty() {
        let list: Vec<String> = step
            .preset
            .iter()
            .map(|(n, v)| format!("{n}:{}", percent_encode_preset(v)))
            .collect();
        mark.push_str(&format!(" preset={}", list.join(",")));
    }
    if !step.use_cookies {
        mark.push_str(" nocookies");
    }
    if !step.accept_cookies {
        mark.push_str(" noaccept");
    }
    if !step.capture.is_empty() {
        let list: Vec<String> = step
            .capture
            .iter()
            .map(|(n, e)| {
                let name = percent_encode_preset(n).replace(':', "%3A");
                format!("{name}:{}", percent_encode_preset(e))
            })
            .collect();
        mark.push_str(&format!(" capture={}", list.join(",")));
    }
    block(&mark, &step.request)
}

/// The steps of a macro text. Text without a step line is one plain step.
pub fn parse(text: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut current: Option<(Step, String)> = None;
    let mut plain = String::new();
    let finish = |current: Option<(Step, String)>, steps: &mut Vec<Step>| {
        if let Some((mut s, body)) = current
            && !body.trim().is_empty()
        {
            s.request = normalise(&body, true);
            steps.push(s);
        }
    };
    let mut marked = false;
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix(STEP_MARK) {
            marked = true;
            finish(current.take(), &mut steps);
            current = Some((step_options(rest), String::new()));
            continue;
        }
        let line = line
            .strip_prefix('\\')
            .filter(|rest| looks_like_a_step(rest))
            .unwrap_or(line);
        match &mut current {
            Some((_, body)) => body.push_str(line),
            None => plain.push_str(line),
        }
    }
    finish(current, &mut steps);
    if !plain.trim().is_empty() {
        // Text before the first step line (or with none) is the first step.
        let mut s = step_options("");
        s.request = normalise(&plain, marked);
        steps.insert(0, s);
    }
    steps
}

/// The text block for one recorded request, ready to append to a macro.
pub fn step_text(request: &[u8], https: bool, derive: &[String]) -> String {
    let mut mark = String::from(STEP_MARK);
    if https {
        mark.push_str(" https");
    }
    if !derive.is_empty() {
        mark.push_str(&format!(" derive={}", derive.join(",")));
    }
    block(&mark, request)
}

/// The value of `name` in a response: a Set-Cookie of that name, a form
/// field (`name="x" ... value="v"` in either attribute order) or a JSON
/// string or number member. A field and a string are given as what they stand
/// for, without the character references of HTML and the escapes of JSON.
pub fn extract_value(response: &[u8], name: &str) -> Option<String> {
    find_value(response, name).map(|found| found.value)
}

/// What [`extract_value`] found.
pub(crate) struct Found {
    /// As it stands in the response.
    pub written: String,
    pub value: String,
}

/// [`extract_value`], with the value also as the response writes it.
pub(crate) fn find_value(response: &[u8], name: &str) -> Option<Found> {
    use webprobe_support::util::html_decode;
    let as_is = |text: &str| Found {
        written: text.to_string(),
        value: text.to_string(),
    };
    let parts = webprobe_support::util::parse_http(response);
    for (k, v) in &parts.headers {
        if k.eq_ignore_ascii_case("Set-Cookie")
            && let Some((n, val)) = v.split(';').next().and_then(|nv| nv.split_once('='))
            && n.trim() == name
        {
            return Some(as_is(val.trim()));
        }
    }
    let body =
        String::from_utf8_lossy(&response[parts.head_len.min(response.len())..]).into_owned();
    // Match complete attributes, not suffixes such as data-name or field-name
    // prefixes such as csrf_backup. Consume quoted values as a whole so an
    // attribute-looking string inside another value is never a field name.
    let inputs = regex::Regex::new(r#"(?is)<input(?:\s(?:[^>"']|"[^"]*"|'[^']*')*|/?)>"#).ok()?;
    let attrs =
        regex::Regex::new(r#"(?is)([^\s=<>/]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok()?;
    for input in inputs.find_iter(&body) {
        let mut field_name = None;
        let mut field_value = None;
        for attr in attrs.captures_iter(input.as_str()) {
            let value = attr
                .get(2)
                .or_else(|| attr.get(3))
                .map(|v| v.as_str())
                .or_else(|| {
                    // WHATWG: a slash before `>` in an unquoted value is part of it.
                    attr.get(4).map(|v| v.as_str())
                });
            if attr[1].eq_ignore_ascii_case("name") && field_name.is_none() {
                field_name = value;
            } else if attr[1].eq_ignore_ascii_case("value") && field_value.is_none() {
                field_value = value;
            }
        }
        if field_name.is_some_and(|n| n == name || html_decode(n) == name)
            && let Some(value) = field_value
        {
            return Some(Found {
                written: value.to_string(),
                value: html_decode(value),
            });
        }
    }
    let n = regex::escape(name);
    let first = |pattern: &str| {
        let found = regex::Regex::new(pattern).ok()?.captures(&body)?;
        Some(found[1].to_string())
    };
    if let Some(written) = first(&format!(r#""{n}"\s*:\s*"((?:[^"\\]|\\.)*)""#)) {
        let value =
            serde_json::from_str(&format!("\"{written}\"")).unwrap_or_else(|_| written.clone());
        return Some(Found { written, value });
    }
    first(&format!(r#""{n}"\s*:\s*(-?[0-9][0-9.eE+-]*|true|false)"#)).map(|text| as_is(&text))
}

/// A derived value as Burp writes it into the request a session-handling
/// macro updates (#894, Burp Suite Professional 2026.7.3, 2026-12-09):
/// `A-Z a-z 0-9 * - . _ @` stay as they are, a space becomes `+`, and
/// every other byte becomes lowercase `%xx`.
pub(crate) fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_' | b'@') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

fn replace_pair(pairs: &str, name: &str, value: &str) -> Option<String> {
    let mut hit = false;
    let out: Vec<String> = pairs
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((n, _)) if n == name => {
                hit = true;
                format!("{n}={}", url_encode(value))
            }
            _ => p.to_string(),
        })
        .collect();
    hit.then(|| out.join("&"))
}

/// The media type a request names, without its parameters, in lower case.
fn media_type(parts: &webprobe_support::util::HttpParts) -> String {
    webprobe_support::util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn is_json_type(media_type: &str) -> bool {
    media_type == "application/json"
        || media_type
            .strip_prefix("application/")
            .and_then(|subtype| subtype.strip_suffix("+json"))
            .is_some_and(|prefix| !prefix.is_empty())
}

/// A JSON member `name` with a string, number, true, false or null: group 1
/// is what stands before the value, group 2 the value.
fn json_member(name: &str) -> Option<regex::Regex> {
    let n = regex::escape(name);
    regex::Regex::new(&format!(
        r#"("{n}"\s*:\s*)("(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*|true|false|null)"#
    ))
    .ok()
}

/// The values parameter `name` has in `request`, as they are written, in the
/// places [`substitute_param`] would set it.
pub fn param_values(request: &[u8], name: &str) -> Vec<String> {
    fn named(text: &str, name: &str) -> Vec<String> {
        text.split('&')
            .filter_map(|p| p.split_once('='))
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v.to_string())
            .collect()
    }
    let parts = webprobe_support::util::parse_http(request);
    let mut out = parts
        .path
        .split_once('?')
        .map_or_else(Vec::new, |(_, query)| named(query, name));
    let body = String::from_utf8_lossy(&request[parts.head_len.min(request.len())..]);
    let media = media_type(&parts);
    if media == "application/x-www-form-urlencoded" {
        out.extend(named(&body, name));
    } else if is_json_type(&media)
        && let Some(c) = json_member(name).and_then(|re| re.captures(&body))
    {
        out.push(c[2].to_string());
    }
    out
}

/// The request with parameter `name` set to `value`: in the query string, a
/// form-encoded body or a JSON body, wherever it occurs. Body substitution
/// requires application/x-www-form-urlencoded, application/json or an
/// application/*+json media type (parameters and case are ignored).
/// Content-Length is corrected only when the body changes. Non-UTF-8 headers
/// or eligible bodies are preserved, with a `macro.substitution.skipped` event.
/// Unchanged when the request has no such parameter.
pub fn substitute_param(request: &[u8], name: &str, value: &str) -> Vec<u8> {
    let parts = webprobe_support::util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let Ok(head) = std::str::from_utf8(&request[..head_len]) else {
        // These bytes may be intentional in a security testing tool. Never
        // silently replace them with UTF-8 replacement characters.
        tracing::warn!(target: "webprobe", event_code = "macro.substitution.skipped", reason = "request headers are not UTF-8", "Macro parameter substitution skipped");
        return request.to_vec();
    };
    let original_body = &request[head_len..];
    let mut body = std::borrow::Cow::Borrowed(original_body);
    let mut head_out = head.to_string();
    // Query string in the request line.
    if let Some(line_end) = head.find("\r\n") {
        let line = &head[..line_end];
        let mut words = line.splitn(3, ' ');
        if let (Some(method), Some(target), Some(version)) =
            (words.next(), words.next(), words.next())
            && let Some((path, query)) = target.split_once('?')
            && let Some(q) = replace_pair(query, name, value)
        {
            head_out = format!("{method} {path}?{q} {version}{}", &head[line_end..]);
        }
    }
    let media_type = media_type(&parts);
    let is_form = media_type == "application/x-www-form-urlencoded";
    let is_json = is_json_type(&media_type);
    if is_form || is_json {
        if let Ok(body_text) = std::str::from_utf8(original_body) {
            if is_json {
                if let Some(re) = json_member(name) {
                    let quoted =
                        serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""));
                    if let std::borrow::Cow::Owned(replaced) = re
                        .replace(body_text, |c: &regex::Captures| {
                            format!("{}{}", &c[1], quoted)
                        })
                    {
                        body = std::borrow::Cow::Owned(replaced.into_bytes());
                    }
                }
            } else if !body_text.is_empty()
                && let Some(replaced) = replace_pair(body_text, name, value)
            {
                body = std::borrow::Cow::Owned(replaced.into_bytes());
            }
        } else {
            tracing::warn!(target: "webprobe", event_code = "macro.substitution.skipped", reason = "eligible request body is not UTF-8", "Macro parameter substitution skipped");
        }
    }
    let body_changed = body.as_ref() != original_body;
    let mut out = head_out.into_bytes();
    out.extend_from_slice(&body);
    if body_changed
        && webprobe_support::util::get_header(&parts.headers, "Content-Length").is_some()
    {
        out = webprobe_support::util::replace_or_add_header(
            &out,
            "Content-Length",
            &body.len().to_string(),
        );
    }
    out
}

/// The request to send for `step`, given the previous step's response, and
/// the values that were derived (name, value).
pub fn prepare(step: &Step, previous: Option<&[u8]>) -> (Vec<u8>, Vec<(String, String)>) {
    let previous = previous.map(Answer::from);
    let prior: Vec<Option<&Answer>> = previous.iter().map(Some).collect();
    prepare_with(step, &prior)
}

/// [`prepare`] with every earlier step's response, in order (None for a
/// step that got none): `name` reads the last one, `name@N` step N's.
/// Preset values are set after the derived ones.
pub fn prepare_with(step: &Step, prior: &[Option<&Answer>]) -> (Vec<u8>, Vec<(String, String)>) {
    let mut request = step.request.clone();
    let mut filled = Vec::new();
    for (name, at) in &step.derive {
        let source = match at {
            Some(n) => prior.get(n - 1).copied().flatten(),
            None => prior.last().copied().flatten(),
        };
        if let Some(value) = source.and_then(|r| r.value(name)) {
            request = substitute_param(&request, name, &value);
            filled.push((name.clone(), value));
        }
    }
    for (name, value) in &step.preset {
        request = substitute_param(&request, name, value);
        filled.push((name.clone(), value.clone()));
    }
    (request, filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    fn answer(response: &[u8]) -> Answer {
        Answer::of(&step_options(""), response)
    }

    /// Burp's custom parameters: found by expression, read before a field of
    /// the same name, and kept by the text form whatever they contain.
    #[test]
    fn a_step_captures_values_from_its_response_by_expression() {
        let mut step = step_options("");
        step.request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        step.capture = vec![
            ("token".into(), r"data-token='([^']*)'".into()),
            ("odd: name,%".into(), r"(?i)X-ID: \d{1,4}%?".into()),
            ("none".into(), "absent".into()),
            ("bad".into(), "(".into()),
            (String::new(), String::new()),
        ];
        let back = parse(&step_block(&step));
        assert_eq!(back, [step.clone()], "{}", step_block(&step));

        let response = b"HTTP/1.1 200 OK\r\nx-id: 1234\r\n\r\n\
            <input name=token value=field><b data-token='from page'>";
        let got = Answer::of(&step, response);
        assert_eq!(got.value("token").as_deref(), Some("from page"));
        assert_eq!(got.value("odd: name,%").as_deref(), Some("x-id: 1234"));
        assert_eq!(got.value("none").or(got.value("bad")), None);
        assert_eq!(got.captured.len(), 2);

        let next = step_options("derive=token");
        let next = Step {
            request: b"GET /?token=old HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
            ..next
        };
        let (sent, _) = prepare_with(&next, &[Some(&got)]);
        assert!(
            text(&sent).starts_with("GET /?token=from+page "),
            "{}",
            text(&sent)
        );
    }

    #[test]
    fn param_names_lists_query_form_and_json_members_once() {
        let form = b"POST /login?next=%2F&user=x HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&csrf=1&flag";
        assert_eq!(param_names(form), ["next", "user", "csrf", "flag"]);
        let json = b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"token\":\"t\",\"n\":1}";
        let mut got = param_names(json);
        got.sort();
        assert_eq!(got, ["n", "token"]);
        assert!(param_names(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").is_empty());
    }

    #[test]
    fn steps_written_as_text_parse_back_the_same() {
        let src = "### https derive=csrf@1 preset=user:bob%20b nocookies\nPOST /login HTTP/1.1\nHost: a\n\nuser=a&csrf=1\n### noaccept\nGET /home HTTP/1.1\nHost: a\n";
        let steps = parse(src);
        assert_eq!(steps.len(), 2);
        assert_eq!(parse(&to_text(&steps)), steps);
    }

    #[test]
    fn plain_text_is_one_step_and_marked_text_splits() {
        let single = parse("GET /login HTTP/1.1\nHost: app.test\n");
        assert_eq!(single.len(), 1);
        assert_eq!(
            text(&single[0].request),
            "GET /login HTTP/1.1\r\nHost: app.test\r\n\r\n"
        );
        assert!(!single[0].https && single[0].derive.is_empty());

        let multi = parse(
            "### \nGET /form HTTP/1.1\nHost: app.test\n\n### https derive=csrf,token\nPOST /login HTTP/1.1\nHost: app.test\nContent-Length: 13\n\nuser=a&csrf=x\n",
        );
        assert_eq!(multi.len(), 2);
        assert_eq!(
            text(&multi[0].request),
            "GET /form HTTP/1.1\r\nHost: app.test\r\n\r\n"
        );
        assert!(multi[1].https);
        assert_eq!(
            multi[1].derive,
            [("csrf".to_string(), None), ("token".to_string(), None)]
        );
        assert_eq!(
            text(&multi[1].request),
            "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 13\r\n\r\nuser=a&csrf=x"
        );
        assert!(parse("  \n\n").is_empty());
    }

    #[test]
    fn recorded_steps_round_trip_through_the_text_form() {
        let req = b"POST /a?x=1 HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nb=2";
        let mut macro_text = String::new();
        macro_text.push_str(&step_text(
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            false,
            &[],
        ));
        macro_text.push_str(&step_text(req, true, &["b".to_string()]));
        let steps = parse(&macro_text);
        assert_eq!(steps.len(), 2);
        assert_eq!(
            steps[1],
            Step {
                request: req.to_vec(),
                https: true,
                derive: vec![("b".into(), None)],
                preset: Vec::new(),
                use_cookies: true,
                accept_cookies: true,
                capture: Vec::new(),
            }
        );
    }

    #[test]
    fn step_options_cover_burps_item_settings() {
        let steps = parse(
            "### derive=csrf@1,token preset=user:bob,role:a:b nocookies noaccept\nPOST /x?user=a&role=r&csrf=c&token=t HTTP/1.1\nHost: h\n",
        );
        let s = &steps[0];
        assert_eq!(
            s.derive,
            [("csrf".to_string(), Some(1)), ("token".to_string(), None)]
        );
        assert_eq!(
            s.preset,
            [
                ("user".to_string(), "bob".to_string()),
                ("role".to_string(), "a:b".to_string())
            ]
        );
        assert!(!s.use_cookies && !s.accept_cookies);
        // csrf from step 1's response, token from the last one, presets after.
        let first = b"HTTP/1.1 200 OK\r\n\r\n<input name=\"csrf\" value=\"one\">".as_slice();
        let second = b"HTTP/1.1 200 OK\r\n\r\n<input name=\"csrf\" value=\"two\"><input name=\"token\" value=\"tk\">".as_slice();
        let (req, filled) = prepare_with(s, &[Some(&answer(first)), Some(&answer(second))]);
        assert!(
            text(&req).starts_with("POST /x?user=bob&role=a%3ab&csrf=one&token=tk "),
            "{}",
            text(&req)
        );
        assert_eq!(filled.len(), 4);
        // A step number with no response, or out of range, fills nothing.
        let (_, none) = prepare_with(s, &[None]);
        assert_eq!(none.len(), 2, "only the presets: {none:?}");
        // Defaults: Burp's per-item cookie switches are on.
        let plain = parse("GET / HTTP/1.1\nHost: h\n");
        assert!(plain[0].use_cookies && plain[0].accept_cookies && plain[0].preset.is_empty());
    }

    #[test]
    fn values_are_found_in_forms_json_and_cookies() {
        let html = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=s1; Path=/\r\n\r\n<form><input type=\"hidden\" name=\"csrf\" value=\"tok-1\"><input value='v2' name='other'/></form>";
        assert_eq!(extract_value(html, "csrf").as_deref(), Some("tok-1"));
        assert_eq!(extract_value(html, "other").as_deref(), Some("v2"));
        assert_eq!(extract_value(html, "sid").as_deref(), Some("s1"));
        assert_eq!(extract_value(html, "missing"), None);
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\": \"abc\\\"d\", \"id\": 42, \"ok\": true}";
        assert_eq!(extract_value(json, "token").as_deref(), Some("abc\"d"));
        assert_eq!(extract_value(json, "id").as_deref(), Some("42"));
        assert_eq!(extract_value(json, "ok").as_deref(), Some("true"));
    }

    #[test]
    fn values_are_read_as_the_page_means_them() {
        let html = b"HTTP/1.1 200 OK\r\n\r\n<input name=\"a&#91;x]\" value=\"TOK&#x2B;A&amp;B\">";
        assert_eq!(extract_value(html, "a[x]").as_deref(), Some("TOK+A&B"));
        let json = br#"HTTP/1.1 200 OK

{"csrf":"a\/b\u002B"}"#;
        assert_eq!(extract_value(json, "csrf").as_deref(), Some("a/b+"));
        let found = find_value(json, "csrf").unwrap();
        assert_eq!(found.written, r"a\/b\u002B");
    }

    #[test]
    fn a_compressed_answer_is_read_like_a_plain_one() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<input name=csrf value='fresh'> data-id='7'")
            .unwrap();
        let mut response =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        let gz = gz.finish().unwrap();
        response.extend(format!("{:x}\r\n", gz.len()).into_bytes());
        response.extend(gz);
        response.extend(b"\r\n0\r\n\r\n");
        let step = step_options("capture=id:data-id='(.)'");
        let got = Answer::of(&step, &response);
        assert_eq!(got.value("csrf").as_deref(), Some("fresh"));
        assert_eq!(got.value("id").as_deref(), Some("7"));
        let next = Step {
            request: b"GET /?csrf=old HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            ..step_options("derive=csrf")
        };
        let (sent, _) = prepare(&next, Some(&response));
        assert!(text(&sent).starts_with("GET /?csrf=fresh "));
    }

    #[test]
    fn the_text_form_keeps_a_body_as_it_is() {
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n### one\n\\### two\r\n--b--\r\n";
        let requests: Vec<String> = [multipart, "{\"a\":1}\n\n", "\n", "a=1"]
            .iter()
            .map(|body| {
                format!(
                    "POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            })
            .chain([
                format!("POST /u HTTP/1.1\r\nHost: h\r\n\r\n{multipart}"),
                "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n".into(),
                "GET / HTTP/1.1\r\nHost: h\r\n\r\n".into(),
            ])
            .collect();
        let recorded: String = requests
            .iter()
            .map(|r| step_text(r.as_bytes(), true, &[]))
            .collect();
        let steps = parse(&recorded);
        let kept: Vec<String> = steps.iter().map(|s| text(&s.request)).collect();
        assert_eq!(kept, requests);
        assert_eq!(parse(&to_text(&steps)), steps);
        // The original format, one request without a step line.
        assert_eq!(text(&parse(&requests[1])[0].request), requests[1]);
    }

    #[test]
    fn line_ends_typed_after_a_body_are_not_sent() {
        let want = "POST /u HTTP/1.1\r\nHost: h\r\n\r\na=1";
        let typed =
            "### https\nPOST /u HTTP/1.1\nHost: h\n\na=1\n\n### \nPOST /u HTTP/1.1\nHost: h\n\na=1";
        for typed in [typed.to_string(), typed.replace('\n', "\r\n")] {
            let steps = parse(&typed);
            assert_eq!(steps.len(), 2, "{typed:?}");
            for step in steps {
                assert_eq!(text(&step.request), want, "{typed:?}");
            }
        }
        // A length that no longer fits an edited body says nothing.
        let edited = parse("###\nPOST /u HTTP/1.1\nHost: h\nContent-Length: 4\n\na=1\n");
        assert!(text(&edited[0].request).ends_with("\r\n\r\na=1"));
    }

    #[test]
    fn substitution_covers_query_form_and_json_and_fixes_the_length() {
        let get = substitute_param(
            b"GET /p?a=1&csrf=old&z=3 HTTP/1.1\r\nHost: h\r\n\r\n",
            "csrf",
            "n w",
        );
        assert_eq!(
            text(&get),
            "GET /p?a=1&csrf=n+w&z=3 HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        let form = substitute_param(b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&csrf=x", "csrf", "long-token");
        assert_eq!(
            text(&form),
            "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\nuser=a&csrf=long-token"
        );
        let json = substitute_param(b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"token\": \"x\", \"n\": 1}", "token", "a\"b");
        assert!(
            text(&json).ends_with("{\"token\": \"a\\\"b\", \"n\": 1}"),
            "{}",
            text(&json)
        );
        assert!(
            text(&json).contains("Content-Length: 25\r\n"),
            "{}",
            text(&json)
        );
        // A request without the parameter is returned as it was.
        let same = b"GET /p?a=1 HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(substitute_param(same, "csrf", "v"), same.to_vec());
    }

    #[test]
    fn prepare_derives_from_the_previous_response_only() {
        let step = Step {
            request: b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&csrf=x"
                .to_vec(),
            https: false,
            derive: vec![("csrf".into(), None), ("absent".into(), None)],
            preset: Vec::new(),
            use_cookies: true,
            accept_cookies: true,
            capture: Vec::new(),
        };
        let prev = b"HTTP/1.1 200 OK\r\n\r\n<input name=\"csrf\" value=\"fresh\">";
        let (req, derived) = prepare(&step, Some(prev));
        assert!(text(&req).ends_with("user=a&csrf=fresh"));
        assert_eq!(derived, [("csrf".to_string(), "fresh".to_string())]);
        // First step: nothing to derive from.
        let (first, none) = prepare(&step, None);
        assert_eq!(first, step.request);
        assert!(none.is_empty());
    }

    /// Burp, Settings > Sessions: a rule running a macro whose response
    /// carries `<input name="q" value="...">` rewrote a Repeater
    /// request's `q=x` to the value below (#894, 2026-12-09).
    #[test]
    fn derived_values_are_encoded_as_burps_macros_do() {
        assert_eq!(
            url_encode("!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~ a b"),
            "%21%22%23%24%25%26%27%28%29*%2b%2c-.%2f09%3a%3b%3c%3d%3e%3f@AZ%5b%5c%5d%5e_%60az%7b%7c%7d%7e+a+b"
        );
    }
}
