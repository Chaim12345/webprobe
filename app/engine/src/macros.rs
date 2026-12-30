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
// `https` sends the step over TLS. `to=10.0.0.5:8443` sends it to this server
// whatever its Host header says; without it, the Host header names the server.
// `derive=` lists parameters whose values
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
// `cut=token:=value=":=":decode` is one found by its place (Burp's "Define
// start and end"): it starts behind a text (`=text`) or at an offset
// (`@255`) and ends before a text or after a length (`+7`). `body` leaves the
// headers out and `decode` takes a URL-encoded value; both also go with an
// expression, `cut=token:~expression::body`. A `:` in a text is %3A.
// `crlf` says that the body's lines end with CRLF (a multipart form), and
// `base64` that the body is written in base64, for one that text cannot
// carry: bytes that are not UTF-8, or a line that would read as a step line.

mod capture;
pub use capture::{Capture, End, Place, Start};

/// One request of a macro.
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    /// The request with CRLF line ends and a terminated head.
    pub request: Vec<u8>,
    pub https: bool,
    /// The host and port it is sent to, when its Host header does not name
    /// them (`net::step_target`).
    pub to: Option<(String, u16)>,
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
    /// Burp's custom parameters: values taken from this step's response.
    pub capture: Vec<Capture>,
}

/// A step's response with the values its custom parameters took from it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    /// The response as [`plain`] gives it.
    response: Vec<u8>,
    pub captured: Vec<(String, String)>,
}

impl Answer {
    pub fn of(step: &Step, response: Vec<u8>) -> Self {
        let response = plain(&response);
        let mut captured = Vec::new();
        for capture in &step.capture {
            if let Some(value) = capture.find(&response) {
                captured.push((capture.name.clone(), value));
            }
        }
        Self { response, captured }
    }

    /// The whole response, its body decoded.
    pub fn response(&self) -> &[u8] {
        &self.response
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

impl From<Vec<u8>> for Answer {
    fn from(response: Vec<u8>) -> Self {
        response.as_slice().into()
    }
}

/// A response whose body reads as the page it is (#1855): a step recorded
/// from a browser accepts gzip, and no value is found in that.
pub fn plain(response: &[u8]) -> Vec<u8> {
    use webprobe_codec::codec;
    use webprobe_support::util;
    let parts = util::parse_http(response);
    let chunked = util::get_header(&parts.headers, "Transfer-Encoding")
        .filter(|v| v.to_ascii_lowercase().contains("chunked"));
    let encoding = util::get_header(&parts.headers, "Content-Encoding");
    if chunked.is_none() && encoding.is_none() {
        return response.to_vec();
    }
    let (head, body) = response.split_at(parts.head_len.min(response.len()));
    let mut out = head.to_vec();
    for name in ["Content-Encoding", "Transfer-Encoding"] {
        out = util::remove_header(&out, name);
    }
    let joined = chunked.and_then(|_| codec::decode_chunked(body));
    let body = joined.map_or_else(|| body.to_vec(), |(body, _)| body);
    out.extend(match encoding {
        Some(encoding) => codec::decode_content(&body, &encoding),
        None => body,
    });
    out
}

const STEP_MARK: &str = "###";

/// How a step's body is written in the text form.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BodyForm {
    /// As it is; its line ends are LF, and those at its end are left out.
    Lines,
    /// `crlf`: each line end stands for CRLF, and one ends the text.
    CrLf,
    /// `base64`.
    Base64,
}

impl BodyForm {
    /// The word for it on the step line.
    fn word(self) -> Option<&'static str> {
        match self {
            BodyForm::Lines => None,
            BodyForm::CrLf => Some("crlf"),
            BodyForm::Base64 => Some("base64"),
        }
    }

    /// The form a step line names.
    fn named(rest: &str) -> BodyForm {
        [BodyForm::CrLf, BodyForm::Base64]
            .into_iter()
            .find(|form| {
                rest.split_whitespace()
                    .any(|w| form.word().is_some_and(|f| w.eq_ignore_ascii_case(f)))
            })
            .unwrap_or(BodyForm::Lines)
    }

    /// `body` as text: the most readable form that gives it back unchanged.
    fn write(body: &[u8]) -> (BodyForm, String) {
        use base64::Engine;
        if let Ok(text) = std::str::from_utf8(body) {
            let lines = text.replace("\r\n", "\n");
            let splits = lines.lines().any(|l| l.starts_with(STEP_MARK));
            for form in [BodyForm::Lines, BodyForm::CrLf] {
                if !splits && form.read(&format!("{lines}\n")) == body {
                    return (form, lines);
                }
            }
        }
        let text = base64::engine::general_purpose::STANDARD.encode(body);
        (BodyForm::Base64, text)
    }

    /// The body that `text`, line end included, stands for.
    fn read(self, text: &str) -> Vec<u8> {
        use base64::Engine;
        let as_lines = || text.trim_end_matches('\n').as_bytes().to_vec();
        match self {
            BodyForm::Lines => as_lines(),
            BodyForm::CrLf => text
                .strip_suffix('\n')
                .unwrap_or(text)
                .replace('\n', "\r\n")
                .into_bytes(),
            BodyForm::Base64 => {
                let packed: String = text.split_whitespace().collect();
                base64::engine::general_purpose::STANDARD
                    .decode(packed)
                    // Edited by hand into something else.
                    .unwrap_or_else(|_| as_lines())
            }
        }
    }
}

/// The request a step's text (with LF line ends) stands for.
fn normalise(text: &str, form: BodyForm) -> Vec<u8> {
    let text = text.trim_start_matches('\n');
    let (head, body) = match text.split_once("\n\n") {
        Some((h, b)) => (h, form.read(b)),
        None => (text.trim_end_matches('\n'), Vec::new()),
    };
    let mut request = format!("{}\r\n\r\n", head.replace('\n', "\r\n")).into_bytes();
    request.extend(body);
    request
}

/// The options on a step line: `https`, `derive=a,b@1`, `preset=name:value`,
/// `nocookies`, `noaccept`. Unknown words are ignored.
fn step_options(rest: &str) -> Step {
    let mut s = Step {
        request: Vec::new(),
        https: false,
        to: None,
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
        } else if let Some(server) = word.strip_prefix("to=") {
            s.to = read_server(server);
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
        } else if let Some(more) = capture::read(word) {
            s.capture.extend(more);
        }
    }
    s
}

/// The host and port of "host:port"; both have to be there.
pub fn read_server(text: &str) -> Option<(String, u16)> {
    let (host, port) = text.trim().rsplit_once(':')?;
    let port = port.parse().ok().filter(|port| *port != 0)?;
    // An IPv6 address without its brackets has no port.
    let whole = host.starts_with('[') == host.ends_with(']')
        && (host.starts_with('[') || !host.contains(':'));
    let named = !host.is_empty() && !host.contains(|c: char| c.is_whitespace() || c == '/');
    (whole && named).then(|| (host.to_string(), port))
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
        // Any blank would end the word, not only ASCII's.
        if ch.is_whitespace() || ch.is_control() || ch == ',' || ch == '%' {
            for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// The names and values of the fields of a multipart body, files left out.
fn multipart_values(body: &[u8], content_type: &str) -> Vec<(String, String)> {
    webprobe_support::parameters::multipart_fields(body, content_type)
        .into_iter()
        .filter(|field| !field.is_file)
        .map(|field| {
            let value = String::from_utf8_lossy(&body[field.value]).into_owned();
            (field.name, value)
        })
        .collect()
}

/// Where `name` sits in `request`, as Burp's macro parameter types name it,
/// with its current value: the query string (`url`), a URL-encoded form body
/// (`body_url_encoded`), a multipart body (`body_multipart`) or a JSON body
/// member (`json`). None when the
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
    if media.starts_with("multipart/") {
        let values = multipart_values(&request[head_len..], &ct);
        let of_name = values.into_iter().find(|(n, _)| n == name);
        return of_name.map(|(_, value)| ("body_multipart", value));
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

/// Every value of parameter `name` in `request`, wherever
/// [`substitute_param`] would write it: the query string's, then the ones of
/// a form body or of a JSON body, at any depth.
pub fn param_values(request: &[u8], name: &str) -> Vec<(&'static str, String)> {
    fn members(json: &serde_json::Value, name: &str, out: &mut Vec<(&'static str, String)>) {
        match json {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if key == name {
                        out.push(("json", value.to_string()));
                    }
                    members(value, name, out);
                }
            }
            serde_json::Value::Array(items) => {
                items.iter().for_each(|item| members(item, name, out));
            }
            _ => {}
        }
    }
    let parts = webprobe_support::util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let mut out = Vec::new();
    let mut pairs = |place, pairs: &str| {
        for pair in pairs.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if key == name {
                out.push((place, value.to_string()));
            }
        }
    };
    let head = String::from_utf8_lossy(&request[..head_len]);
    let target = head.lines().next().and_then(|line| line.split(' ').nth(1));
    if let Some((_, query)) = target.and_then(|target| target.split_once('?')) {
        pairs("url", query);
    }
    let content_type = webprobe_support::util::get_header(&parts.headers, "Content-Type");
    let content_type = content_type.unwrap_or_default();
    let kind = content_type.to_ascii_lowercase();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let body = String::from_utf8_lossy(&request[head_len..]);
    if kind == "application/x-www-form-urlencoded" {
        pairs("body_url_encoded", &body);
    } else if kind.starts_with("multipart/") {
        let values = multipart_values(&request[head_len..], &content_type);
        let of_name = values.into_iter().filter(|(n, _)| n == name);
        out.extend(of_name.map(|(_, value)| ("body_multipart", value)));
    } else if kind == "application/json" || kind.ends_with("+json") {
        match serde_json::from_str(&body) {
            Ok(json) => members(&json, name, &mut out),
            // A payload may have broken it: compared as a whole.
            Err(_) if body.contains(name) => out.push(("json", body.into_owned())),
            Err(_) => {}
        }
    }
    out
}

/// The parameters a macro step can set in `request`, in order and without
/// repeats: the query string's, then a URL-encoded or multipart form body's
/// or a JSON body's top-level members.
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
    } else if media.starts_with("multipart/") {
        for (name, _) in multipart_values(&request[head_len..], &ct) {
            add(&name);
        }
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
    if let Some((host, port)) = &step.to {
        mark.push_str(&format!(" to={host}:{port}"));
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
    mark.push_str(&capture::write(&step.capture));
    let head_len = webprobe_support::util::parse_http(&step.request).head_len;
    let (head, body) = step.request.split_at(head_len.min(step.request.len()));
    let (form, body) = BodyForm::write(body);
    if let Some(word) = form.word() {
        mark.push_str(&format!(" {word}"));
    }
    let head = String::from_utf8_lossy(head).replace("\r\n", "\n");
    let head = head.trim_end_matches('\n');
    if body.is_empty() && form == BodyForm::Lines {
        return format!("{mark}\n{head}\n");
    }
    format!("{mark}\n{head}\n\n{body}\n")
}

/// The steps of a macro text. Text without a step line is one plain step.
pub fn parse(text: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    // Text before the first step line (or with none) is the first step.
    let mut current = (step_options(""), BodyForm::Lines, String::new());
    let mut finish = |(mut step, form, text): (Step, BodyForm, String)| {
        if !text.trim().is_empty() {
            step.request = normalise(&text, form);
            steps.push(step);
        }
    };
    let text = text.replace("\r\n", "\n");
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix(STEP_MARK) {
            let next = (step_options(rest), BodyForm::named(rest), String::new());
            finish(std::mem::replace(&mut current, next));
        } else {
            current.2.push_str(line);
        }
    }
    finish(current);
    steps
}

/// A step that sends `request` where its Host header says, with no parameter
/// set.
pub fn plain_step(request: &[u8]) -> Step {
    Step {
        request: request.to_vec(),
        ..step_options("")
    }
}

/// Which parameters of a recorded `request` to derive, as Burp's recorder
/// sets them up: those that have the value an earlier response gave for that
/// name, a form's token for one. `prior` holds what each step before it was
/// answered when it was recorded, None where that is not known; the last one
/// with the value counts.
pub fn recorded_sources(request: &[u8], prior: &[Option<Answer>]) -> Vec<(String, Option<usize>)> {
    let source = |name: &str| {
        let (place, sent) = param_location(request, name).filter(|(_, sent)| !sent.is_empty())?;
        let sent = match place {
            "json" => sent,
            _ => webprobe_support::util::url_decode(&sent),
        };
        let at = (prior.iter()).rposition(|answer| {
            let value = answer.as_ref().and_then(|a| a.value(name));
            value.is_some_and(|value| value == sent)
        })?;
        // The step right before is what a derived value is read from anyway.
        Some((at + 1 < prior.len()).then_some(at + 1))
    };
    param_names(request)
        .into_iter()
        // A step line cannot name these.
        .filter(|name| !name.contains(|c: char| c.is_whitespace() || ",@".contains(c)))
        .filter_map(|name| source(&name).map(|at| (name, at)))
        .collect()
}

/// The value of `name` in a response: a Set-Cookie of that name, a form
/// field (`name="x" ... value="v"` in either attribute order) or a JSON
/// string or number member, as the browser or script that reads the page
/// has it: entities and JSON escapes are undone. Failing these, a parameter of
/// that name in the address the response redirects to, in the action of a form
/// or in a link, as in Burp.
pub fn extract_value(response: &[u8], name: &str) -> Option<String> {
    let parts = webprobe_support::util::parse_http(response);
    for (k, v) in &parts.headers {
        if k.eq_ignore_ascii_case("Set-Cookie")
            && let Some((n, val)) = v.split(';').next().and_then(|nv| nv.split_once('='))
            && n.trim() == name
        {
            return Some(val.trim().to_string());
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
        if field_name.is_some_and(|n| webprobe_support::util::html_decode(n) == name)
            && let Some(value) = field_value
        {
            return Some(webprobe_support::util::html_decode(value));
        }
    }
    let n = regex::escape(name);
    let patterns = [
        format!(r#""{n}"\s*:\s*("(?:[^"\\]|\\.)*")"#),
        format!(r#""{n}"\s*:\s*(-?[0-9][0-9.eE+-]*|true|false)"#),
    ];
    for p in patterns {
        if let Some(c) = regex::Regex::new(&p).ok().and_then(|re| re.captures(&body)) {
            let written = &c[1];
            // A script's string may hold escapes JSON does not have.
            return Some(
                serde_json::from_str(written)
                    .unwrap_or_else(|_| written.trim_matches('"').to_string()),
            );
        }
    }
    let redirect = webprobe_support::util::get_header(&parts.headers, "Location");
    if let Some(value) = redirect.and_then(|to| value_in_address(&to, name)) {
        return Some(value);
    }
    let tags = r#"(?is)<(form|a|area)\s(?:[^>"']|"[^"]*"|'[^']*')*>"#;
    let tags = regex::Regex::new(tags).ok()?;
    let in_tags = |attribute: &str, of_form: bool| {
        (tags.captures_iter(&body))
            .filter(|tag| tag[1].eq_ignore_ascii_case("form") == of_form)
            .find_map(|tag| {
                let attr = (attrs.captures_iter(tag.get(0)?.as_str()))
                    .find(|attr| attr[1].eq_ignore_ascii_case(attribute))?;
                let address = attr.get(2).or(attr.get(3)).or(attr.get(4))?.as_str();
                value_in_address(&webprobe_support::util::html_decode(address), name)
            })
    };
    in_tags("action", true).or_else(|| in_tags("href", false))
}

/// The value of the parameter `name` in the query of `address`.
fn value_in_address(address: &str, name: &str) -> Option<String> {
    let query = address.split('#').next()?.split_once('?')?.1;
    let decoded = |text: &str| webprobe_support::util::url_decode(&text.replace('+', " "));
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (decoded(key) == name).then(|| decoded(value))
    })
}

/// A derived value as Burp writes it into the request a session-handling
/// macro updates (#894, Burp Suite Professional 2026.7.3, 2026-12-09):
/// `A-Z a-z 0-9 * - . _ @` stay as they are, a space becomes `+`, and
/// every other byte becomes lowercase `%xx`.
pub fn url_encode(value: &str) -> String {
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
    let ct = webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let media_type = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let is_form = media_type == "application/x-www-form-urlencoded";
    let is_json = media_type == "application/json"
        || media_type
            .strip_prefix("application/")
            .is_some_and(|subtype| {
                subtype
                    .strip_suffix("+json")
                    .is_some_and(|prefix| !prefix.is_empty())
            });
    if is_form || is_json {
        if let Ok(body_text) = std::str::from_utf8(original_body) {
            if is_json {
                let n = regex::escape(name);
                if let Ok(re) = regex::Regex::new(&format!(
                    r#"("{n}"\s*:\s*)("(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*|true|false|null)"#
                )) {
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
    if media_type.starts_with("multipart/") {
        let mut changed = original_body.to_vec();
        // From the last on, so that the places before stay as they are.
        for field in (webprobe_support::parameters::multipart_fields(original_body, &ct).iter())
            .rev()
            .filter(|field| field.name == name && !field.is_file)
        {
            changed.splice(field.value.clone(), value.bytes());
        }
        body = std::borrow::Cow::Owned(changed);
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
        Answer::of(&step_options(""), response.to_vec())
    }

    /// Burp's custom parameters: found by expression, read before a field of
    /// the same name, and kept by the text form whatever they contain.
    #[test]
    fn a_step_captures_values_from_its_response_by_expression() {
        let mut step = step_options("");
        step.request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        step.capture = vec![
            Capture::expression("token", r"data-token='([^']*)'"),
            Capture::expression("odd: name,%", r"(?i)X-ID: \d{1,4}%?"),
            Capture::expression("none", "absent"),
            Capture::expression("bad", "("),
            Capture::default(),
        ];
        let back = parse(&step_block(&step));
        assert_eq!(back, [step.clone()], "{}", step_block(&step));

        let response = b"HTTP/1.1 200 OK\r\nx-id: 1234\r\n\r\n\
            <input name=token value=field><b data-token='from page'>";
        let got = Answer::of(&step, response.to_vec());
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

    /// #1708: a recorded token is taken from the page it came from when the
    /// macro runs; what the user typed is sent as it was.
    #[test]
    fn a_recorded_parameter_is_derived_from_the_response_that_gave_it() {
        let page = |fields: &str| {
            let page = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{fields}");
            Some(Answer::from(page.into_bytes()))
        };
        let prior = [
            page("<input name=csrf value='a+b=='><input name=flow value=f1><input name=user>"),
            None,
            page("<input name=flow value=f2><input name=step value=2>"),
        ];
        let request = b"POST /login?flow=f1&step=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncsrf=a%2Bb%3D%3D&user=bob&empty=";
        let derived = recorded_sources(request, &prior);
        assert_eq!(
            derived,
            [
                ("flow".to_string(), Some(1)),
                ("step".to_string(), None),
                ("csrf".to_string(), Some(1)),
            ]
        );
        assert_eq!(
            parse(&step_block(&Step {
                derive: derived.clone(),
                ..plain_step(request)
            }))[0]
                .derive,
            derived
        );
        assert!(recorded_sources(request, &[]).is_empty());
        let json = b"POST /api HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"csrf\":\"a+b==\",\"flow\":1}";
        assert_eq!(
            recorded_sources(json, &prior[..1]),
            [("csrf".to_string(), None)]
        );
    }

    #[test]
    fn recorded_steps_round_trip_through_the_text_form() {
        let req = b"POST /a?x=1 HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nb=2";
        let mut macro_text = String::new();
        macro_text.push_str(&step_block(&plain_step(
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        )));
        macro_text.push_str(&step_block(&Step {
            https: true,
            derive: vec![("b".to_string(), None)],
            ..plain_step(req)
        }));
        let steps = parse(&macro_text);
        assert_eq!(steps.len(), 2);
        assert_eq!(
            steps[1],
            Step {
                request: req.to_vec(),
                https: true,
                to: None,
                derive: vec![("b".into(), None)],
                preset: Vec::new(),
                use_cookies: true,
                accept_cookies: true,
                capture: Vec::new(),
            }
        );
    }

    #[test]
    fn a_step_line_can_name_the_server() {
        let read = |options: &str| {
            let text = format!("### {options}\nGET / HTTP/1.1\nHost: h.test\n");
            parse(&text).remove(0)
        };
        for server in ["10.0.0.5:8443", "a.test:80", "[::1]:8080"] {
            let step = read(&format!("https to={server}"));
            let (host, port) = step.to.clone().expect(server);
            assert_eq!(format!("{host}:{port}"), server);
            let written = step_block(&step);
            assert!(
                written.starts_with(&format!("### https to={server}\n")),
                "{written}"
            );
            assert_eq!(parse(&written), [step]);
        }
        for wrong in [
            "a.test",
            "a.test:0",
            "a.test:http",
            ":80",
            "::1:80",
            "[::1:80",
        ] {
            assert_eq!(read(&format!("to={wrong}")).to, None, "{wrong}");
        }
        let without = step_block(&read("https"));
        assert!(!without.contains("to="), "{without}");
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

    /// #2370: what the page itself does not hold is looked for in where it
    /// leads.
    #[test]
    fn values_are_found_in_redirects_form_actions_and_links() {
        let page = |head: &str, body: &str| format!("HTTP/1.1 200 OK\r\n{head}\r\n{body}");
        let value = |page: String| extract_value(page.as_bytes(), "tok");
        let redirect = "Location: /next?a=1&tok=x%2By+z#tok=no\r\n";
        assert_eq!(value(page(redirect, "")).as_deref(), Some("x+y z"));
        let link = "<a class=x href='/go?a=1&amp;tok=link'>go</a>";
        let form = r#"<form method=post action="/save?tok=form">"#;
        assert_eq!(value(page("", link)).as_deref(), Some("link"));
        assert_eq!(
            value(page("", &format!("{link}{form}"))).as_deref(),
            Some("form")
        );
        assert_eq!(
            value(page(
                redirect,
                &format!("{form}<input name=tok value=field>")
            ))
            .as_deref(),
            Some("field"),
            "the page's own field comes first"
        );
        for other in [
            "<a href='/go?mytok=1'>",
            "<a data-href='/go?tok=1'>",
            "<abbr href='/go?tok=1'>",
            "<a href='/tok=1'>",
            "<a title=\"href='/go?tok=1'\">",
        ] {
            assert_eq!(value(page("", other)), None, "{other}");
        }
    }

    /// #2370: a multipart form's fields are parameters, its files are not.
    #[test]
    fn a_multipart_field_can_be_derived_and_preset() {
        let request = b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: 173\r\n\r\n--XX\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nold\r\n--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n\xff\x00csrf\r\n--XX--\r\n";
        assert_eq!(param_names(request), ["csrf"]);
        let held = ("body_multipart", "old".to_string());
        assert_eq!(param_location(request, "csrf"), Some(held.clone()));
        assert_eq!(param_values(request, "csrf"), [held]);
        let changed = substitute_param(request, "csrf", "a b&c");
        let parts = webprobe_support::util::parse_http(&changed);
        let body = &changed[parts.head_len..];
        // As it is, not URL-encoded, and the file's bytes are kept.
        let has = |needle: &[u8]| webprobe_support::util::find_sub(body, needle).is_some();
        assert!(has(b"name=\"csrf\"\r\n\r\na b&c\r\n--XX\r\n"));
        assert!(has(b"\r\n\r\n\xff\x00csrf\r\n--XX--"));
        let length = webprobe_support::util::get_header(&parts.headers, "Content-Length");
        assert_eq!(length, Some(body.len().to_string()));
        assert_eq!(substitute_param(request, "file", "x"), request);
    }

    /// #1855: the value goes out as the page's own form or script would send
    /// it, not as the page's source spells it.
    #[test]
    fn a_value_is_read_without_the_escapes_of_its_page() {
        let page = b"HTTP/1.1 200 OK\r\n\r\n<input name=csrf value=\"TOK&#x2B;A&amp;B\"><input name='a&amp;b' value=x>";
        assert_eq!(extract_value(page, "csrf").as_deref(), Some("TOK+A&B"));
        assert_eq!(extract_value(page, "a&b").as_deref(), Some("x"));
        let request = b"GET /?csrf=OLD HTTP/1.1\r\nHost: h\r\n\r\n";
        let sent = substitute_param(request, "csrf", &extract_value(page, "csrf").unwrap());
        assert!(
            text(&sent).starts_with("GET /?csrf=TOK%2bA%26B "),
            "{}",
            text(&sent)
        );

        let json = br#"HTTP/1.1 200 OK

{"csrf":"a\/b","u":"\u00e9\n","js":"\x41"}"#;
        assert_eq!(extract_value(json, "csrf").as_deref(), Some("a/b"));
        assert_eq!(extract_value(json, "u").as_deref(), Some("\u{e9}\n"));
        // Not JSON, but a page may hold it: left as it is.
        assert_eq!(extract_value(json, "js").as_deref(), Some("\\x41"));
    }

    /// #1855: a body is replayed byte for byte, whatever is in it.
    #[test]
    fn a_steps_body_survives_the_text_form() {
        let step = |body: &[u8]| Step {
            request: [b"POST /up HTTP/1.1\r\nHost: h\r\n\r\n", body].concat(),
            ..step_options("")
        };
        let multipart: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--b--\r\n";
        for (body, word) in [
            (b"a=1&b=2".as_slice(), ""),
            (b"one\n\ntwo", ""),
            (multipart, " crlf"),
            (b"mixed\r\nends\n", " base64"),
            (b"ends with one\n", " base64"),
            (b"### not a step\nx", " base64"),
            (b"\xff\x00\xfe", " base64"),
        ] {
            // In the middle and at the end of the macro.
            let steps = [step(body), step(body)];
            let written = to_text(&steps);
            assert_eq!(written.lines().next(), Some(format!("###{word}").as_str()));
            assert_eq!(parse(&written), steps, "{written}");
            // As a multi-line box or a file with CRLF line ends gives it back.
            assert_eq!(parse(&written.replace('\n', "\r\n")), steps, "{written}");
        }
        // Written by hand: blank lines between the steps are no body.
        let by_hand = parse(
            "### crlf\nPOST /a HTTP/1.1\nHost: h\n\nx\n### base64\nGET /b HTTP/1.1\n\nnot base64!\n\n###\nGET /c HTTP/1.1\n",
        );
        let bodies: Vec<&[u8]> = by_hand
            .iter()
            .map(|s| s.request.rsplit(|b| *b == b'\n').next().unwrap())
            .collect();
        assert_eq!(bodies, [b"x".as_slice(), b"not base64!", b""]);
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
            to: None,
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
