//! "Generate CSRF PoC": an HTML page that makes a browser send a request
//! again, in the technique that is asked for. Nothing here sends a request:
//! the page is text for the tester to open or host.

use crate::util;

/// How the page sends the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Technique {
    /// A form where a form sends the body exactly, the script where it does not.
    #[default]
    Automatic,
    /// A form with enctype application/x-www-form-urlencoded.
    UrlEncoded,
    /// A form with enctype multipart/form-data, file fields included.
    Multipart,
    /// A form with enctype text/plain.
    PlainText,
    /// fetch: the exact bytes of the body. Without a pre-flight
    /// for GET, HEAD and POST and the three types a form has.
    Script,
}

impl Technique {
    pub const ALL: [Technique; 5] = [
        Technique::Automatic,
        Technique::UrlEncoded,
        Technique::Multipart,
        Technique::PlainText,
        Technique::Script,
    ];

    /// The name a command line or a tool call uses.
    pub fn id(self) -> &'static str {
        match self {
            Technique::Automatic => "automatic",
            Technique::UrlEncoded => "urlencoded",
            Technique::Multipart => "multipart",
            Technique::PlainText => "plaintext",
            Technique::Script => "script",
        }
    }

    /// The name the page and the warnings use.
    pub fn label(self) -> &'static str {
        match self {
            Technique::Automatic => "automatic",
            Technique::UrlEncoded => "url-encoded form",
            Technique::Multipart => "multipart form",
            Technique::PlainText => "plain-text form",
            Technique::Script => "script",
        }
    }

    /// The technique a user names, with or without hyphens, in any case.
    pub fn parse(id: &str) -> Option<Technique> {
        let id: String = (id.chars())
            .filter(|c| *c != '-' && *c != '_')
            .flat_map(char::to_lowercase)
            .collect();
        (Technique::ALL).into_iter().find(|t| t.id() == id)
    }

    /// The Content-Type this form's body is sent with.
    fn type_of(self) -> &'static str {
        match self {
            Technique::Multipart => "multipart/form-data",
            Technique::PlainText | Technique::Script => "text/plain",
            Technique::Automatic | Technique::UrlEncoded => "application/x-www-form-urlencoded",
        }
    }
}

/// What the page keeps and what it leaves out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub technique: Technique,
    /// Submit the page as soon as it opens.
    pub auto_submit: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            technique: Technique::Automatic,
            auto_submit: true,
        }
    }
}

/// The page, the technique it sends with, and what it cannot reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poc {
    pub technique: Technique,
    pub page: String,
    pub warnings: Vec<String>,
}

/// The page for `request`, whose path is sent to `origin` (scheme, host and
/// port), for example `http://shop.test:8080`. A request whose target is an
/// absolute URL is sent there instead.
pub fn generate(request: &[u8], origin: &str, options: &Options) -> Poc {
    let parsed = Parsed::of(request);
    let boundary = boundary_of(&parsed.kind).unwrap_or_else(|| "----WebProbeBoundary".to_string());
    let technique = match options.technique {
        Technique::Automatic => parsed.automatic(&boundary),
        chosen => chosen,
    };
    let mut warnings = Vec::new();
    header_warnings(&parsed.headers, &mut warnings);
    let page = match technique {
        Technique::Script => script_page(&parsed, origin, options, &mut warnings),
        // A GET form always sends an encoded query, whatever its enctype says.
        _ if parsed.get() => {
            if technique != Technique::UrlEncoded {
                warnings.push(format!(
                    "A GET form sends an encoded query, not a {} body.",
                    technique.label()
                ));
            }
            form_page(
                &parsed,
                origin,
                Technique::UrlEncoded,
                &boundary,
                options,
                &mut warnings,
            )
        }
        form => form_page(&parsed, origin, form, &boundary, options, &mut warnings),
    };
    Poc {
        technique,
        page,
        warnings,
    }
}

/// The request as the page reads it.
struct Parsed {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    kind: String,
    body: Vec<u8>,
}

impl Parsed {
    fn of(request: &[u8]) -> Parsed {
        let parts = util::parse_http(request);
        let body = request.get(parts.head_len..).unwrap_or_default().to_vec();
        let kind = util::get_header(&parts.headers, "Content-Type")
            .unwrap_or_default()
            .trim()
            .to_string();
        Parsed {
            method: parts.method,
            target: parts.path,
            headers: parts.headers,
            kind,
            body,
        }
    }

    fn get(&self) -> bool {
        self.method.eq_ignore_ascii_case("GET")
    }

    /// The bytes the request carries: its query for GET, else its body.
    fn sent(&self) -> Vec<u8> {
        match self.get() {
            true => query(&self.target).as_bytes().to_vec(),
            false => self.body.clone(),
        }
    }

    /// The fields of a form of this kind.
    fn fields(&self, form: Technique) -> Vec<Field> {
        if self.get() {
            return pairs(query(&self.target).as_bytes());
        }
        if self.body.is_empty() {
            return Vec::new();
        }
        if form != Technique::PlainText {
            if let Some(parts) = multipart(&self.body, &self.kind) {
                return parts;
            }
            let kind = base_type(&self.kind);
            if kind.is_empty() || kind.eq_ignore_ascii_case(Technique::UrlEncoded.type_of()) {
                return pairs(&self.body);
            }
        }
        // The body as it is, in one field: a plain-text form writes the name,
        // "=" and the value, so a body with a "=" is split there.
        let (name, value) = split_at_equals(&self.body).unwrap_or((&self.body, &[]));
        vec![Field {
            name: name.to_vec(),
            value: value.to_vec(),
            file: None,
        }]
    }

    /// The form that sends the request exactly, else the script.
    fn automatic(&self, boundary: &str) -> Technique {
        let order: &[Technique] = match self.method.to_ascii_uppercase().as_str() {
            "GET" => &[Technique::UrlEncoded],
            "POST" if boundary_of(&self.kind).is_some() => {
                &[Technique::Multipart, Technique::UrlEncoded]
            }
            "POST" => &[Technique::UrlEncoded],
            _ => &[],
        };
        (order.iter().copied())
            .find(|form| sent_body(*form, &self.fields(*form), boundary) == self.sent())
            .unwrap_or(Technique::Script)
    }
}

/// One field of the page: a hidden input, or a file the script fills in.
struct Field {
    name: Vec<u8>,
    value: Vec<u8>,
    /// A file field: its name and its type.
    file: Option<(Vec<u8>, String)>,
}

/// Text as a browser has it once it stood in the page and sends it with a
/// form: what is not UTF-8 is lost, and every line end is CRLF.
fn typed(bytes: &[u8]) -> Vec<u8> {
    (String::from_utf8_lossy(bytes).replace('\0', "\u{FFFD}"))
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
        .into_bytes()
}

/// The bytes a browser sends for `fields`, as a query or as a body of the
/// form's type. `boundary` stands in for the one a browser picks itself.
fn sent_body(technique: Technique, fields: &[Field], boundary: &str) -> Vec<u8> {
    match technique {
        Technique::Multipart => {
            let mut out = Vec::new();
            for field in fields {
                out.extend_from_slice(b"--");
                out.extend_from_slice(boundary.as_bytes());
                out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
                out.extend_from_slice(part_text(&typed(&field.name)).as_bytes());
                out.extend_from_slice(b"\"");
                if let Some((file, kind)) = &field.file {
                    out.extend_from_slice(b"; filename=\"");
                    out.extend_from_slice(part_text(file).as_bytes());
                    out.extend_from_slice(format!("\"\r\nContent-Type: {kind}").as_bytes());
                }
                out.extend_from_slice(b"\r\n\r\n");
                match field.file {
                    Some(_) => out.extend_from_slice(&field.value),
                    None => out.extend_from_slice(&typed(&field.value)),
                }
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            out
        }
        Technique::PlainText => {
            let mut out = Vec::new();
            for field in fields {
                out.extend_from_slice(&typed(&field.name));
                out.push(b'=');
                out.extend_from_slice(&typed(value_of(field)));
                out.extend_from_slice(b"\r\n");
            }
            out
        }
        _ => {
            let pairs: Vec<String> = (fields.iter())
                .map(|field| {
                    let (name, value) = (typed(&field.name), typed(value_of(field)));
                    format!("{}={}", percent(&name), percent(&value))
                })
                .collect();
            pairs.join("&").into_bytes()
        }
    }
}

/// The value a form that cannot carry a file sends for the field: the file's
/// name.
fn value_of(field: &Field) -> &[u8] {
    match &field.file {
        Some((file, _)) => file,
        None => &field.value,
    }
}

/// `bytes` as a URL-encoded form writes them: a space is "+", and every byte
/// that is not a letter, a digit or "*", "-", "." or "_" is %XX.
fn percent(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b' ' => out.push('+'),
            b'*' | b'-' | b'.' | b'_' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                out.push(char::from(b));
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A name or a file name in a part's header, as HTML writes it.
fn part_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// The type of a Content-Type header, without its parameters.
fn base_type(kind: &str) -> &str {
    kind.split(';').next().unwrap_or_default().trim()
}

/// The boundary a multipart Content-Type names.
fn boundary_of(kind: &str) -> Option<String> {
    let at = kind.to_ascii_lowercase().find("boundary=")?;
    let value = kind[at + "boundary=".len()..]
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('"');
    (!value.is_empty()).then(|| value.to_string())
}

/// The fields of a multipart body, as its parts give them.
fn multipart(body: &[u8], kind: &str) -> Option<Vec<Field>> {
    let mark = boundary_of(kind).map(|b| format!("--{b}").into_bytes())?;
    let mut out = Vec::new();
    let mut at = util::find_sub(body, &mark)? + mark.len();
    while body.get(at..).is_some_and(|rest| !rest.starts_with(b"--")) {
        at += 2; // the CRLF that ends the boundary line
        let head_len = util::find_sub(body.get(at..)?, b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(body.get(at..at + head_len)?).into_owned();
        let from = at + head_len + 4;
        let next = util::find_sub(body.get(from..)?, &mark)? + from;
        let value = &body[from..next];
        let value = value.strip_suffix(b"\r\n").unwrap_or(value);
        let (name, file) = disposition(&head);
        out.push(Field {
            name,
            value: value.to_vec(),
            file,
        });
        at = next + mark.len();
    }
    (!out.is_empty()).then_some(out)
}

/// The name of a part, and the file name and type of a file part.
fn disposition(head: &str) -> (Vec<u8>, Option<(Vec<u8>, String)>) {
    let header = |name: &str| {
        (head.lines())
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_string())
    };
    let value = header("Content-Disposition").unwrap_or_default();
    let name = attribute(&value, "name").unwrap_or_default();
    let file = attribute(&value, "filename").map(|file| {
        (
            file.into_bytes(),
            header("Content-Type").unwrap_or_default(),
        )
    });
    (name.into_bytes(), file)
}

/// A parameter of a header value: `form-data; name="x"`.
fn attribute(value: &str, name: &str) -> Option<String> {
    (value.split(';').skip(1)).find_map(|part| {
        let (key, text) = part.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| text.trim().trim_matches('"').to_string())
    })
}

/// The fields of a URL-encoded string, decoded.
fn pairs(text: &[u8]) -> Vec<Field> {
    (text.split(|b| *b == b'&'))
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = split_at_equals(pair).unwrap_or((pair, &[]));
            let decode = |bytes: &[u8]| {
                let spaced: Vec<u8> = (bytes.iter())
                    .map(|b| if *b == b'+' { b' ' } else { *b })
                    .collect();
                util::url_decode_bytes(&spaced)
            };
            Field {
                name: decode(name),
                value: decode(value),
                file: None,
            }
        })
        .collect()
}

/// The two sides of the first "=".
fn split_at_equals(pair: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = pair.iter().position(|b| *b == b'=')?;
    Some((&pair[..at], &pair[at + 1..]))
}

/// The query of a request target, without the fragment.
fn query(target: &str) -> &str {
    target.split_once('?').map_or("", |(_, query)| query)
}

/// Where the page sends: the request's target made absolute with `origin`.
fn address(target: &str, origin: &str) -> String {
    if util::is_absolute_url(target) {
        return target.to_string();
    }
    format!("{}{target}", origin.trim_end_matches('/'))
}

/// Whether the browser sets this header by itself, or has one of its own in
/// its place.
fn is_the_browsers(name: &str) -> bool {
    const OWN: [&str; 23] = [
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-language",
        "content-length",
        "content-type",
        "cookie",
        "dnt",
        "host",
        "if-modified-since",
        "if-none-match",
        "keep-alive",
        "origin",
        "pragma",
        "priority",
        "referer",
        "te",
        "transfer-encoding",
        "upgrade-insecure-requests",
        "user-agent",
    ];
    let name = name.trim().to_ascii_lowercase();
    name.starts_with("sec-") || OWN.contains(&name.as_str())
}

fn header_warnings(headers: &[(String, String)], warnings: &mut Vec<String>) {
    for (name, _) in headers.iter().filter(|(name, _)| !is_the_browsers(name)) {
        let warning = format!(
            "The header {} is not sent: a page can set it only with a pre-flight.",
            name.trim()
        );
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
}

/// Says so when the page sends the body as another type than the request.
fn type_warning(parsed: &Parsed, sent: &str, warnings: &mut Vec<String>) {
    let kind = base_type(&parsed.kind);
    if !parsed.body.is_empty() && !kind.is_empty() && !kind.eq_ignore_ascii_case(base_type(sent)) {
        warnings.push(format!("The page sends {sent}, not {kind}."));
    }
}

/// The warnings as comments of the page.
fn notes(warnings: &[String]) -> String {
    (warnings.iter())
        .map(|warning| format!("  <!-- {} -->\n", comment(warning)))
        .collect()
}

/// `bytes` for a quoted HTML attribute.
fn attribute_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// `bytes` as a JavaScript string, so that text holding "</script>" cannot end
/// the script.
fn js_string(bytes: &[u8]) -> String {
    let text = serde_json::to_string(&String::from_utf8_lossy(bytes)).unwrap_or_default();
    text.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// A warning in an HTML comment: it names a header or a type of the request,
/// which must not end the comment.
fn comment(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Hides the page's own address. A script element of its own: opened from a
/// file the browser refuses it, which must not stop the rest.
const HIDE_ADDRESS: &str = "    <script>history.pushState('', '', '/');</script>\n";

/// The page that holds a form, and its script.
fn form_page(
    parsed: &Parsed,
    origin: &str,
    form: Technique,
    boundary: &str,
    options: &Options,
    warnings: &mut Vec<String>,
) -> String {
    // The browser writes the fields into a GET form's query itself. Any other
    // form keeps the query of its address.
    let (method, target) = match parsed.get() {
        true => ("GET", parsed.target.split('?').next().unwrap_or("/")),
        false => ("POST", parsed.target.as_str()),
    };
    if !parsed.get() && !parsed.method.eq_ignore_ascii_case("POST") {
        warnings.push(format!(
            "A form cannot send {}; the page sends POST.",
            parsed.method
        ));
    }
    let fields = parsed.fields(form);
    let (sent, original) = (sent_body(form, &fields, boundary), parsed.sent());
    if sent != original {
        let what = if parsed.get() { "query" } else { "body" };
        let why = match sent.strip_prefix(original.as_slice()) {
            Some(b"\r\n") => ": it adds a line end",
            Some(b"=\r\n") => ": it adds a = sign and a line end",
            _ => "",
        };
        warnings.push(format!(
            "The {} cannot send this {what} exactly{why}.",
            form.label()
        ));
    }
    type_warning(parsed, form.type_of(), warnings);
    let mut inputs = String::new();
    let mut files = String::new();
    for field in &fields {
        match &field.file {
            None => inputs.push_str(&format!(
                "      <input type=\"hidden\" name=\"{}\" value=\"{}\" />\n",
                attribute_text(&field.name),
                attribute_text(&field.value)
            )),
            Some((file, kind)) => {
                // A page cannot fill a file field in, but its script can.
                let at = inputs.matches("<input ").count();
                inputs.push_str(&format!(
                    "      <input type=\"file\" name=\"{}\" />\n",
                    attribute_text(&field.name)
                ));
                files.push_str(&format!(
                    "      {{\n        const files = new DataTransfer();\n        const bytes = Uint8Array.from(atob(\"{}\"), c => c.charCodeAt(0));\n        files.items.add(new File([bytes], {}, {{ type: {} }}));\n        document.forms[0].elements[{at}].files = files.files;\n      }}\n",
                    util::b64_encode(&field.value),
                    js_string(file),
                    js_string(kind.as_bytes())
                ));
            }
        }
    }
    let mut script = files;
    if options.auto_submit {
        // A field named "submit" hides form.submit(); the prototype's own
        // submit is called instead.
        script.push_str("      HTMLFormElement.prototype.submit.call(document.forms[0]);\n");
    }
    let enctype = match form {
        Technique::Multipart => " enctype=\"multipart/form-data\"",
        Technique::PlainText => " enctype=\"text/plain\"",
        _ => "",
    };
    if !script.is_empty() {
        script = format!("    <script>\n{script}    </script>\n");
    }
    format!(
        "<html>\n  <!-- CSRF PoC - generated by WebProbe -->\n{}  <body>\n    <form action=\"{}\" method=\"{method}\"{enctype}>\n{inputs}      <input type=\"submit\" value=\"Submit request\" />\n    </form>\n{HIDE_ADDRESS}{script}  </body>\n</html>\n",
        notes(warnings),
        attribute_text(address(target, origin).as_bytes())
    )
}

/// The page that holds a fetch and a button, and their script.
fn script_page(
    parsed: &Parsed,
    origin: &str,
    options: &Options,
    warnings: &mut Vec<String>,
) -> String {
    let method = parsed.method.to_ascii_uppercase();
    let bodyless = ["GET", "HEAD"].contains(&method.as_str());
    // Any other method is refused without a pre-flight, and with one the
    // body can have its own type.
    let simple = bodyless || method == "POST";
    let kind = base_type(&parsed.kind);
    let of_a_form = [
        Technique::UrlEncoded,
        Technique::Multipart,
        Technique::PlainText,
    ]
    .iter()
    .any(|form| kind.eq_ignore_ascii_case(form.type_of()));
    let sent_type = match boundary_of(&parsed.kind) {
        // Without the quotes, with which a browser drops the header.
        Some(boundary) if of_a_form => format!("{kind}; boundary={boundary}"),
        _ if !simple || kind.is_empty() || of_a_form => parsed.kind.clone(),
        _ => Technique::Script.type_of().to_string(),
    };
    if !simple {
        warnings.push(format!(
            "{} needs a pre-flight: the page works only where the server lets other sites send it.",
            parsed.method
        ));
    }
    if bodyless && !parsed.body.is_empty() {
        warnings.push(format!("A page cannot send a body with {}.", parsed.method));
    } else {
        type_warning(parsed, &sent_type, warnings);
    }
    warnings.push(
        "Some browsers send a script's request to another site without its cookies; a form takes them along."
            .into(),
    );
    let mode = if simple { "no-cors" } else { "cors" };
    let mut body = String::new();
    if !bodyless && !parsed.body.is_empty() {
        // Not a Blob: a browser writes a Blob's type in lower case, and a
        // boundary is then another one than the body's.
        if !sent_type.is_empty() {
            body = format!(
                ", headers: {{'Content-Type': {}}}",
                js_string(sent_type.as_bytes())
            );
        }
        body.push_str(&format!(
            ", body: Uint8Array.from(atob(\"{}\"), c => c.charCodeAt(0))",
            util::b64_encode(&parsed.body)
        ));
    }
    let submit = match options.auto_submit {
        true => "      document.getElementById('send').onclick();\n",
        false => "",
    };
    format!(
        "<html>\n  <!-- CSRF PoC - generated by WebProbe -->\n{}  <body>\n    <button id=\"send\">Send request</button>\n{HIDE_ADDRESS}    <script>\n      document.getElementById('send').onclick = function () {{\n        fetch({}, {{method: {}, mode: '{mode}', credentials: 'include'{body}}});\n      }};\n{submit}    </script>\n  </body>\n</html>\n",
        notes(warnings),
        js_string(address(&parsed.target, origin).as_bytes()),
        js_string(method.as_bytes()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "http://h.test";

    /// The parts of the multipart request below, as a browser writes them.
    const MULTIPART: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nx&y\r\n\
        --B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\
        Content-Type: image/png\r\n\r\n\xff\x00\r\n--B--\r\n";

    fn request(method: &str, kind: &str, body: &[u8]) -> Vec<u8> {
        let mut raw =
            format!("{method} /c HTTP/1.1\r\nHost: h.test\r\nCookie: sid=1\r\n").into_bytes();
        if !kind.is_empty() {
            raw.extend_from_slice(format!("Content-Type: {kind}\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(body);
        raw
    }

    /// A URL-encoded body, a multipart one, a JSON one and a binary one.
    fn requests() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "urlencoded",
                request("POST", "application/x-www-form-urlencoded", b"a=1+2%2B3&b="),
            ),
            (
                "multipart",
                request("POST", "multipart/form-data; boundary=B", MULTIPART),
            ),
            (
                "json",
                request("PUT", "application/json", br#"{"q":"a&b"}"#),
            ),
            (
                "binary",
                request("POST", "application/octet-stream", b"\xff\x00="),
            ),
        ]
    }

    /// The value of the attribute `name` of an HTML tag.
    fn attribute_of(tag: &str, name: &str) -> Option<String> {
        let pattern = format!(" {name}=\"");
        let at = tag.find(&pattern)? + pattern.len();
        let text = &tag[at..];
        Some(text[..text.find('"')?].to_string())
    }

    /// HTML text back to the bytes it stands for.
    fn unescape(text: &str) -> Vec<u8> {
        text.replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
            .into_bytes()
    }

    /// The next JavaScript string in `text`, and what follows it.
    fn quoted(text: &str) -> Option<(String, &str)> {
        let start = text.find('"')? + 1;
        let bytes = text.as_bytes();
        let mut at = start;
        while at < bytes.len() {
            match bytes[at] {
                b'\\' => at += 2,
                b'"' => {
                    let value = serde_json::from_str(&text[start - 1..=at]).ok()?;
                    return Some((value, &text[at + 1..]));
                }
                _ => at += 1,
            }
        }
        None
    }

    /// The files the page's script fills in: the bytes, the name, the type.
    fn page_files(page: &str) -> Vec<(Vec<u8>, String, String)> {
        let mut out = Vec::new();
        let mut bytes = Vec::new();
        for line in page.lines() {
            if let Some(at) = line.find("atob(\"") {
                let text = &line[at + 6..];
                let end = text.find('"').unwrap_or_default();
                bytes = util::b64_decode(&text[..end]).expect("base64 in the page");
            }
            if let Some(at) = line.find("new File([bytes], ") {
                let rest = &line[at + "new File([bytes], ".len()..];
                let Some((name, rest)) = quoted(rest) else {
                    continue;
                };
                let kind = (rest.split("type:"))
                    .nth(1)
                    .and_then(quoted)
                    .map(|(kind, _)| kind)
                    .unwrap_or_default();
                out.push((bytes.clone(), name, kind));
            }
        }
        out
    }

    /// The fields the page itself gives: its hidden inputs and its files.
    fn fields_of_page(page: &str) -> Vec<Field> {
        let mut files = page_files(page);
        let mut out = Vec::new();
        for line in page.lines() {
            if !line.trim_start().starts_with("<input ") {
                continue;
            }
            let name = unescape(&attribute_of(line, "name").unwrap_or_default());
            match attribute_of(line, "type").as_deref() {
                Some("file") => {
                    let (value, file, kind) = files.remove(0);
                    out.push(Field {
                        name,
                        value,
                        file: Some((file.into_bytes(), kind)),
                    });
                }
                Some("hidden") => out.push(Field {
                    name,
                    value: unescape(&attribute_of(line, "value").unwrap_or_default()),
                    file: None,
                }),
                _ => {}
            }
        }
        out
    }

    /// The bytes the page's fetch sends.
    fn script_body(page: &str) -> Vec<u8> {
        let at = page.find("atob(\"").expect("a fetch with a body") + 6;
        let text = &page[at..];
        util::b64_decode(&text[..text.find('"').expect("a base64 string")])
            .expect("base64 in the page")
    }

    /// What a browser sends from the page, and whether that is the request's
    /// own bytes.
    fn sent_by_page(poc: &Poc, request: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let original = Parsed::of(request).sent();
        let sent = match poc.technique {
            Technique::Script => script_body(&poc.page),
            technique => sent_body(technique, &fields_of_page(&poc.page), "B"),
        };
        (sent, original)
    }

    /// For one technique: the page it makes of each of the four requests,
    /// and whether that page sends the request's own body.
    fn check(technique: Technique, expected: [(Technique, bool); 4]) {
        for ((name, request), (of_page, exact)) in requests().into_iter().zip(expected) {
            let poc = generate(
                &request,
                ORIGIN,
                &Options {
                    technique,
                    auto_submit: true,
                },
            );
            assert_eq!(poc.technique, of_page, "{name} with {technique:?}");
            let (sent, original) = sent_by_page(&poc, &request);
            assert_eq!(
                sent == original,
                exact,
                "{name} with {technique:?} does not send its own body: {}",
                poc.page
            );
            let warned = (poc.warnings.iter())
                .any(|warning| warning.contains("cannot send this body exactly"));
            assert_eq!(
                warned, !exact,
                "{name} with {technique:?}: {:?}",
                poc.warnings
            );
        }
    }

    #[test]
    fn the_automatic_technique_sends_a_form_where_it_is_exact_and_the_script_else() {
        check(
            Technique::Automatic,
            [
                (Technique::UrlEncoded, true),
                (Technique::Multipart, true),
                (Technique::Script, true),
                (Technique::Script, true),
            ],
        );
    }

    #[test]
    fn the_url_encoded_form_sends_a_url_encoded_body() {
        check(
            Technique::UrlEncoded,
            [
                (Technique::UrlEncoded, true),
                (Technique::UrlEncoded, false),
                (Technique::UrlEncoded, false),
                (Technique::UrlEncoded, false),
            ],
        );
    }

    #[test]
    fn the_multipart_form_sends_a_multipart_body_with_its_files() {
        check(
            Technique::Multipart,
            [
                (Technique::Multipart, false),
                (Technique::Multipart, true),
                (Technique::Multipart, false),
                (Technique::Multipart, false),
            ],
        );
    }

    #[test]
    fn the_plain_text_form_sends_the_body_with_its_equals_and_line_end() {
        check(
            Technique::PlainText,
            [
                (Technique::PlainText, false),
                (Technique::PlainText, false),
                (Technique::PlainText, false),
                (Technique::PlainText, false),
            ],
        );
        // A JSON body goes in as the name of one field, so the "=" and the
        // line end are what the server sees after it.
        let json = generate(
            &requests()[2].1,
            ORIGIN,
            &Options {
                technique: Technique::PlainText,
                auto_submit: true,
            },
        );
        assert!(
            json.page
                .contains("name=\"{&quot;q&quot;:&quot;a&amp;b&quot;}\""),
            "{}",
            json.page
        );
    }

    #[test]
    fn the_script_sends_the_exact_bytes() {
        check(
            Technique::Script,
            [
                (Technique::Script, true),
                (Technique::Script, true),
                (Technique::Script, true),
                (Technique::Script, true),
            ],
        );
        // A type that a form has goes along, any other is sent as text; a
        // method that needs a pre-flight can have its own.
        let expected = [
            ("no-cors", "application/x-www-form-urlencoded"),
            ("no-cors", "multipart/form-data; boundary=B"),
            ("cors", "application/json"),
            ("no-cors", "text/plain"),
        ];
        for ((name, request), (mode, kind)) in requests().into_iter().zip(expected) {
            let page = page_by(Technique::Script, &request).page;
            let method = Parsed::of(&request).method;
            for part in [
                format!("fetch(\"http://h.test/c\", {{method: \"{method}\", mode: '{mode}'"),
                "credentials: 'include'".to_string(),
                format!("headers: {{'Content-Type': \"{kind}\"}}"),
            ] {
                assert!(page.contains(&part), "{name}: {part}: {page}");
            }
        }
    }

    #[test]
    fn a_script_keeps_the_boundary_as_it_is_written() {
        for kind in ["boundary=aBc", "charset=utf-8; boundary=\"aBc\""] {
            let kind = format!("multipart/form-data; {kind}");
            let poc = page_by(Technique::Script, &request("POST", &kind, b"--aBc--"));
            assert!(
                poc.page
                    .contains("{'Content-Type': \"multipart/form-data; boundary=aBc\"}"),
                "{}",
                poc.page
            );
        }
    }

    fn page_by(technique: Technique, request: &[u8]) -> Poc {
        let options = Options {
            technique,
            auto_submit: true,
        };
        generate(request, ORIGIN, &options)
    }

    /// A browser refuses a fetch by GET that has a body.
    #[test]
    fn a_script_sends_no_body_with_get() {
        let request = b"GET /x?a=%2A HTTP/1.1\r\nHost: h\r\n\r\n";
        let poc = generate(request, ORIGIN, &Options::default());
        assert_eq!(poc.technique, Technique::Script, "a form writes * as it is");
        assert!(
            poc.page.contains("fetch(\"http://h.test/x?a=%2A\""),
            "{}",
            poc.page
        );
        assert!(!poc.page.contains("body:"), "{}", poc.page);
        let poc = page_by(
            Technique::Script,
            &super::tests::request("GET", "text/plain", b"x"),
        );
        assert!(!poc.page.contains("body:"), "{}", poc.page);
        assert!(
            poc.warnings.iter().any(|w| w.contains("body with GET")),
            "{:?}",
            poc.warnings
        );
    }

    /// Only a GET form replaces the query of its address, and a form has no
    /// other methods than GET and POST: another word is read as GET.
    #[test]
    fn a_form_keeps_the_query_of_its_address_and_posts() {
        for method in ["POST", "PUT"] {
            let raw = format!(
                "{method} /x?id=7&t=1 HTTP/1.1\r\nHost: h\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\r\na=1"
            );
            let poc = page_by(Technique::UrlEncoded, raw.as_bytes());
            assert!(
                poc.page
                    .contains("action=\"http://h.test/x?id=7&amp;t=1\" method=\"POST\""),
                "{}",
                poc.page
            );
            assert_eq!(
                poc.warnings.len(),
                usize::from(method == "PUT"),
                "{:?}",
                poc.warnings
            );
        }
    }

    /// A page is text: a form sends other bytes for what is not UTF-8, and
    /// CRLF for every line end.
    #[test]
    fn a_form_is_not_exact_where_the_page_cannot_hold_the_value() {
        let form = "application/x-www-form-urlencoded";
        for (body, exact) in [
            (&b"a=%C3%A9"[..], true),
            (b"a=%FF", false),
            (b"a=%00", false),
            (b"a=1%0D%0A2", true),
            (b"a=1%0A2", false),
        ] {
            let request = request("POST", form, body);
            let want = if exact {
                Technique::UrlEncoded
            } else {
                Technique::Script
            };
            let poc = generate(&request, ORIGIN, &Options::default());
            assert_eq!(poc.technique, want, "{}", String::from_utf8_lossy(body));
            let poc = page_by(Technique::UrlEncoded, &request);
            let warned = poc.warnings.iter().any(|w| w.contains("exactly"));
            assert_eq!(warned, !exact, "{:?}", poc.warnings);
        }
    }

    #[test]
    fn a_plain_text_form_splits_the_body_at_its_first_equals() {
        for (body, field, added) in [
            (
                &br#"{"u":"/?a=1"}"#[..],
                r#"value="1&quot;}""#,
                "adds a line end",
            ),
            (
                b"{}",
                r#"name="{}" value="""#,
                "adds a = sign and a line end",
            ),
        ] {
            let poc = page_by(
                Technique::PlainText,
                &request("POST", "application/json", body),
            );
            assert!(poc.page.contains(field), "{}", poc.page);
            assert!(
                poc.warnings.iter().any(|w| w.contains(added)),
                "{:?}",
                poc.warnings
            );
        }
    }

    /// From a file the browser refuses to change the address, which ends the
    /// script element it stands in.
    #[test]
    fn hiding_the_address_cannot_stop_the_page() {
        for technique in [
            Technique::UrlEncoded,
            Technique::Multipart,
            Technique::Script,
        ] {
            let poc = page_by(technique, &requests()[1].1);
            assert!(
                poc.page
                    .contains("<script>history.pushState('', '', '/');</script>"),
                "{}",
                poc.page
            );
        }
    }

    #[test]
    fn what_the_browser_sets_itself_is_no_warning() {
        let request = b"POST /x HTTP/1.1\r\nHost: h\r\nSec-Fetch-Site: same-origin\r\n\
            sec-ch-ua: x\r\nUpgrade-Insecure-Requests: 1\r\nCache-Control: no-cache\r\n\
            X-A: 1\r\nX-A: 2\r\n\r\n";
        let poc = generate(request, ORIGIN, &Options::default());
        assert_eq!(poc.warnings.len(), 1, "{:?}", poc.warnings);
        assert!(poc.warnings[0].contains("X-A"), "{:?}", poc.warnings);
    }

    /// #1878: the page sends the request it was made from.
    #[test]
    fn the_page_sends_the_requests_fields() {
        let request = b"POST /change HTTP/1.1\r\nHost: h\r\n\r\nemail=a%40b.c&x=1";
        let poc = generate(request, "http://h", &Options::default());
        assert!(
            poc.page.contains("action=\"http://h/change\"")
                && poc.page.contains("name=\"email\" value=\"a@b.c\"")
                && poc.page.contains("name=\"x\" value=\"1\""),
            "{}",
            poc.page
        );
    }

    /// #1878: the page sends the message it was made from, or says what
    /// differs; the body is not split at "&" whatever its type.
    #[test]
    fn a_form_follows_the_type_of_the_body() {
        let urlencoded = generate(
            &request("POST", "application/x-www-form-urlencoded", b"a=1+2%2B3&b="),
            ORIGIN,
            &Options::default(),
        );
        assert!(
            urlencoded.page.contains("name=\"a\" value=\"1 2+3\""),
            "{}",
            urlencoded.page
        );
        assert!(
            urlencoded.page.contains("name=\"b\" value=\"\""),
            "{}",
            urlencoded.page
        );
        assert!(!urlencoded.page.contains("enctype"), "{}", urlencoded.page);
        // The query of a URL-encoded body, made a query again.
        assert!(
            urlencoded.warnings.iter().all(|w| !w.contains("exactly")),
            "{:?}",
            urlencoded.warnings
        );

        let multipart = generate(
            &request("POST", "multipart/form-data; boundary=B", MULTIPART),
            ORIGIN,
            &Options::default(),
        );
        assert!(
            multipart.page.contains("enctype=\"multipart/form-data\""),
            "{}",
            multipart.page
        );
        assert!(
            multipart.page.contains("name=\"n\" value=\"x&amp;y\""),
            "{}",
            multipart.page
        );
        assert!(
            multipart.page.contains("type=\"file\" name=\"f\""),
            "{}",
            multipart.page
        );
        assert!(
            multipart.page.contains("atob(\"/wA=\")"),
            "{}",
            multipart.page
        );
        assert!(
            multipart
                .page
                .contains("new File([bytes], \"a.png\", { type: \"image/png\" })"),
            "{}",
            multipart.page
        );
        assert!(
            multipart.page.contains("elements[1].files"),
            "{}",
            multipart.page
        );

        // A body no form sends exactly goes by the script, and the page says
        // what a form could not have sent.
        let json = generate(
            &request("PUT", "application/json", br#"{"q":"a&b"}"#),
            ORIGIN,
            &Options::default(),
        );
        assert_eq!(json.technique, Technique::Script);
        assert!(json.page.contains("method: \"PUT\""), "{}", json.page);
        assert!(
            json.warnings
                .iter()
                .any(|w| w.contains("PUT needs a pre-flight")),
            "{:?}",
            json.warnings
        );
    }

    #[test]
    fn a_get_request_is_sent_as_its_query() {
        let request = b"GET /x?email=a%40b.c&x=1 HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let poc = generate(request, ORIGIN, &Options::default());
        assert_eq!(poc.technique, Technique::UrlEncoded);
        assert!(
            poc.page.contains("action=\"http://h.test/x\""),
            "{}",
            poc.page
        );
        assert!(poc.page.contains("method=\"GET\""), "{}", poc.page);
        assert!(!poc.page.contains("enctype"), "{}", poc.page);
        let (sent, original) = sent_by_page(&poc, request);
        assert_eq!(sent, original);
    }

    #[test]
    fn a_request_that_names_its_own_address_is_sent_there() {
        let request = b"POST http://other.test/x HTTP/1.1\r\nHost: h\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\r\na=1";
        let poc = generate(request, "http://proxy.test", &Options::default());
        assert!(
            poc.page.contains("action=\"http://other.test/x\""),
            "{}",
            poc.page
        );
    }

    #[test]
    fn the_page_can_wait_for_a_click() {
        for technique in [
            Technique::UrlEncoded,
            Technique::Multipart,
            Technique::Script,
        ] {
            let poc = generate(
                &request("POST", "application/x-www-form-urlencoded", b"a=1"),
                ORIGIN,
                &Options {
                    technique,
                    auto_submit: false,
                },
            );
            assert!(
                !poc.page.contains("HTMLFormElement.prototype.submit.call"),
                "{}",
                poc.page
            );
            assert!(!poc.page.contains("onclick();"), "{}", poc.page);
            assert!(
                poc.page.contains("type=\"submit\"") || poc.page.contains("<button"),
                "{}",
                poc.page
            );
            let poc = generate(
                &request("POST", "application/x-www-form-urlencoded", b"a=1"),
                ORIGIN,
                &Options {
                    technique,
                    auto_submit: true,
                },
            );
            assert!(
                poc.page.contains("HTMLFormElement.prototype.submit.call")
                    || poc.page.contains("onclick();"),
                "{}",
                poc.page
            );
        }
    }

    #[test]
    fn the_address_and_the_values_are_escaped_and_a_submit_field_does_not_break_the_page() {
        let request = b"POST /a\"b HTTP/1.1\r\nHost: h\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\r\n\
            submit=1&q=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E";
        let poc = generate(
            request,
            "http://h",
            &Options {
                technique: Technique::UrlEncoded,
                auto_submit: true,
            },
        );
        assert!(
            poc.page.contains("action=\"http://h/a&quot;b\""),
            "{}",
            poc.page
        );
        assert!(
            poc.page.contains("name=\"submit\" value=\"1\""),
            "{}",
            poc.page
        );
        assert!(
            poc.page
                .contains("name=\"q\" value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""),
            "{}",
            poc.page
        );
        // A field named "submit" hides form.submit().
        assert!(
            poc.page
                .contains("HTMLFormElement.prototype.submit.call(document.forms[0]);"),
            "{}",
            poc.page
        );
    }

    #[test]
    fn a_body_holding_the_end_of_a_script_does_not_end_it() {
        let body = br#"{"a":"</script><script>alert(1)</script>"}"#;
        let request = request("PUT", "application/json", body);
        let poc = generate(
            &request,
            ORIGIN,
            &Options {
                technique: Technique::Script,
                auto_submit: true,
            },
        );
        assert_eq!(poc.page.matches("</script>").count(), 2, "{}", poc.page);
        assert_eq!(script_body(&poc.page), body);
    }

    #[test]
    fn the_warnings_name_what_the_page_cannot_reproduce() {
        let request = b"PATCH /x HTTP/1.1\r\nHost: h.test\r\nX-Token: s3cret\r\n\
            Content-Type: application/json\r\n\r\n{}";
        let poc = generate(
            request,
            ORIGIN,
            &Options {
                technique: Technique::UrlEncoded,
                auto_submit: true,
            },
        );
        let named = |text: &str| poc.warnings.iter().any(|w| w.contains(text));
        assert!(
            named("X-Token") && named("pre-flight"),
            "{:?}",
            poc.warnings
        );
        assert!(named("application/json"), "{:?}", poc.warnings);
        assert!(named("PATCH"), "{:?}", poc.warnings);
        assert!(named("cannot send this body exactly"), "{:?}", poc.warnings);
        // The page says the same above the form.
        for warning in &poc.warnings {
            assert!(
                poc.page.contains(&format!("<!-- {}", comment(warning))),
                "{warning}: {}",
                poc.page
            );
        }
    }

    #[test]
    fn a_technique_is_named_as_the_command_line_and_the_tools_name_it() {
        for technique in Technique::ALL {
            assert_eq!(Technique::parse(technique.id()), Some(technique));
        }
        assert_eq!(Technique::parse("URL-Encoded"), Some(Technique::UrlEncoded));
        assert_eq!(Technique::parse("plain-text"), Some(Technique::PlainText));
        assert_eq!(Technique::parse("nonesuch"), None);
    }
}
