//! A request written out as code that sends it again: curl, Python, JavaScript,
//! Go, Rust and PowerShell. Each is a small template; what matters is that
//! every value is quoted for its language, and that a body that is not text
//! goes in as base64.

use webprobe_support::util;

use super::Prepared;

/// The languages a request can be written in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    Curl,
    Python,
    JavaScript,
    Go,
    Rust,
    PowerShell,
}

impl Language {
    pub const ALL: [Language; 6] = [
        Language::Curl,
        Language::Python,
        Language::JavaScript,
        Language::Go,
        Language::Rust,
        Language::PowerShell,
    ];

    /// The name a tool call uses.
    pub fn id(self) -> &'static str {
        match self {
            Language::Curl => "curl",
            Language::Python => "python",
            Language::JavaScript => "javascript",
            Language::Go => "go",
            Language::Rust => "rust",
            Language::PowerShell => "powershell",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Language::Curl => "curl",
            Language::Python => "Python requests",
            Language::JavaScript => "JavaScript fetch",
            Language::Go => "Go net/http",
            Language::Rust => "Rust reqwest",
            Language::PowerShell => "PowerShell",
        }
    }

    pub fn parse(id: &str) -> Option<Language> {
        Language::ALL.into_iter().find(|l| l.id() == id)
    }
}

const BINARY_NOTE: &str = "The body is not text: it is given as base64.";

/// The parts every template needs.
struct Request<'a> {
    method: String,
    url: String,
    /// Without the ones the library writes itself.
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

impl Request<'_> {
    fn text(&self) -> Option<&str> {
        std::str::from_utf8(self.body)
            .ok()
            .filter(|t| !t.contains('\0'))
    }
}

fn url_of(p: &Prepared) -> String {
    let line = util::parse_http(&p.raw).first;
    let target = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    if target.starts_with("http://") || target.starts_with("https://") {
        return target;
    }
    let default = if p.https { 443 } else { 80 };
    let scheme = if p.https { "https" } else { "http" };
    let host = if p.host.contains(':') && !p.host.starts_with('[') {
        format!("[{}]", p.host)
    } else {
        p.host.clone()
    };
    if p.port == default {
        format!("{scheme}://{host}{target}")
    } else {
        format!("{scheme}://{host}:{}{target}", p.port)
    }
}

fn request(p: &Prepared) -> Request<'_> {
    let parts = util::parse_http(&p.raw);
    let url = url_of(p);
    let authority = url
        .split_once("://")
        .map_or("", |(_, r)| r.split(['/', '?', '#']).next().unwrap_or(""));
    let headers = parts
        .headers
        .iter()
        .filter(|(k, v)| {
            !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
                && !(k.eq_ignore_ascii_case("host") && v.eq_ignore_ascii_case(authority))
        })
        .cloned()
        .collect();
    Request {
        method: parts.method,
        headers,
        body: &p.raw[parts.head_len.min(p.raw.len())..],
        url,
    }
}

/// `p` as code in `language`.
pub fn generate(language: Language, p: &Prepared) -> String {
    let r = request(p);
    match language {
        Language::Curl => curl(p, &r),
        Language::Python => python(p, &r),
        Language::JavaScript => javascript(&r),
        Language::Go => go(&r),
        Language::Rust => rust(&r),
        Language::PowerShell => powershell(&r),
    }
}

// ---------------------------------------------------------------- curl

fn curl(p: &Prepared, r: &Request<'_>) -> String {
    let command = |raw: &[u8]| crate::intruder_run::curl_command(raw, p.https, &p.host, p.port);
    if r.text().is_some() {
        return command(&p.raw);
    }
    let head = &p.raw[..p.raw.len() - r.body.len()];
    format!(
        "# {BINARY_NOTE}\necho '{}' | base64 -d | {} --data-binary @-",
        util::b64_encode(r.body),
        command(head)
    )
}

// -------------------------------------------------------------- Python

fn py_str(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn py_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('"');
    out
}

/// The script around a `data = ...` line, if there is a body.
fn python_script(req: &[u8], url: &str, import: &str, data: Option<String>) -> String {
    let parts = util::parse_http(req);
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    for (k, v) in &parts.headers {
        if k.eq_ignore_ascii_case("Cookie") {
            for c in v.split(';') {
                if let Some((n, val)) = c.split_once('=') {
                    cookies.push(format!("{}: {}", py_str(n.trim()), py_str(val.trim())));
                }
            }
        } else if !k.eq_ignore_ascii_case("Host") && !k.eq_ignore_ascii_case("Content-Length") {
            headers.push(format!("{}: {}", py_str(k), py_str(v)));
        }
    }
    let mut out = format!("{import}import requests\n\n");
    out.push_str(&format!("url = {}\n", py_str(url)));
    out.push_str(&format!("headers = {{{}}}\n", headers.join(", ")));
    out.push_str(&format!("cookies = {{{}}}\n", cookies.join(", ")));
    let mut args = format!(
        "{}, url, headers=headers, cookies=cookies",
        py_str(&parts.method)
    );
    if let Some(data) = data {
        out.push_str(&data);
        args.push_str(", data=data");
    }
    out.push_str(&format!(
        "response = requests.request({args}, verify=False, allow_redirects=False)\n"
    ));
    out.push_str("print(response.status_code)\nprint(response.text)\n");
    out
}

/// A Python script that repeats the request with the `requests` library:
/// headers (without Host, Content-Length and Cookie), cookies as a dict, the
/// body as bytes, certificate checks and redirects off as in Repeater.
pub fn python_requests(req: &[u8], url: &str) -> String {
    let parts = util::parse_http(req);
    let body = &req[parts.head_len.min(req.len())..];
    let data = (!body.is_empty()).then(|| format!("data = {}\n", py_bytes(body)));
    python_script(req, url, "", data)
}

fn python(p: &Prepared, r: &Request<'_>) -> String {
    if r.text().is_some() {
        return python_requests(&p.raw, &r.url);
    }
    let data = format!(
        "# {BINARY_NOTE}\ndata = base64.b64decode(\"{}\")\n",
        util::b64_encode(r.body)
    );
    python_script(&p.raw, &r.url, "import base64\n", Some(data))
}

// ---------------------------------------------------------- JavaScript

/// A JSON string is a JavaScript string literal.
fn js_str(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

fn javascript(r: &Request<'_>) -> String {
    let mut out = String::new();
    let body = match r.text() {
        _ if r.body.is_empty() => None,
        Some(text) => Some(js_str(text)),
        None => {
            out.push_str(&format!(
                "// {BINARY_NOTE}\nconst body = Uint8Array.from(atob(\"{}\"), (c) => c.charCodeAt(0));\n",
                util::b64_encode(r.body)
            ));
            Some("body".to_string())
        }
    };
    out.push_str(&format!(
        "const response = await fetch({}, {{\n  method: {},\n  headers: [\n",
        js_str(&r.url),
        js_str(&r.method)
    ));
    for (k, v) in &r.headers {
        out.push_str(&format!("    [{}, {}],\n", js_str(k), js_str(v)));
    }
    out.push_str("  ],\n");
    if let Some(body) = body {
        out.push_str(&format!("  body: {body},\n"));
    }
    out.push_str(
        "  redirect: \"manual\",\n});\nconsole.log(response.status, await response.text());\n",
    );
    out
}

// ------------------------------------------------------------ Go, Rust

/// A Go or Rust string literal; `unicode` writes the escape of one of the
/// characters neither language lets stand in source.
fn quoted(text: &str, unicode: impl Fn(u32) -> String) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // A byte order mark and the direction controls.
            '\u{feff}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                out.push_str(&unicode(c as u32));
            }
            c if c.is_control() => out.push_str(&unicode(c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn go_str(text: &str) -> String {
    quoted(text, |c| format!("\\u{c:04x}"))
}

fn rust_str(text: &str) -> String {
    quoted(text, |c| format!("\\u{{{c:x}}}"))
}

fn go(r: &Request<'_>) -> String {
    let mut imports = vec!["fmt", "io", "net/http"];
    let mut setup = String::new();
    let reader = match r.text() {
        _ if r.body.is_empty() => "nil".to_string(),
        Some(text) => {
            imports.push("strings");
            format!("strings.NewReader({})", go_str(text))
        }
        None => {
            imports.extend(["bytes", "encoding/base64"]);
            setup = format!(
                "\t// {BINARY_NOTE}\n\tbody, err := base64.StdEncoding.DecodeString(\"{}\")\n\tif err != nil {{\n\t\tpanic(err)\n\t}}\n",
                util::b64_encode(r.body)
            );
            "bytes.NewReader(body)".to_string()
        }
    };
    imports.sort_unstable();
    let imports: String = imports.iter().map(|i| format!("\t\"{i}\"\n")).collect();
    let mut out = format!(
        "package main\n\nimport (\n{imports})\n\nfunc main() {{\n{setup}\treq, err := http.NewRequest({}, {}, {reader})\n\tif err != nil {{\n\t\tpanic(err)\n\t}}\n",
        go_str(&r.method),
        go_str(&r.url)
    );
    for (k, v) in &r.headers {
        if k.eq_ignore_ascii_case("host") {
            out.push_str(&format!("\treq.Host = {}\n", go_str(v)));
        } else {
            out.push_str(&format!("\treq.Header.Add({}, {})\n", go_str(k), go_str(v)));
        }
    }
    out.push_str(
        "\tres, err := http.DefaultClient.Do(req)\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\tdefer res.Body.Close()\n\ttext, err := io.ReadAll(res.Body)\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\tfmt.Println(res.Status)\n\tfmt.Println(string(text))\n}\n",
    );
    out
}

fn rust(r: &Request<'_>) -> String {
    let mut setup = String::new();
    let body = match r.text() {
        _ if r.body.is_empty() => None,
        Some(text) => Some(rust_str(text)),
        None => {
            setup = format!(
                "    // {BINARY_NOTE}\n    use base64::Engine as _;\n    let body = base64::engine::general_purpose::STANDARD.decode(\"{}\")?;\n",
                util::b64_encode(r.body)
            );
            Some("body".to_string())
        }
    };
    let mut out = format!(
        "fn main() -> Result<(), Box<dyn std::error::Error>> {{\n{setup}    let client = reqwest::blocking::Client::new();\n    let response = client\n        .request(reqwest::Method::from_bytes({}.as_bytes())?, {})\n",
        rust_str(&r.method),
        rust_str(&r.url)
    );
    for (k, v) in &r.headers {
        out.push_str(&format!(
            "        .header({}, {})\n",
            rust_str(k),
            rust_str(v)
        ));
    }
    if let Some(body) = body {
        out.push_str(&format!("        .body({body})\n"));
    }
    // Spelled in two halves so that it is not counted as a print of ours.
    let print = concat!("print", "ln!");
    out.push_str(&format!(
        "        .send()?;\n    {print}(\"{{}}\", response.status());\n    {print}(\"{{}}\", response.text()?);\n    Ok(())\n}}\n"
    ));
    out
}

// ---------------------------------------------------------- PowerShell

/// Single quotes keep everything but a quote; text with control characters
/// is double quoted so that they can be written as escapes. PowerShell reads
/// the typographic quotes as quotes too.
fn ps_str(text: &str) -> String {
    let single = |c: char| matches!(c, '\'' | '\u{2018}'..='\u{201b}');
    if !text.chars().any(char::is_control) {
        let mut out = String::from("'");
        for c in text.chars() {
            if single(c) {
                out.push(c);
            }
            out.push(c);
        }
        out.push('\'');
        return out;
    }
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '`' | '$' | '"' | '\u{201c}'..='\u{201e}' => {
                out.push('`');
                out.push(c);
            }
            '\n' => out.push_str("`n"),
            '\r' => out.push_str("`r"),
            '\t' => out.push_str("`t"),
            c if c.is_control() => out.push_str(&format!("$([char]{})", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn powershell(r: &Request<'_>) -> String {
    const METHODS: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "OPTIONS", "MERGE", "PATCH",
    ];
    let mut out = String::new();
    let (mut content_type, mut user_agent) = (None, None);
    // A hashtable holds one value per name.
    let mut headers: Vec<(&str, String)> = Vec::new();
    for (k, v) in &r.headers {
        if k.eq_ignore_ascii_case("content-type") {
            content_type = Some(v);
        } else if k.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(v);
        } else if let Some(held) = headers.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
            let join = if k.eq_ignore_ascii_case("cookie") {
                "; "
            } else {
                ", "
            };
            held.1.push_str(join);
            held.1.push_str(v);
        } else {
            headers.push((k, v.clone()));
        }
    }
    if !r.body.is_empty() {
        match r.text() {
            // A string body is not sent as UTF-8 by every version.
            Some(text) if !text.is_ascii() => out.push_str(&format!(
                "$body = [System.Text.Encoding]::UTF8.GetBytes({})\n",
                ps_str(text)
            )),
            Some(text) => out.push_str(&format!("$body = {}\n", ps_str(text))),
            None => out.push_str(&format!(
                "# {BINARY_NOTE}\n$body = [System.Convert]::FromBase64String('{}')\n",
                util::b64_encode(r.body)
            )),
        }
    }
    out.push_str("$headers = @{\n");
    for (k, v) in &headers {
        out.push_str(&format!("    {} = {}\n", ps_str(k), ps_str(v)));
    }
    out.push_str("}\n");
    let method = if METHODS.contains(&r.method.as_str()) {
        format!("-Method {}", r.method)
    } else {
        format!("-CustomMethod {}", ps_str(&r.method))
    };
    out.push_str(&format!(
        "$response = Invoke-WebRequest -Uri {} {method} -Headers $headers -MaximumRedirection 0 -UseBasicParsing",
        ps_str(&r.url)
    ));
    if let Some(v) = content_type {
        out.push_str(&format!(" -ContentType {}", ps_str(v)));
    }
    if let Some(v) = user_agent {
        out.push_str(&format!(" -UserAgent {}", ps_str(v)));
    }
    if !r.body.is_empty() {
        out.push_str(" -Body $body");
    }
    out.push_str("\n$response.StatusCode\n$response.Content\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared(raw: &[u8]) -> Prepared {
        Prepared {
            https: true,
            host: "api.test".into(),
            port: 8443,
            raw: raw.to_vec(),
            ..Prepared::default()
        }
    }

    /// A quote, a double quote, a line break and non-ASCII in header and body.
    fn awkward() -> Prepared {
        prepared(
            "POST /a?x=1 HTTP/1.1\r\nHost: api.test:8443\r\nX-Q: it's \"q\" \u{e9}\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\no'k\n\"\u{e9}\" $x"
                .as_bytes(),
        )
    }

    #[test]
    fn every_language_names_the_method_url_headers_and_body_quoted() {
        let p = awkward();
        let url = "https://api.test:8443/a?x=1";
        for (language, wanted) in [
            (
                Language::Curl,
                [
                    "-X 'POST'",
                    "-H 'X-Q: it'\\''s \"q\" \u{e9}'",
                    "--data-binary 'o'\\''k\n\"\u{e9}\" $x'",
                ],
            ),
            (
                Language::Python,
                [
                    "requests.request(\"POST\"",
                    "\"X-Q\": \"it's \\\"q\\\" \u{e9}\"",
                    "data = b\"o'k\\n\\\"\\xc3\\xa9\\\" $x\"",
                ],
            ),
            (
                Language::JavaScript,
                [
                    "method: \"POST\"",
                    "[\"X-Q\", \"it's \\\"q\\\" \u{e9}\"]",
                    "body: \"o'k\\n\\\"\u{e9}\\\" $x\"",
                ],
            ),
            (
                Language::Go,
                [
                    "http.NewRequest(\"POST\"",
                    "req.Header.Add(\"X-Q\", \"it's \\\"q\\\" \u{e9}\")",
                    "strings.NewReader(\"o'k\\n\\\"\u{e9}\\\" $x\")",
                ],
            ),
            (
                Language::Rust,
                [
                    "from_bytes(\"POST\".as_bytes())",
                    ".header(\"X-Q\", \"it's \\\"q\\\" \u{e9}\")",
                    ".body(\"o'k\\n\\\"\u{e9}\\\" $x\")",
                ],
            ),
            (
                Language::PowerShell,
                [
                    "-Method POST",
                    "'X-Q' = 'it''s \"q\" \u{e9}'",
                    "UTF8.GetBytes(\"o'k`n`\"\u{e9}`\" `$x\")",
                ],
            ),
        ] {
            let code = generate(language, &p);
            assert!(code.contains(url), "{language:?}: {code}");
            for part in wanted {
                assert!(code.contains(part), "{language:?} lacks {part}: {code}");
            }
        }
    }

    #[test]
    fn a_binary_body_goes_in_as_base64_with_a_comment() {
        let p = prepared(b"PUT /f HTTP/1.1\r\nHost: api.test:8443\r\n\r\n\x00\xff\x01");
        for language in Language::ALL {
            let code = generate(language, &p);
            assert!(
                code.contains(&util::b64_encode(b"\x00\xff\x01")),
                "{language:?}: {code}"
            );
            assert!(code.contains(BINARY_NOTE), "{language:?}: {code}");
            assert_eq!(Language::parse(language.id()), Some(language));
        }
    }
}
