//! Link, URL and form planning helpers for the crawler, extracted from
//! webprobe-core (crate split phase 1). Pure functions over request and
//! response bytes; the engine that drives them stays in webprobe-core.

use std::collections::BTreeSet;

use webprobe_support::util;

/// Paths named by robots.txt Allow/Disallow lines (wildcards dropped).
pub fn robots_paths(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let l = line.trim();
        let lower = l.to_ascii_lowercase();
        let rest = if lower.starts_with("disallow:") {
            &l[9..]
        } else if lower.starts_with("allow:") {
            &l[6..]
        } else {
            continue;
        };
        let p = rest
            .trim()
            .split(['*', '$', '#'])
            .next()
            .unwrap_or("")
            .trim();
        if p.starts_with('/') && !out.contains(&p.to_string()) {
            out.push(p.to_string());
        }
    }
    out
}

/// The URLs a sitemap names: in `<loc>` and `<link>` (as text or `href`) of
/// an XML one, or one to a line of a plain text one.
pub fn sitemap_locs(body: &str) -> Vec<String> {
    let text = body.trim_start_matches('\u{feff}').trim_start();
    if !text.starts_with('<') {
        return (text.lines().map(str::trim))
            .filter(|l| l.starts_with("http://") || l.starts_with("https://"))
            .filter(|l| !l.contains(char::is_whitespace))
            .map(str::to_string)
            .collect();
    }
    // A page an application serves for any address is no sitemap.
    if text.to_ascii_lowercase().contains("<html") {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for tag in text.split('<').skip(1) {
        let Some((head, after)) = tag.split_once('>') else {
            continue;
        };
        let name = head
            .split([' ', '\t', '\r', '\n', '/'])
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or("").to_ascii_lowercase();
        if local != "loc" && local != "link" {
            continue;
        }
        if local == "link"
            && let Some(href) = head.split_once("href=").map(|(_, v)| v)
            && let Some(quote) = href.chars().next().filter(|c| *c == '"' || *c == '\'')
            && let Some((value, _)) = href[1..].split_once(quote)
        {
            out.push(xml_text(value));
        }
        let inside = if after.trim().is_empty() {
            // The text may be a CDATA section, which the split above cut off.
            let at = tag.as_ptr() as usize - text.as_ptr() as usize + tag.len();
            text[at..]
                .strip_prefix("<![CDATA[")
                .and_then(|c| c.split_once("]]>"))
                .map_or("", |c| c.0)
                .to_string()
        } else {
            xml_text(after)
        };
        if !inside.trim().is_empty() {
            out.push(inside.trim().to_string());
        }
    }
    out.dedup();
    out
}

/// XML character data with its predefined entities read.
fn xml_text(s: &str) -> String {
    s.trim()
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// A crawl location: the path plus the sorted query parameter names (Burp
/// treats requests differing only in parameter values as one location).
pub fn location_key(path: &str) -> String {
    match path.split_once('?') {
        Some((p, q)) => {
            let mut names: Vec<&str> = q
                .split('&')
                .map(|kv| kv.split('=').next().unwrap_or(""))
                .collect();
            names.sort_unstable();
            names.dedup();
            format!("{p}?{}", names.join("&"))
        }
        None => path.to_string(),
    }
}

/// CRLF line endings in the head of a request saved by an editor with bare
/// LF, and a Content-Length that matches the body.
pub fn normalise_request(raw: &[u8]) -> Vec<u8> {
    let raw = if raw.windows(4).any(|w| w == b"\r\n\r\n") {
        raw.to_vec()
    } else {
        let (head, body) = match raw.windows(2).position(|w| w == b"\n\n") {
            Some(i) => (&raw[..i], &raw[i + 2..]),
            None => (raw.strip_suffix(b"\n").unwrap_or(raw), &raw[raw.len()..]),
        };
        let mut out = Vec::with_capacity(raw.len() + 32);
        for line in head.split(|b| *b == b'\n') {
            out.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    };
    util::update_content_length(&raw)
}

#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct FormField {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub opts: Vec<String>,
    /// The limits the page puts on what is filled in; empty when it sets none.
    #[serde(default)]
    pub min: String,
    #[serde(default)]
    pub max: String,
    #[serde(default)]
    pub minlength: String,
    #[serde(default)]
    pub maxlength: String,
    /// The kinds of file a file control asks for, as its `accept` says.
    #[serde(default)]
    pub accept: String,
    /// The page has this checkbox or radio button on.
    #[serde(default)]
    pub checked: bool,
    /// The options the page has chosen in a select that takes several.
    #[serde(default)]
    pub picked: Option<Vec<String>>,
}

/// What a crawler sends through a file control.
#[derive(Debug, serde::Serialize)]
pub struct Upload {
    pub name: String,
    pub kind: &'static str,
    pub bytes: &'static [u8],
}

const GIF: &[u8] =
    b"GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\
    \x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82";
const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9";

/// The kinds of file there is a small sample of: extension, type, content.
const SAMPLES: &[(&str, &str, &[u8])] = &[
    ("gif", "image/gif", GIF),
    ("png", "image/png", PNG),
    ("jpg", "image/jpeg", JPEG),
    ("jpeg", "image/jpeg", JPEG),
    (
        "svg",
        "image/svg+xml",
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    ),
    (
        "pdf",
        "application/pdf",
        b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n",
    ),
    ("txt", "text/plain", b"test upload\n"),
    ("csv", "text/csv", b"name,value\ntest,1\n"),
    ("json", "application/json", b"{}"),
    ("xml", "application/xml", b"<?xml version=\"1.0\"?><test/>"),
    ("xml", "text/xml", b"<?xml version=\"1.0\"?><test/>"),
    ("html", "text/html", b"<p>test</p>"),
    (
        "zip",
        "application/zip",
        b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ),
];

/// A file of a kind `accept` allows: the first it names that there is a sample
/// of, else one with the first extension it names, else an image.
pub fn upload_for(accept: &str) -> Upload {
    let wanted: Vec<String> = accept
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let sample = wanted.iter().find_map(|w| {
        SAMPLES
            .iter()
            .find(|(ext, kind, _)| match w.strip_prefix('.') {
                Some(w) => w == *ext,
                None => match w.strip_suffix("/*") {
                    Some(family) => kind.split('/').next() == Some(family),
                    None => w == kind,
                },
            })
    });
    let file = |(ext, kind, bytes): &(&str, &'static str, &'static [u8])| Upload {
        name: format!("upload.{ext}"),
        kind,
        bytes,
    };
    if let Some(sample) = sample {
        return file(sample);
    }
    let named = wanted.iter().find_map(|w| {
        w.strip_prefix('.')
            .filter(|e| (1..=8).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()))
    });
    match named {
        Some(ext) => Upload {
            name: format!("upload.{ext}"),
            kind: "application/octet-stream",
            bytes: b"test upload\n",
        },
        None => file(&SAMPLES[0]),
    }
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct FormSpec {
    #[serde(default)]
    pub index: usize,
    pub action: String,
    pub method: String,
    pub fields: Vec<FormField>,
    /// What each submit button of the form says of itself (name, value,
    /// text), in the order of the page.
    #[serde(default)]
    pub buttons: Vec<String>,
}

/// JavaScript: whether `b` submits its form. Read from the attribute, since
/// not every engine reports `type` for a `<button>` that names none.
pub const SUBMITS_JS: &str = r#"b => !b.disabled && ['submit', 'image'].includes(
    (b.getAttribute('type') || (b.tagName === 'BUTTON' ? 'submit' : '')).toLowerCase())"#;

/// Each further submit button is used once; more than this many are not.
const FURTHER_BUTTONS: usize = 4;

/// Whether a button reads as one that destroys something or ends the session.
pub fn destructive(label: &str) -> bool {
    let label = label.to_ascii_lowercase();
    let words: Vec<&str> = label.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    words.iter().any(|w| {
        matches!(
            *w,
            "delete"
                | "remove"
                | "reset"
                | "cancel"
                | "destroy"
                | "drop"
                | "clear"
                | "deactivate"
                | "unsubscribe"
                | "revoke"
                | "logout"
                | "logoff"
                | "signout"
        )
    }) || words
        .windows(2)
        .any(|w| matches!(w, ["log" | "sign", "out" | "off"]))
}

/// What the address of a sign-up page or form says.
pub const SIGN_UP_WORDS: [&str; 8] = [
    "register",
    "registration",
    "signup",
    "sign-up",
    "sign_up",
    "createaccount",
    "create-account",
    "/join",
];

/// Whether an address says that one signs up there.
pub fn says_sign_up(address: &str) -> bool {
    let address = address.to_ascii_lowercase();
    SIGN_UP_WORDS.iter().any(|w| address.contains(w))
}

/// A form that signs someone in: one password and at most a name beside it,
/// and no address that says it registers. The page may well: many a sign-up
/// page has the login form in its header.
pub fn signs_in(form: &FormSpec) -> bool {
    let count = |kinds: &[&str]| {
        let is = |f: &&FormField| kinds.iter().any(|k| f.kind.eq_ignore_ascii_case(k));
        form.fields.iter().filter(is).count()
    };
    count(&["password"]) == 1
        && count(&["text", "email", "tel"]) <= 1
        && !says_sign_up(&form.action)
}

/// The submit buttons to use besides the first.
pub fn further_buttons(f: &FormSpec) -> Vec<usize> {
    (1..f.buttons.len())
        .filter(|i| !destructive(&f.buttons[*i]))
        .take(FURTHER_BUTTONS)
        .collect()
}

fn rand_letters(n: usize) -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    (0..n)
        .map(|_| {
            let c = g.gen_range(0..52u8);
            (if c < 26 { b'a' + c } else { b'A' + c - 26 }) as char
        })
        .collect()
}

/// The value Burp's crawler fills into an empty control (observed on build
/// 52685: random letters, number 40434, tel 521-547-2839, date 1965-3-6, a
/// password like j9S!s2k!F6). Email and URL values stay on example.com and the
/// target origin: Burp's own point at burpcollaborator.net, which could make
/// the target reach an out-of-scope host.
fn fill_value(kind: &str, origin: &str, field: &FormField) -> String {
    within_limits(kind, sample_value(kind, origin), field)
}

/// `value`, moved inside the limits the control states: a server or a
/// browser that checks them would refuse the form otherwise.
fn within_limits(kind: &str, mut value: String, field: &FormField) -> String {
    match kind {
        "number" | "range" => {
            let number = |s: &str| s.trim().parse::<f64>().ok();
            if let (Some(v), Some(max)) = (number(&value), number(&field.max))
                && v > max
            {
                value = field.max.trim().to_string();
            }
            if let (Some(v), Some(min)) = (number(&value), number(&field.min))
                && v < min
            {
                value = field.min.trim().to_string();
            }
        }
        // ISO dates compare as they read.
        "date" => {
            if !field.max.is_empty() && value > field.max {
                value = field.max.clone();
            }
            if !field.min.is_empty() && value < field.min {
                value = field.min.clone();
            }
        }
        _ => {
            if let Ok(max) = field.maxlength.trim().parse::<usize>()
                && value.len() > max
            {
                match value.split_once('@') {
                    // An address stays an address.
                    Some((local, host)) if max > host.len() + 1 => {
                        value = format!("{}@{host}", &local[..max - host.len() - 1]);
                    }
                    _ => value.truncate(max),
                }
            }
            if let Ok(min) = field.minlength.trim().parse::<usize>() {
                let short = min.min(256).saturating_sub(value.len());
                match value.find('@') {
                    Some(at) => value.insert_str(at, &rand_letters(short)),
                    None => value.push_str(&rand_letters(short)),
                }
            }
        }
    }
    value
}

fn sample_value(kind: &str, origin: &str) -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    match kind {
        "email" => format!("{}@example.com", rand_letters(8)),
        "number" => "40434".into(),
        "tel" => "521-547-2839".into(),
        "date" => "1965-03-06".into(),
        "url" => format!("{origin}/{}", rand_letters(8)),
        "password" => {
            let l = |g: &mut rand::rngs::ThreadRng| (b'a' + g.gen_range(0..26)) as char;
            let u = |g: &mut rand::rngs::ThreadRng| (b'A' + g.gen_range(0..26)) as char;
            let d = |g: &mut rand::rngs::ThreadRng| (b'0' + g.gen_range(0..10)) as char;
            format!(
                "{}{}{}!{}{}{}!{}{}",
                l(&mut g),
                d(&mut g),
                u(&mut g),
                l(&mut g),
                d(&mut g),
                l(&mut g),
                u(&mut g),
                d(&mut g)
            )
        }
        _ => rand_letters(8),
    }
}

/// The kind a control is filled as: its type, refined by its name the way a
/// form filler must for SPA inputs typed "text" (email / password / phone).
fn fill_kind(fl: &FormField) -> String {
    let n = fl.name.to_ascii_lowercase();
    match fl.kind.as_str() {
        "text" | "search" | "" if n.contains("email") || n.contains("mail") => "email".into(),
        "text" if n.contains("pass") => "password".into(),
        "text" if n.contains("phone") || n.contains("tel") => "tel".into(),
        k => k.into(),
    }
}

/// Burp's fill plan for one submission: (field index, value, checked). Only
/// controls that change are listed. `filled`: empty controls get Burp-style
/// values and every checkbox / first radio of a group is on; otherwise the
/// form is submitted as the page left it (empty plan). Hidden, prefilled and
/// file controls are left alone.
pub fn form_plan(f: &FormSpec, filled: bool, origin: &str) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    if !filled {
        return out;
    }
    let mut radios: BTreeSet<String> = BTreeSet::new();
    for (i, fl) in f.fields.iter().enumerate() {
        match fl.kind.as_str() {
            "submit" | "image" | "button" | "reset" | "hidden" => {}
            // The browser is handed the file itself, not a path to one.
            "file" => out.push((
                i,
                serde_json::to_string(&upload_for(&fl.accept)).unwrap_or_default(),
                false,
            )),
            "checkbox" => out.push((i, String::new(), true)),
            "radio" => {
                if radios.insert(fl.name.clone()) {
                    out.push((i, String::new(), true));
                }
            }
            "select" | "select-one" | "select-multiple" => {
                if fl.value.is_empty()
                    && let Some(o) = fl.opts.iter().find(|o| !o.is_empty())
                {
                    out.push((i, o.clone(), false));
                }
            }
            _ => {
                if fl.value.is_empty() {
                    out.push((i, fill_value(&fill_kind(fl), origin, fl), false));
                }
            }
        }
    }
    out
}

/// JavaScript that applies a fill plan to form `fi` the way a user would
/// (native value setter + input/change/blur events, so framework-bound
/// controls see it) and submits it through its submit button, so the page's
/// own handlers send whatever request the application really makes.
pub fn fill_and_submit_js(fi: usize, plan: &[(usize, String, bool)], button: usize) -> String {
    let plan = serde_json::to_string(plan).unwrap_or_else(|_| "[]".into());
    format!(
        r#"((fi, plan) => {{
  const f = document.querySelectorAll('form')[fi];
  if (!f) return false;
  const els = Array.from(f.elements).filter(e => e.name && !e.disabled);
  for (const [i, v, chk] of plan) {{
    const e = els[i];
    if (!e) continue;
    if (e.type === 'checkbox' || e.type === 'radio') {{ if (e.checked !== chk) e.click(); continue; }}
    if (e.type === 'file') {{
      try {{
        const u = JSON.parse(v), file = new File([new Uint8Array(u.bytes)], u.name, {{type: u.kind}});
        if (typeof DataTransfer === 'function') {{
          const dt = new DataTransfer();
          dt.items.add(file);
          e.files = dt.files;
        }} else {{
          // No way to fill the control itself: the page's script still reads this.
          Object.defineProperty(e, 'files', {{configurable: true, value: [file]}});
        }}
        e.dispatchEvent(new Event('change', {{bubbles: true}}));
      }} catch (_) {{}}
      continue;
    }}
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
    for (const t of ['input', 'change', 'blur']) e.dispatchEvent(new Event(t, {{bubbles: true}}));
  }}
  const btn = Array.from(f.querySelectorAll('button, input[type=submit], input[type=image]')).filter({SUBMITS_JS})[{button}];
  if (btn) btn.click(); else if (f.requestSubmit) f.requestSubmit(); else f.submit();
  return true;
}})({fi}, {plan})"#
    )
}

/// The origin (`scheme://host[:port]`) of a URL, as written.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (end > 0).then(|| {
        format!(
            "{}://{}",
            scheme.to_ascii_lowercase(),
            rest[..end].to_ascii_lowercase()
        )
    })
}

/// True when `url` is on exactly `origin` (`scheme://host[:port]`). A plain
/// prefix test let `http://example.com.evil.tld/` pass for
/// `http://example.com`, and `http://127.0.0.1:8080/` for
/// `http://127.0.0.1`: the crawler then requested, and the scanner actively
/// audited, hosts outside the start origin.
pub fn same_origin(url: &str, origin: &str) -> bool {
    match (
        comparable_origin(url),
        comparable_origin(origin.trim_end_matches('/')),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// A URL's origin in one form for comparing (#876 review): scheme and host
/// lower-cased (an IPv6 zone identifier keeps its case), the scheme's
/// default port dropped. None without a scheme or a host.
pub fn comparable_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        (
            &authority[..=close],
            authority[close + 1..].strip_prefix(':'),
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let default = match scheme.as_str() {
        "https" => "443",
        "http" => "80",
        _ => "",
    };
    let host = lower_host(host);
    Some(match port.filter(|p| !p.is_empty() && *p != default) {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// A host name lower-cased (host names are case-insensitive), except an
/// IPv6 zone identifier after `%`, which names an interface and keeps its
/// case.
pub fn lower_host(host: &str) -> String {
    match host.find('%') {
        Some(i) => format!("{}{}", host[..i].to_ascii_lowercase(), &host[i..]),
        None => host.to_ascii_lowercase(),
    }
}

/// Redirect targets in a response, as Burp's redirect sinks see them:
/// burp.Zxzj (3xx `Location`, or a `Refresh` header's `url=`), burp.Zgi5
/// (`<meta http-equiv="refresh" content="...url=...">`). Sink literals were
/// decoded with Burp's own string decoder.
pub fn redirect_targets(resp: &[u8]) -> Vec<String> {
    let p = webprobe_support::util::parse_http(resp);
    let mut out = Vec::new();
    let status: u16 = p.status.trim().parse().unwrap_or(0);
    if (300..400).contains(&status)
        && let Some(l) = webprobe_support::util::get_header(&p.headers, "location")
    {
        out.push(l.trim().to_string());
    }
    let after_url = |s: &str| -> Option<String> {
        let low = s.to_ascii_lowercase();
        low.find("url=").map(|i| {
            s[i + 4..]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string()
        })
    };
    if let Some(r) =
        webprobe_support::util::get_header(&p.headers, "refresh").and_then(|r| after_url(&r))
    {
        out.push(r);
    }
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let low = body.to_ascii_lowercase();
    let mut i = 0;
    while let Some(m) = low[i..].find("<meta").map(|x| x + i) {
        let end = low[m..].find('>').map(|x| x + m).unwrap_or(low.len());
        let tag = &body[m..end];
        let tl = &low[m..end];
        if tl.contains("http-equiv")
            && tl.contains("refresh")
            && let Some(u) = attribute(tag, "content").and_then(|c| after_url(&c))
        {
            out.push(u);
        }
        i = end.max(m + 5);
    }
    out
}

/// The attribute value at the start of `rest`, its character references
/// decoded (`?a=1&amp;b=2` names `?a=1&b=2`).
fn attribute_value(rest: &str) -> String {
    let written = match rest.chars().next() {
        Some(q @ ('"' | '\'')) => rest[1..].split(q).next(),
        _ => rest.split([' ', '>', '\t', '\n']).next(),
    };
    webprobe_support::util::html_decode(written.unwrap_or(""))
}

/// The value of attribute `name` in an HTML start tag.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let low = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = low[from..].find(name).map(|i| i + from) {
        from = at + name.len();
        let named = low[..at].ends_with(|c: char| c.is_whitespace() || "\"'/".contains(c));
        if named && let Some(value) = tag[from..].trim_start().strip_prefix('=') {
            return Some(attribute_value(value.trim_start()));
        }
    }
    None
}

/// The document's `<base href>`.
fn base_href(resp: &[u8]) -> Option<String> {
    let p = webprobe_support::util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]);
    let low = body.to_ascii_lowercase();
    let tag = low
        .match_indices("<base")
        .map(|(i, m)| (i, i + m.len()))
        .find(|(_, end)| low[*end..].starts_with(|c: char| c.is_whitespace() || c == '/'))?
        .0;
    let end = low[tag..].find('>').map_or(low.len(), |i| i + tag);
    attribute(&body[tag..end], "href")
}

/// Link-attribute targets in a response: href/src/action/formaction values
/// plus redirect targets (burp.Zpyp injects a URL and checks it becomes a
/// link/redirect target the page points at).
pub fn link_targets(resp: &[u8]) -> Vec<String> {
    let mut out = redirect_targets(resp);
    let p = webprobe_support::util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let low = body.to_ascii_lowercase();
    for attr in ["href=", "src=", "action=", "formaction="] {
        let mut i = 0;
        while let Some(a) = low[i..].find(attr).map(|x| x + i) {
            let vs = a + attr.len();
            let val = attribute_value(&body[vs.min(body.len())..]);
            if !val.is_empty() {
                out.push(val);
            }
            i = vs;
        }
    }
    out
}

/// Live passive crawl: same-origin link paths found in a response, resolved
/// against the request path or the page's `<base href>` (query kept, fragment
/// dropped).
pub fn crawl_links(origin: &str, req_path: &str, resp: &[u8]) -> Vec<String> {
    // Links come from HTML documents (and redirects), as a browser sees them:
    // href/src strings inside script bundles are not navigations.
    let ct = webprobe_support::util::get_header(
        &webprobe_support::util::parse_http(resp).headers,
        "Content-Type",
    )
    .unwrap_or_default()
    .to_ascii_lowercase();
    if !ct.contains("html") {
        return resolve_links(origin, req_path, redirect_targets(resp));
    }
    let (page, base) = page_and_base(origin, req_path, resp).unzip();
    // The page's own address says what is on the origin, not its base.
    resolve(origin, page, base, link_targets(resp))
}

/// The URL of the page at `req_path` and the one its links are relative to:
/// the page's `<base href>`, or its own.
pub(crate) fn page_and_base(
    origin: &str,
    req_path: &str,
    resp: &[u8],
) -> Option<(url::Url, url::Url)> {
    let page = page_url(origin, req_path)?;
    let base = base_href(resp).and_then(|href| page.join(&href).ok());
    let base = base.unwrap_or_else(|| page.clone());
    Some((page, base))
}

/// The URL of the page at `req_path` (a path or an absolute URL) of `origin`.
/// An origin the URL standard has no form for (an IPv6 zone) gets a stand-in
/// host: only paths are read from it.
fn page_url(origin: &str, req_path: &str) -> Option<url::Url> {
    // A `://` after the path or query starts belongs to a URL in there.
    let absolute = (req_path.split_once("://")).filter(|(s, _)| !s.contains(['/', '?']));
    let path = match absolute {
        Some((_, rest)) => rest.find(['/', '?']).map_or("/", |i| &rest[i..]),
        None => req_path,
    };
    let slash = if path.starts_with('/') { "" } else { "/" };
    let on = |origin: &str| url::Url::parse(&format!("{origin}{slash}{path}")).ok();
    on(origin.trim_end_matches('/')).or_else(|| on("http://origin.invalid"))
}

/// `targets` (link values, character references decoded) that are on
/// `origin`, as paths resolved against `req_path` as a browser does (query
/// kept, fragment dropped, `.` and `..` collapsed), each once.
pub fn resolve_links(
    origin: &str,
    req_path: &str,
    targets: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let page = page_url(origin, req_path);
    resolve(origin, page.clone(), page, targets)
}

fn resolve(
    origin: &str,
    page: Option<url::Url>,
    base: Option<url::Url>,
    targets: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let (Some(page), Some(base)) = (page, base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for l in targets {
        let l = l.split('#').next().unwrap_or("").trim();
        // Script source and templates are read for links too: what holds one
        // of these characters is code.
        if l.is_empty()
            || l.chars()
                .any(|c| c.is_whitespace() || "`{}()<>;$\"'\\".contains(c))
        {
            continue;
        }
        // An absolute link on the origin in any case or port spelling
        // (#876 review): the part after its authority.
        let on_origin = l.find("://").filter(|_| same_origin(l, origin)).map(|i| {
            let rest = &l[i + 3..];
            &rest[rest.find(['/', '?']).unwrap_or(rest.len())..]
        });
        let resolved = match on_origin {
            // Joined as text: `//a` after the host is a path, alone it is
            // another host.
            Some(rest) => page.join("/").and_then(|root| {
                url::Url::parse(&format!("{}{rest}", root.as_str().trim_end_matches('/')))
            }),
            None => base.join(l),
        };
        // `tel:`, `mailto:`, `javascript:` and `about:` have no such origin;
        // `blob:` has the page's and is no address of the site.
        let Some(url) =
            (resolved.ok()).filter(|u| u.scheme() == page.scheme() && u.origin() == page.origin())
        else {
            continue;
        };
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(path: &str, html: &str) -> Vec<String> {
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}");
        crawl_links("http://h.test:8080", path, resp.as_bytes())
    }

    /// #1817: each link leads where a browser goes, and what is no page of
    /// the site is not one.
    #[test]
    fn links_resolve_as_in_a_browser() {
        for (link, want) in [
            ("/amp?a=1&amp;b=2", Some("/amp?a=1&b=2")),
            ("/amp?a=1&#38;b=2", Some("/amp?a=1&b=2")),
            ("?page=2", Some("/dir/list?page=2")),
            ("next", Some("/dir/next")),
            ("../up/./x", Some("/up/x")),
            ("//h.test:8080/same", Some("/same")),
            ("HTTP://H.test:8080?q=1", Some("/?q=1")),
            ("http://h.test:8080", Some("/")),
            // Two slashes after the site's own host are its path.
            ("http://h.test:8080//a//b?q=1", Some("//a//b?q=1")),
            (
                "/go?next=http://h.test:8080/x",
                Some("/go?next=http://h.test:8080/x"),
            ),
            ("//other.test/x", None),
            ("http://h.test/port-80", None),
            ("tel:+15550100", None),
            ("sms:+15550100", None),
            ("mailto:a@h.test", None),
            ("JavaScript:go()", None),
            ("javascript:void", None),
            ("about:blank", None),
            ("blob:http://h.test:8080/1", None),
            ("#top", None),
        ] {
            let html = format!("<a href=\"{link}\">x</a>");
            let got = links("/dir/list?page=1", &html);
            assert_eq!(got, Vec::from_iter(want.map(str::to_string)), "{link}");
        }
    }

    /// A URL in the page's query is not the page's own address.
    #[test]
    fn a_page_with_a_url_in_its_query_keeps_its_folder() {
        for page in [
            "/dir/go?next=http://other.test/a/b",
            "http://h.test:8080/dir/go?next=http://other.test/a/b",
        ] {
            let got = links(page, "<a href=x>x</a><a href='?p=2'>2</a>");
            assert_eq!(got, ["/dir/x", "/dir/go?p=2"], "{page}");
        }
        // The page's own path may start with two slashes too.
        assert_eq!(links("//a/b", "<a href=c>c</a>"), ["//a/c"]);
        assert_eq!(
            links("http://h.test:8080?a=/b/c", "<a href=x>x</a>"),
            ["/x"]
        );
    }

    #[test]
    fn a_base_href_moves_the_relative_links() {
        assert_eq!(
            links(
                "/dir/list",
                "<basefont><base target=_top href='/app/'><a href=x>x</a><a href='/y'>y</a>"
            ),
            ["/app/", "/app/x", "/y"]
        );
        // A base on another host takes the relative links with it.
        assert_eq!(
            links(
                "/dir/list",
                "<base href='http://cdn.test/'><a href=x>x</a><a href='http://h.test:8080/y'>y</a>"
            ),
            ["/y"]
        );
    }

    #[test]
    fn a_sitemap_is_read_in_the_forms_it_comes_in() {
        let xml = "<?xml version=\"1.0\"?><urlset><url><loc>http://s/a?x=1&amp;y=2</loc>\
            <xhtml:link rel=\"alternate\" href=\"http://s/de/a\"/></url>\
            <url><loc><![CDATA[http://s/c?p=1&q=2]]></loc></url></urlset>";
        assert_eq!(
            sitemap_locs(xml),
            ["http://s/a?x=1&y=2", "http://s/de/a", "http://s/c?p=1&q=2"]
        );
        let text = "http://s/one\r\nnot a url\nhttps://s/two\n";
        assert_eq!(sitemap_locs(text), ["http://s/one", "https://s/two"]);
        let page = "<!doctype html><html><head><link href=\"/a.css\"></head></html>";
        assert!(sitemap_locs(page).is_empty());
    }

    #[test]
    fn a_meta_refresh_target_is_kept_whole() {
        let page = "HTTP/1.1 200 OK\r\n\r\n<META content=\"0; URL='/a/?x=1&amp;y=2/'\" http-equiv=refresh />";
        assert_eq!(redirect_targets(page.as_bytes()), ["/a/?x=1&y=2/"]);
    }

    /// An address of the local network with its interface is no URL of the
    /// standard; its pages are crawled all the same.
    #[test]
    fn links_on_an_ipv6_zone_origin_resolve() {
        let of = |l: &str| resolve_links("http://[fe80::1%eth0]:81", "/a/b", [l.to_string()]);
        assert_eq!(of("c"), ["/a/c"]);
        assert_eq!(of("http://[FE80::1%eth0]:81/d"), ["/d"]);
        assert_eq!(of("http://[fe80::1%eth1]:81/d"), Vec::<String>::new());
    }
}
