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

/// `<loc>` URLs of a sitemap document.
pub fn sitemap_locs(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(a) = rest.find("<loc>") {
        let after = &rest[a + 5..];
        let Some(b) = after.find("</loc>") else { break };
        out.push(after[..b].trim().to_string());
        rest = &after[b + 6..];
    }
    out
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

#[derive(Clone, Debug, serde::Deserialize)]
pub struct FormField {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub opts: Vec<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct FormSpec {
    #[serde(default)]
    pub index: usize,
    pub action: String,
    pub method: String,
    pub fields: Vec<FormField>,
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
fn fill_value(kind: &str, origin: &str) -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    match kind {
        "email" => format!("{}@example.com", rand_letters(8)),
        "number" => "40434".into(),
        "tel" => "521-547-2839".into(),
        "date" => "1965-3-6".into(),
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
            "submit" | "image" | "button" | "reset" | "hidden" | "file" => {}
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
                    out.push((i, fill_value(&fill_kind(fl), origin), false));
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
pub fn fill_and_submit_js(fi: usize, plan: &[(usize, String, bool)]) -> String {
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
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
    for (const t of ['input', 'change', 'blur']) e.dispatchEvent(new Event(t, {{bubbles: true}}));
  }}
  const btn = Array.from(f.querySelectorAll('button, input[type=submit], input[type=image]')).find(b => (b.type === 'submit' || b.type === 'image') && !b.disabled);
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
            && let Some(ci) = tl.find("content")
            && let Some(u) = after_url(&tag[ci..])
        {
            out.push(u.trim_end_matches(['"', '\'', '/', ' ']).to_string());
        }
        i = end.max(m + 5);
    }
    out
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
            let rest = &body[vs.min(body.len())..];
            let val = if rest.starts_with('"') || rest.starts_with('\'') {
                let q = rest.as_bytes()[0] as char;
                rest[1..].split(q).next().unwrap_or("").to_string()
            } else {
                rest.split([' ', '>', '\t', '\n'])
                    .next()
                    .unwrap_or("")
                    .to_string()
            };
            if !val.is_empty() {
                out.push(val);
            }
            i = vs;
        }
    }
    out
}

/// Live passive crawl: same-origin link paths found in a response, resolved
/// against the request path (query kept, fragment dropped).
pub fn crawl_links(origin: &str, req_path: &str, resp: &[u8]) -> Vec<String> {
    // Links come from HTML documents (and redirects), as a browser sees them:
    // href/src strings inside script bundles are not navigations.
    let ct = webprobe_support::util::get_header(
        &webprobe_support::util::parse_http(resp).headers,
        "Content-Type",
    )
    .unwrap_or_default()
    .to_ascii_lowercase();
    let targets = if ct.contains("html") {
        link_targets(resp)
    } else {
        redirect_targets(resp)
    };
    resolve_links(origin, req_path, targets)
}

/// `targets` (link values as written) that are on `origin`, as paths
/// resolved against `req_path` (query kept, fragment dropped, `.` and `..`
/// collapsed), each once.
pub fn resolve_links(
    origin: &str,
    req_path: &str,
    targets: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let base = req_path.split('?').next().unwrap_or("/");
    let base = match base.split_once("://") {
        Some((_, r)) => r
            .find('/')
            .map(|i| r[i..].to_string())
            .unwrap_or_else(|| "/".into()),
        None => base.to_string(),
    };
    let dir = &base[..=base.rfind('/').unwrap_or(0)];
    let mut out = Vec::new();
    for l in targets {
        let l = l.split('#').next().unwrap_or("").trim().to_string();
        if l.is_empty()
            || l.starts_with("javascript:")
            || l.starts_with("mailto:")
            || l.starts_with("data:")
        {
            continue;
        }
        if l.chars()
            .any(|c| c.is_whitespace() || "`{}()<>;$\"'\\".contains(c))
        {
            continue;
        }
        // An absolute link on the origin in any case or port spelling
        // (#876 review): the part after its authority.
        let on_origin = l.find("://").filter(|_| same_origin(&l, origin)).map(|i| {
            let rest = &l[i + 3..];
            &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..]
        });
        let path = if let Some(rest) = on_origin {
            if rest.is_empty() {
                "/".to_string()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                continue;
            }
        } else if l.contains("://") || l.starts_with("//") {
            continue;
        } else if l.starts_with('/') {
            l
        } else {
            format!("{dir}{l}")
        };
        // Collapse ./ and ../ segments.
        let (p, q) = match path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (path.clone(), None),
        };
        let mut segs: Vec<&str> = Vec::new();
        let ends_dir = p.ends_with('/') || p.ends_with("/.") || p.ends_with("/..");
        for seg in p.split('/') {
            match seg {
                "." => {}
                ".." => {
                    segs.pop();
                }
                s => segs.push(s),
            }
        }
        let mut joined = segs.join("/");
        if ends_dir && !joined.ends_with('/') {
            joined.push('/');
        }
        if !joined.starts_with('/') {
            joined.insert(0, '/');
        }
        if let Some(q) = q {
            joined = format!("{joined}?{q}");
        }
        if !out.contains(&joined) {
            out.push(joined);
        }
    }
    out
}
