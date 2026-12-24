// R-04 second pass: the rest of Burp's passive pack. Each unit cites the
// Burp class it ports (decompiled 2026.x, readable_strict). Issue texts
// come from the issue type's text class (burp.Zcot.ZB), confidence and
// severity from the Zrh constructor bytes (confidence 1/2/3 = Tentative /
// Firm / Certain, severity 1..4 = info..high).

use super::passive_checks::{PassiveCtx, attr, forms, page_url, resolve};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use webprobe_support::util::NextAt;

pub const CH_SESSION_TOKEN_URL: CheckDef = CheckDef {
    id: "passive.session-token-in-url",
    name: "Session token in URL",
    sev: "medium",
    confidence: "Firm",
};
pub const CH_DUPLICATE_COOKIES: CheckDef = CheckDef {
    id: "passive.duplicate-cookies",
    name: "Duplicate cookies set",
    sev: "info",
    confidence: "Certain",
};
pub const CH_CROSS_DOMAIN_SCRIPT: CheckDef = CheckDef {
    id: "passive.cross-domain-script",
    name: "Cross-domain script include",
    sev: "info",
    confidence: "Certain",
};
pub const CH_COOKIE_PARENT_DOMAIN: CheckDef = CheckDef {
    id: "passive.cookie-parent-domain",
    name: "Cookie scoped to parent domain",
    sev: "info",
    confidence: "Certain",
};
pub const CH_PASSWORD_URL_QUERY: CheckDef = CheckDef {
    id: "passive.password-in-url-query",
    name: "Password returned in URL query string",
    sev: "low",
    confidence: "Firm",
};
pub const CH_PASSWORD_LATER: CheckDef = CheckDef {
    id: "passive.password-later-response",
    name: "Password returned in later response",
    sev: "medium",
    confidence: "Firm",
};
pub const CH_PASSWORD_COOKIE: CheckDef = CheckDef {
    id: "passive.password-in-cookie",
    name: "Password value set in cookie",
    sev: "medium",
    confidence: "Firm",
};
pub const CH_SOURCE_CODE: CheckDef = CheckDef {
    id: "passive.source-code-disclosure",
    name: "Source code disclosure",
    sev: "low",
    confidence: "Tentative",
};
pub const CH_SERIALIZED: CheckDef = CheckDef {
    id: "passive.serialized-object",
    name: "Serialized object in HTTP message",
    sev: "high",
    confidence: "Firm",
};
pub const CH_DB_CONNECTION: CheckDef = CheckDef {
    id: "passive.db-connection-string",
    name: "Database connection string disclosed",
    sev: "info",
    confidence: "Firm",
};

/// WebProbe extra: a JWT in a URL query parameter whose name Burp's
/// session-token rule does not know (Burp goes by the name only).
pub const CH_JWT_IN_URL: CheckDef = CheckDef {
    id: "passive.jwt-in-url",
    name: "Session token in URL",
    sev: "medium",
    confidence: "Firm",
};

/// WebProbe extra: a database connection URI with a password
/// (`mysql://user:pass@host/db`); Burp's rule parses `key=value;` strings
/// only.
pub const CH_DB_CONNECTION_URI: CheckDef = CheckDef {
    id: "passive.db-connection-uri",
    name: "Database connection string disclosed",
    sev: "medium",
    confidence: "Firm",
};

/// WebProbe extra: the page loads a React build in the version range
/// affected by the React Server Components RCE (CVE-2025-55182); Burp's
/// check for the issue is active only.
pub const CH_REACT2SHELL_VERSION: CheckDef = CheckDef {
    id: "passive.react2shell-version",
    name: "React Server Components remote code execution (React2Shell)",
    sev: "high",
    confidence: "Tentative",
};

fn issue(
    c: CheckDef,
    cx: &PassiveCtx,
    sev: &str,
    confidence: &str,
    ident: String,
    detail: String,
) -> ScanIssue {
    let mut i = mk(sev, c.name, cx.e, detail);
    i.confidence = confidence.into();
    i.ident = ident;
    i
}

/// The response bytes the byte-level checks search (headers and the first
/// [`MAX_BODY_SCAN`] bytes of the body, as burp.Zin1.ZF().Zd() up to the
/// check's limit).
fn scanned<'a>(cx: &PassiveCtx<'a>) -> &'a [u8] {
    &cx.resp[..cx.resp.len().min(cx.p.head_len + MAX_BODY_SCAN)]
}

/// Bytes as Burp's ISO-8859-1 strings (net.portswigger.Zhs.ZA).
fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// URL decoding on bytes (net.portswigger.Zsh.Zw): `%xx` and `+`.
fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let h = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            out.push(h(b[i + 1]) << 4 | h(b[i + 2]));
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    out
}

// ------------------------------------------------------------ parameters

/// Request parameter types Burp tells apart here (burp.Zg6r).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PKind {
    Url,
    Body,
    Cookie,
    /// JSON, XML, multipart: kept as parsed, never URL-decoded.
    Other,
}

/// One request parameter: name and value as sent (burp.Zwwc Za / ZO).
#[derive(Clone, Debug)]
pub struct Param {
    pub kind: PKind,
    pub name: String,
    pub raw: String,
}

fn split_pairs(s: &str, sep: char, kind: PKind, out: &mut Vec<Param>) {
    for pair in s.split(sep).map(str::trim).filter(|p| !p.is_empty()) {
        let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push(Param {
            kind,
            name: n.to_string(),
            raw: v.to_string(),
        });
    }
}

/// The request's parameters (burp.Zw2_.Zk): query string, URL-encoded
/// body, cookies, then the JSON / XML / multipart values the insertion
/// point parser finds. Built once per exchange (#1695: eight checks read
/// them, and each used to parse the request and build its insertion points
/// again); every caller gets its own copy.
pub fn request_params(cx: &PassiveCtx) -> Vec<Param> {
    cx.params.get_or_init(|| build_request_params(cx)).clone()
}

fn build_request_params(cx: &PassiveCtx) -> Vec<Param> {
    let mut out = Vec::new();
    if let Some((_, q)) = cx.e.path.split_once('?') {
        split_pairs(q.split('#').next().unwrap_or(""), '&', PKind::Url, &mut out);
    }
    let req = &cx.e.req_raw;
    let body = &req[cx.req.head_len.min(req.len())..];
    let ct = util::get_header(&cx.req.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ct.contains("application/x-www-form-urlencoded") {
        split_pairs(&String::from_utf8_lossy(body), '&', PKind::Body, &mut out);
    }
    for (k, v) in &cx.req.headers {
        if k.eq_ignore_ascii_case("Cookie") {
            split_pairs(v, ';', PKind::Cookie, &mut out);
        }
    }
    let text = String::from_utf8_lossy(req);
    // `cx.req` is the parse of the same request: `audit_points` reads only
    // the target and the headers of it, which are the same text whether
    // the bytes or their lossy text were parsed.
    for p in super::insertion::audit_points_parsed(
        &text,
        &cx.req,
        &crate::scan_config::ScanConfig::default(),
    ) {
        let other = p.parent.is_none()
            && matches!(
                p.kind,
                super::insertion::IpKind::Json(_)
                    | super::insertion::IpKind::Multipart { .. }
                    | super::insertion::IpKind::XmlParam { .. }
                    | super::insertion::IpKind::XmlAttr { .. }
            );
        if other {
            out.push(Param {
                kind: PKind::Other,
                name: p.name.clone(),
                raw: p.value.clone(),
            });
        }
    }
    out
}

/// burp.Zw4k.ZI(String, String): a parameter that looks like a session
/// token: a value of 3 characters or more and a name with `sess`, `token`
/// (not Struts' form token) or `nonce`, or ColdFusion's CFID / CFTOKEN.
pub fn session_like(name: &str, value: &str) -> bool {
    if value.chars().count() < 3 {
        return false;
    }
    let n = name.to_lowercase();
    n.contains("sess")
        || (n.contains("token") && n != "org.apache.struts.taglib.html.token")
        || n.contains("nonce")
        || n == "cfid"
        || n == "cftoken"
}

// ------------------------------------------------------------ links

/// A link in an HTML response (burp.Zm9l from burp.Zeyc.ZJ).
#[derive(Clone, Debug)]
pub struct Link {
    /// Lowercase name of the element it came from.
    pub tag: String,
    /// The absolute URL.
    pub url: String,
    /// Offset of the element in the body.
    pub at: usize,
}

/// burp.Zeyc.ZJ: the URL attributes of each element.
fn link_attrs(tag: &str) -> &'static [&'static str] {
    match tag {
        "a" | "area" | "base" => &["href"],
        "img" => &["src", "srcset"],
        "script" => &["src", "xlink:href"],
        "link" => &["href", "src"],
        "applet" => &["code", "codebase", "archive", "object"],
        "bgsound" | "sound" | "frame" | "fig" | "iframe" | "li" | "note" | "ul" | "isindex"
        | "source" | "svg" | "video" => &["src"],
        "body" => &["background", "location"],
        "embed" => &["src", "code"],
        "meta" => &["url"],
        "object" => &["code", "codebase", "data"],
        "blockquote" | "ins" | "del" => &["cite"],
        "image" => &["src", "href", "xlink:href"],
        "html" => &["manifest"],
        "table" | "td" => &["background"],
        "input" => &["src"],
        "feimage" => &["xlink:href"],
        _ => &[],
    }
}

/// The links of an HTML response. Comments and the contents of script and
/// style elements are not markup. A `<base href>` changes the base of the
/// links after it (burp.Zeyc case 6).
pub fn links<'c>(cx: &'c PassiveCtx) -> &'c [Link] {
    cx.links.get_or_init(|| parse_links(cx))
}

fn parse_links(cx: &PassiveCtx) -> Vec<Link> {
    let mut out = Vec::new();
    if !cx.html {
        return out;
    }
    let (text, low) = (&cx.text, &cx.low);
    let page = page_url(cx.e);
    let mut base = page.clone();
    let mut base_set = false;
    let mut i = 0;
    while let Some(o) = low[i..].find('<') {
        let s = i + o;
        if low[s..].starts_with("<!--") {
            i = low[s + 4..]
                .find("-->")
                .map(|e| s + 4 + e + 3)
                .unwrap_or(low.len());
            continue;
        }
        let name: String = low[s + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':')
            .collect();
        if name.is_empty() {
            i = s + 1;
            continue;
        }
        let e = tag_end(low, s);
        let (lt, t) = (&low[s..e], &text[s..e]);
        for a in link_attrs(&name) {
            let Some(v) = attr(lt, t, a) else { continue };
            let v = util::html_decode(&v).trim().replace(' ', "%20");
            let head: String = v.chars().take(12).collect();
            if let Some(colon) = head.find(':').filter(|&c| c > 0)
                && !["http", "https", "ws", "wss"]
                    .contains(&head[..colon].to_ascii_lowercase().as_str())
            {
                continue;
            }
            if v == "." || v == ".." {
                continue;
            }
            let url = resolve(&base, &v);
            if url == base {
                continue;
            }
            if name == "base" && !base_set {
                base = url.clone();
                base_set = true;
            }
            out.push(Link {
                tag: name.clone(),
                url,
                at: s,
            });
        }
        i = e;
        if (name == "script" || name == "style") && !lt.trim_end().ends_with("/>") {
            let close = format!("</{name}");
            i = low[e..].find(&close).map(|x| e + x).unwrap_or(low.len());
        }
    }
    out
}

/// The end of the tag starting at `s` (just after its `>`, quotes
/// respected).
fn tag_end(low: &str, s: usize) -> usize {
    let mut q: Option<u8> = None;
    for (k, &b) in low.as_bytes()[s..].iter().enumerate() {
        match q {
            Some(c) if b == c => q = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => q = Some(b),
            None if b == b'>' => return s + k + 1,
            None => {}
        }
    }
    low.len()
}

/// Host of an absolute URL, lowercase, without user info or port.
pub fn url_host(u: &str) -> String {
    let rest = u.split_once("://").map(|x| x.1).unwrap_or(u);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit('@').next().unwrap_or(auth);
    let host = if auth.starts_with('[') {
        auth.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        auth.split(':').next().unwrap_or("").to_string()
    };
    host.to_ascii_lowercase()
}

fn url_query(u: &str) -> Option<&str> {
    u.split('#')
        .next()
        .and_then(|x| x.split_once('?'))
        .map(|x| x.1)
}

/// burp.Zx3a.Zj: the dot-separated label ending at `end`, if 2 characters
/// or more.
fn label_before(s: &str, end: isize) -> Option<&str> {
    if end <= 0 {
        return None;
    }
    let end = end as usize;
    let start = s[..end].rfind('.').map(|i| i + 1).unwrap_or(0);
    (end - start >= 2).then(|| &s[start..end])
}

/// burp.Zw4k.Zw: the label left of the public suffix (a top-level label
/// of 3 characters or more, else the last two labels).
fn site_label(host: &str) -> Option<&str> {
    let mut end = host.len() as isize - if host.ends_with('.') { 1 } else { 0 };
    let tld = label_before(host, end)?;
    end -= tld.len() as isize + 1;
    if tld.len() < 3 {
        let second = label_before(host, end)?;
        end -= second.len() as isize + 1;
    }
    label_before(host, end)
}

/// burp.Zw4k.ZU: two hosts on different domains (different site labels,
/// or a host without one).
pub fn other_domain(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    match (site_label(a), site_label(b)) {
        (Some(x), Some(y)) => x != y,
        _ => true,
    }
}

// ------------------------------------------------------------ WebProbe extras

/// [`CH_JWT_IN_URL`]: one issue per parameter name whose value is a JWT,
/// for names Burp's rule leaves out (those it knows are its own issue).
/// Hidden unless WebProbe extra checks are on.
pub fn jwt_in_url(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_JWT_IN_URL;
    let mut names: Vec<String> = Vec::new();
    for p in request_params(cx)
        .into_iter()
        .filter(|p| p.kind == PKind::Url)
    {
        if session_like(&p.name, &p.raw) || names.contains(&p.name) {
            continue;
        }
        let value = latin1(&pct_decode(&p.raw));
        if webprobe_support::jwt::Jwt::parse(&value).is_some() {
            names.push(p.name);
        }
    }
    let url = page_url(cx.e);
    for n in names {
        let t = format!(
            "The URL in the request carries a JSON Web Token in the <b>{}</b> query parameter:<ul><li>{}</li></ul>A token in the URL is logged by servers and proxies, kept in browser history and sent in the Referer header to other sites.",
            util::html_encode(&n),
            util::html_encode(&url)
        );
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            format!("{}jwt|{n}", crate::scan::passive_merge::EXTRA_IDENT),
            t,
        ));
    }
}

/// [`CH_DB_CONNECTION_URI`]: connection URIs with a user and a password
/// that is not a placeholder. Hidden unless WebProbe extra checks are on.
pub fn db_connection_uri(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)\b(?:jdbc:)?(mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|mssql|sqlserver|oracle|couchdb|amqps?)://([^\s:/@"'<>]+):([^\s@"'<>/]+)@([^\s/"'<>]+)(/[^\s"'<>]*)?"#,
        )
        .expect("db uri regex")
    });
    if cx.binary {
        return;
    }
    let c = CH_DB_CONNECTION_URI;
    let text = latin1(scanned(cx));
    let mut seen: Vec<String> = Vec::new();
    for m in RE.captures_iter(&text).take(10) {
        let pass = &m[3];
        let placeholder = pass.chars().all(|ch| ch == '*' || ch == 'x' || ch == 'X')
            || pass.starts_with(['$', '{', '%', '<'])
            || pass.eq_ignore_ascii_case("redacted");
        let whole = m[0].to_string();
        if placeholder || seen.contains(&whole) {
            continue;
        }
        seen.push(whole.clone());
        let t = format!(
            "The following database connection URI was disclosed in the response:<ul><li>{}</li></ul>It names the {} server <b>{}</b> and contains a username and a password.",
            util::html_encode(&whole),
            util::html_encode(&m[1].to_ascii_lowercase()),
            util::html_encode(&m[4]),
        );
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            format!(
                "{}uri|{}",
                crate::scan::passive_merge::EXTRA_IDENT,
                whole.to_ascii_lowercase()
            ),
            t,
        ));
    }
}

/// The React versions CVE-2025-55182 affects (fixed in 19.0.1, 19.1.2 and
/// 19.2.1).
const REACT2SHELL_VERSIONS: [&str; 4] = ["19.0.0", "19.1.0", "19.1.1", "19.2.0"];

/// [`CH_REACT2SHELL_VERSION`]: a script reference or bundle naming React
/// (`react`, `react-dom` or `react-server-dom-*`) at an affected version.
/// Hidden unless WebProbe extra checks are on.
pub fn react2shell_version(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)\breact(?:-dom|-server-dom-[a-z]+)?[@/.\-]v?(19\.\d+\.\d+)\b")
            .expect("react version regex")
    });
    if cx.binary || !(cx.html || cx.ct.to_ascii_lowercase().contains("javascript")) {
        return;
    }
    let c = CH_REACT2SHELL_VERSION;
    let Some((whole, version)) = RE
        .captures_iter(&cx.text)
        .find(|m| REACT2SHELL_VERSIONS.contains(&&m[1]))
        .map(|m| (m[0].to_string(), m[1].to_string()))
    else {
        return;
    };
    let t = format!(
        "The response references React <b>{}</b> (<b>{}</b>), a version affected by the React Server Components remote code execution vulnerability (CVE-2025-55182, fixed in 19.0.1, 19.1.2 and 19.2.1). Whether the server uses React Server Components is not established by this reference.",
        util::html_encode(&version),
        util::html_encode(&whole),
    );
    v.push(issue(
        c,
        cx,
        c.sev,
        c.confidence,
        format!("{}react|{version}", crate::scan::passive_merge::EXTRA_IDENT),
        t,
    ));
}

// ------------------------------------------------------------ 1. session token in URL

/// Session token in URL (burp.Zs8g.ZP / reportSessionTokenInUrlIssues for
/// the request, variant 1; burp.Zgk4 checkForSessionTokenInLinkUrl for the
/// response's links, variant 2; factory burp.Zp83.ZE, text burp.Zwus). One
/// issue per parameter name.
pub fn session_token_in_url(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_SESSION_TOKEN_URL;
    let mut names: Vec<String> = Vec::new();
    for p in request_params(cx)
        .into_iter()
        .filter(|p| p.kind == PKind::Url && session_like(&p.name, &p.raw))
    {
        if !names.contains(&p.name) {
            names.push(p.name);
        }
    }
    let url = page_url(cx.e);
    for n in names {
        let t = format!(
            "The URL in the request appears to contain a session token within the query string:<ul><li>{}</li></ul>",
            util::html_encode(&url)
        );
        v.push(issue(c, cx, c.sev, c.confidence, format!("1|{n}"), t));
    }
    // WebProbe extra: `sid`, a common session parameter name Burp's rule
    // leaves out, with a value long and random-looking enough for a token.
    let mut sids: Vec<String> = Vec::new();
    for p in request_params(cx)
        .into_iter()
        .filter(|p| p.kind == PKind::Url && p.name.eq_ignore_ascii_case("sid"))
    {
        let value = latin1(&pct_decode(&p.raw));
        let tokenish = value.len() >= 8
            && value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
            && value.chars().any(|ch| ch.is_ascii_digit())
            && value.chars().any(|ch| ch.is_ascii_alphabetic());
        if tokenish && !sids.contains(&p.name) {
            sids.push(p.name);
        }
    }
    for n in sids {
        let t = format!(
            "The URL in the request appears to contain a session token within the query string, in the <b>{}</b> parameter:<ul><li>{}</li></ul>",
            util::html_encode(&n),
            util::html_encode(&url)
        );
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            format!("{}1|{n}", crate::scan::passive_merge::EXTRA_IDENT),
            t,
        ));
    }
    // Links in the response whose query has a session-like parameter.
    let mut by_name: Vec<(String, Vec<String>)> = Vec::new();
    for l in links(cx) {
        let Some(q) = url_query(&l.url) else { continue };
        let mut ps = Vec::new();
        split_pairs(q, '&', PKind::Url, &mut ps);
        for p in ps {
            if session_like(&latin1(&pct_decode(&p.name)), &latin1(&pct_decode(&p.raw))) {
                match by_name.iter_mut().find(|(n, _)| *n == p.name) {
                    Some((_, urls)) if !urls.contains(&l.url) => urls.push(l.url.clone()),
                    Some(_) => {}
                    None => by_name.push((p.name.clone(), vec![l.url.clone()])),
                }
            }
        }
    }
    for (n, mut urls) in by_name {
        urls.sort();
        let mut t = String::from(
            "The response contains the following links that appear to contain session tokens:<ul>",
        );
        for u in &urls {
            t.push_str(&format!("<li>{}</li>", util::html_encode(u)));
        }
        t.push_str("</ul>");
        v.push(issue(c, cx, c.sev, c.confidence, format!("2|{n}"), t));
    }
}

// ------------------------------------------------------------ cookies

/// One Set-Cookie header (burp.Ziv8): name, value, Domain as sent, and
/// whether it has already expired (Expires in the past, Max-Age 0 or
/// less).
struct SetCookie {
    name: String,
    value: String,
    domain: Option<String>,
    expired: bool,
    secure: bool,
    httponly: bool,
}

fn set_cookies(cx: &PassiveCtx) -> Vec<SetCookie> {
    let now = util::now_secs();
    cx.p.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        .map(|(_, raw)| {
            let mut it = raw.split(';');
            let (name, value) = it
                .next()
                .unwrap_or("")
                .split_once('=')
                .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
                .unwrap_or_default();
            let mut c = SetCookie {
                name,
                value,
                domain: None,
                expired: false,
                secure: false,
                httponly: false,
            };
            for a in it {
                let (k, val) = a
                    .split_once('=')
                    .map(|(k, v)| (k.trim(), v.trim()))
                    .unwrap_or((a.trim(), ""));
                if k.eq_ignore_ascii_case("secure") {
                    c.secure = true;
                } else if k.eq_ignore_ascii_case("httponly") {
                    c.httponly = true;
                } else if k.eq_ignore_ascii_case("domain") {
                    c.domain = Some(val.to_string());
                } else if k.eq_ignore_ascii_case("expires") {
                    if let Some(t) = webprobe_session::cookie_jar::parse_http_date(val) {
                        c.expired |= t <= now;
                    }
                } else if k.eq_ignore_ascii_case("max-age") {
                    c.expired |= val.parse::<i64>().is_ok_and(|m| m <= 0);
                }
            }
            c
        })
        .collect()
}

/// Duplicate cookies set (burp.Zetm.doCheck, factory burp.Zxrk.ZC, text
/// burp.Zwfr): one response sets a cookie name to more than one non-empty
/// value. One issue per name.
pub fn duplicate_cookies(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_DUPLICATE_COOKIES;
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for ck in set_cookies(cx)
        .into_iter()
        .filter(|ck| !ck.value.is_empty())
    {
        match groups.iter_mut().find(|(n, _)| *n == ck.name) {
            Some((_, vals)) => {
                if !vals.contains(&ck.value) {
                    vals.push(ck.value);
                }
            }
            None => groups.push((ck.name, vec![ck.value])),
        }
    }
    for (n, _) in groups.into_iter().filter(|(_, vals)| vals.len() > 1) {
        let t = format!(
            "The application attempted to set the following cookie to multiple values:<ul><li><b>{}</b></li></ul>",
            util::html_encode(&n)
        );
        v.push(issue(c, cx, c.sev, c.confidence, n, t));
    }
}

/// The cookies burp.Zwqj looks at: live, with a value of 5 characters or
/// more (Zwqj.Zl / ZL).
fn audited_cookies(cx: &PassiveCtx) -> Vec<SetCookie> {
    set_cookies(cx)
        .into_iter()
        .filter(|ck| !ck.expired && ck.value.chars().count() >= 5)
        .collect()
}

/// burp.Zwfw / Zwv8 / Zwf5 for one cookie: the session-like one bold with
/// the "increase" sentence, any other plain with the "reduce" sentence.
fn cookie_text(head: &str, name: &str, session: bool) -> String {
    let name = util::html_encode(name);
    let tail = "You should review the contents of the cookie to determine its function.";
    if session {
        format!(
            "{head}<li><b>{name}</b></li></ul>The cookie appears to contain a session token, which may increase the risk associated with this issue. {tail}"
        )
    } else {
        format!(
            "{head}<li>{name}</li></ul>The cookie does not appear to contain a session token, which may reduce the risk associated with this issue. {tail}"
        )
    }
}

/// Cookie scoped to parent domain (burp.Zwqj.highlightCookies, factories
/// burp.Zem3.ZV / Zd, text burp.Zwfw): a cookie whose Domain is a proper
/// suffix of the host. A session-like cookie (burp.Zw4k.ZI) is Firm / low,
/// any other Certain / information. One issue per cookie name.
pub fn cookie_parent_domain(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_COOKIE_PARENT_DOMAIN;
    let host = cx.e.host.to_lowercase();
    for ck in audited_cookies(cx) {
        let Some(d) = ck.domain.as_deref().map(str::to_lowercase) else {
            continue;
        };
        if !(d.len() < host.len() && host.ends_with(&d)) {
            continue;
        }
        let head = "The following cookie was issued by the application and is scoped to a parent of the issuing domain:<ul>";
        let session = session_like(&ck.name, &ck.value);
        let (sev, conf, kind) = if session {
            ("low", "Firm", "Session")
        } else {
            ("info", "Certain", "Other")
        };
        v.push(issue(
            c,
            cx,
            sev,
            conf,
            format!("{kind}: {}", ck.name),
            cookie_text(head, &ck.name, session),
        ));
    }
}

/// TLS cookie without secure flag set (burp.Zwqj.ZA on HTTPS, factories
/// burp.Zhcw.ZI / ZN: session-like Firm / medium, other Certain / info;
/// text burp.Zwv8) and Cookie without HttpOnly flag set (burp.Zwqj.ZC,
/// factories burp.Zico.ZI / ZN: Firm / low, Certain / info; text
/// burp.Zwf5). One issue per cookie name ("Session: " / "Other: ").
pub fn cookie_flag(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, secure: bool) {
    if secure && !cx.e.https {
        return;
    }
    let name = if secure {
        "TLS cookie without secure flag set"
    } else {
        "Cookie without HttpOnly flag set"
    };
    let what = if secure {
        "the secure flag"
    } else {
        "the HttpOnly flag"
    };
    let head = format!(
        "The following cookie was issued by the application and does not have {what} set:<ul>"
    );
    for ck in audited_cookies(cx)
        .into_iter()
        .filter(|ck| if secure { !ck.secure } else { !ck.httponly })
    {
        let session = session_like(&ck.name, &ck.value);
        let (sev, conf, kind) = match (session, secure) {
            (true, true) => ("medium", "Firm", "Session"),
            (true, false) => ("low", "Firm", "Session"),
            (false, _) => ("info", "Certain", "Other"),
        };
        let mut i = mk(sev, name, cx.e, cookie_text(&head, &ck.name, session));
        i.confidence = conf.into();
        i.ident = format!("{kind}: {}", ck.name);
        v.push(i);
    }
}

// ------------------------------------------------------------ 3. cross-domain script include

/// Cross-domain script include (burp.Zgk4.Zc / ZI, factory burp.Zmhy.ZM,
/// text burp.Zwfl): `<script>` links to another domain (burp.Zw4k.ZU),
/// one issue per script host listing its script URLs in order.
pub fn cross_domain_script(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_CROSS_DOMAIN_SCRIPT;
    let host = cx.e.host.to_lowercase();
    let mut by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in links(cx).iter().filter(|l| l.tag == "script") {
        let h = url_host(&l.url);
        if other_domain(&host, &h) {
            by_host.entry(h).or_default().insert(l.url.clone());
        }
    }
    for (h, urls) in by_host {
        let mut t = String::from("The response dynamically includes the following ");
        t.push_str(if urls.len() == 1 {
            "script from another domain:<ul>"
        } else {
            "scripts from other domains:<ul>"
        });
        for u in &urls {
            t.push_str(&format!("<li>{}</li>", util::html_encode(u)));
        }
        t.push_str("</ul>");
        v.push(issue(c, cx, c.sev, c.confidence, h, t));
    }
}

// ------------------------------------------------------------ 5-7. passwords

/// Positions of `needle` in `hay` (exact bytes).
fn occurrences(hay: &[u8], needle: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > hay.len() {
        return out;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            out.push((i, i + needle.len()));
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

/// What one step of burp.Zcn0.ZO decided (burp.Zmi0): an issue, nothing
/// but the issue type is off (which also stops the weaker issue), or no
/// match.
enum Step {
    Issue(Box<ScanIssue>),
    Suppressed,
    No,
}

/// burp.Zcn0: password tracking. Forms with password fields are noted per
/// host and action path; a request to such a path records the passwords it
/// submits. The response to that request is checked for the password in a
/// cookie or a link's query string; any later response on the host is
/// checked for a stored password in a cookie, a link, an attribute value,
/// or (Tentative) standing alone in the text.
fn password_issues(cx: &PassiveCtx) -> Vec<ScanIssue> {
    let mut out = Vec::new();
    let Some(state) = cx.state else { return out };
    let page = page_url(cx.e);
    if cx.html {
        for f in forms(&cx.text, &cx.low) {
            let action = resolve(&page, &f.action);
            let path = action
                .split_once("://")
                .map(|x| x.1)
                .and_then(|r| r.find('/').map(|i| &r[i..]))
                .unwrap_or("/");
            let path = path.split(['?', '#']).next().unwrap_or("/");
            for p in &f.passwords {
                state.note_password_field(&url_host(&action), path, p);
            }
        }
    }
    let path = cx.e.path.split(['?', '#']).next().unwrap_or("/");
    let params: Vec<(String, String)> = request_params(cx)
        .into_iter()
        .filter(|p| p.kind != PKind::Cookie)
        .map(|p| (p.name, p.raw))
        .collect();
    let host = cx.e.host.to_lowercase();
    let submitted = state.submit(&host, path, &params, &cx.e.req_raw);
    let links = links(cx);
    if !submitted.is_empty() {
        for s in submitted {
            if let Some(i) = password_steps(cx, &s, true, links) {
                out.push(i);
            }
        }
    } else {
        for (_, s) in state.submitted_on(&host) {
            if let Some(i) = password_steps(cx, &s, false, links) {
                out.push(i);
            }
        }
    }
    out
}

/// burp.Zcn0.ZO for one password.
fn password_steps(
    cx: &PassiveCtx,
    s: &webprobe_scan_state::passive_state::Submitted,
    current: bool,
    links: &[Link],
) -> Option<ScanIssue> {
    let hay = scanned(cx);
    let pw = s.value.as_bytes();
    let found = occurrences(hay, pw);
    if found.is_empty() {
        return None;
    }
    let enabled = |c: CheckDef| (cx.enabled)(c.id);
    let later_evidence = |mut i: ScanIssue| {
        i.evidence = vec![
            ScanEvidence::new(&s.request, None),
            ScanEvidence::new(&cx.e.req_raw, Some(cx.resp)),
        ];
        i
    };
    let mut suppressed = false;
    // burp.Zcn0.ZD: a cookie value holding the password.
    let cookie = if set_cookies(cx).iter().any(|c| c.value.contains(&s.value)) {
        if !enabled(CH_PASSWORD_COOKIE) {
            Step::Suppressed
        } else {
            let i = issue(
                CH_PASSWORD_COOKIE,
                cx,
                CH_PASSWORD_COOKIE.sev,
                CH_PASSWORD_COOKIE.confidence,
                String::new(),
                String::new(),
            );
            Step::Issue(Box::new(if current { i } else { later_evidence(i) }))
        }
    } else {
        Step::No
    };
    match cookie {
        Step::Issue(i) => return Some(*i),
        Step::Suppressed => suppressed = true,
        Step::No => {}
    }
    // burp.Zcn0.ZB: a link whose query has a parameter equal to it.
    let low_pw = s.value.to_lowercase();
    let in_link = links.iter().any(|l| {
        url_query(&l.url).is_some_and(|q| {
            let mut ps = Vec::new();
            split_pairs(q, '&', PKind::Url, &mut ps);
            l.url.to_lowercase().contains(&low_pw) && ps.iter().any(|p| p.raw == s.value)
        })
    });
    if in_link {
        let (c, conf) = if current {
            (CH_PASSWORD_URL_QUERY, "Firm")
        } else {
            (CH_PASSWORD_LATER, "Firm")
        };
        if !enabled(c) {
            return None;
        }
        let i = issue(c, cx, c.sev, conf, String::new(), String::new());
        return Some(if current { i } else { later_evidence(i) });
    }
    if current {
        return None;
    }
    // burp.Zcn0.Zl: an element containing it with an attribute value equal
    // to it.
    if cx.html {
        let (text, low) = (&cx.text, &cx.low);
        let mut i = 0;
        while let Some(o) = low[i..].find('<') {
            let st = i + o;
            let e = tag_end(low, st);
            if low[st..e].contains(&low_pw) && tag_attr_values(&text[st..e]).contains(&s.value) {
                if !enabled(CH_PASSWORD_LATER) {
                    return None;
                }
                return Some(later_evidence(issue(
                    CH_PASSWORD_LATER,
                    cx,
                    CH_PASSWORD_LATER.sev,
                    "Firm",
                    String::new(),
                    String::new(),
                )));
            }
            i = e.max(st + 1);
        }
    }
    // burp.Zcn0.Za: every occurrence glued to a letter or digit.
    let alnum = |i: usize| hay.get(i).is_some_and(|b| (*b as char).is_alphanumeric());
    if found
        .iter()
        .all(|&(a, b)| (a > 0 && alnum(a - 1)) || alnum(b))
    {
        return None;
    }
    (enabled(CH_PASSWORD_LATER) && !suppressed).then(|| {
        later_evidence(issue(
            CH_PASSWORD_LATER,
            cx,
            CH_PASSWORD_LATER.sev,
            "Tentative",
            String::new(),
            String::new(),
        ))
    })
}

/// The attribute values of one start tag (quoted or bare), entity-decoded.
fn tag_attr_values(tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = tag.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'=' {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                let q = b[j];
                let end = b[j + 1..]
                    .iter()
                    .position(|&c| c == q)
                    .map(|e| j + 1 + e)
                    .unwrap_or(b.len());
                out.push(util::html_decode(&tag[j + 1..end]));
                i = end + 1;
                continue;
            }
            let end = b[j..]
                .iter()
                .position(|&c| c.is_ascii_whitespace() || c == b'>')
                .map(|e| j + e)
                .unwrap_or(b.len());
            out.push(util::html_decode(&tag[j..end]));
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

/// One of the three password issue types.
pub fn passwords(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, which: CheckDef) {
    let all = cx.password.get_or_init(|| password_issues(cx));
    v.extend(all.iter().filter(|i| i.name == which.name).cloned());
}

// ------------------------------------------------------------ 8. source code

/// burp.Zgph.ZW: the opening sequences, longest first, case-insensitive
/// (burp.Zcig without case): `<?` PHP (1), `<?xml` and `<?import` not code
/// (0), `<%@` JSP directive (2), `<jsp:` (4), `<%` ASP (8).
fn code_open(b: &[u8], at: usize) -> u32 {
    let starts = |p: &[u8]| b.len() >= at + p.len() && b[at..at + p.len()].eq_ignore_ascii_case(p);
    if starts(b"<?import") || starts(b"<?xml") {
        0
    } else if starts(b"<?") {
        1
    } else if starts(b"<%@") {
        2
    } else if starts(b"<jsp:") {
        4
    } else if starts(b"<%") {
        8
    } else {
        0
    }
}

fn find_from(b: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    (from..to.saturating_sub(needle.len() - 1))
        .find(|&i| i + needle.len() <= to && &b[i..i + needle.len()] == needle)
}

/// burp.Zgph.ZX over `b`: the code blocks found and the languages seen.
pub fn code_blocks(b: &[u8]) -> (usize, u32) {
    let end = b.len();
    let (mut found, mut flags) = (0, 0u32);
    let mut php_close = NextAt::new(|from| find_from(b, b"?>", from, end));
    let mut asp_close = NextAt::new(|from| find_from(b, b"%>", from, end));
    let mut tag_close = NextAt::new(|from| find_from(b, b">", from, end));
    let mut letter = NextAt::new(|from| (from..end).find(|&k| b[k].is_ascii_alphabetic()));
    let mut i = 0;
    while i < end {
        let Some(lt) = b[i..end].iter().position(|&c| c == b'<').map(|x| i + x) else {
            break;
        };
        i = lt;
        if i + 1 >= end {
            break;
        }
        let kind = code_open(b, i);
        if kind == 0 {
            i += 1;
            continue;
        }
        // Zgph.ZQ: after the opener and any blanks, a letter, digit or `$`.
        let open_len = match kind {
            1 => 2,
            2 => 3,
            4 => 5,
            _ => 2,
        };
        let first = (i + open_len..end).find(|&k| b[k] > 32).unwrap_or(end);
        if first >= end || !(b[first].is_ascii_alphanumeric() || b[first] == b'$') {
            i += 1;
            continue;
        }
        // Zgph.Zk: the closing `?>`, `%>` or `>`.
        let close = match kind {
            1 => php_close.at(i + 3).map(|x| x + 2),
            2 | 8 => asp_close.at(i + 3).map(|x| x + 2),
            _ => tag_close.at(i + 5).map(|x| x + 1),
        };
        let Some(close) = close else {
            i += 1;
            continue;
        };
        // Zgph.Zx: a letter somewhere from the 5th byte on.
        if letter.at(i + 4).is_none_or(|x| x >= close) {
            i += 1;
            continue;
        }
        found += 1;
        flags |= kind;
        i = close;
    }
    (found, flags)
}

/// Source code disclosure (burp.Zgph.ZX, factory burp.Zenq.Ze, text
/// burp.Zwv5) for responses Burp classes as text (burp.Zmlg.ZC: unknown,
/// HTML, text, script, CSS, XML, JSON). One issue per host.
pub fn source_code(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let texty = |m: &str| matches!(m, "" | "HTML" | "text" | "script" | "CSS" | "XML" | "JSON");
    let stated = if cx.ct.trim().is_empty() {
        ""
    } else {
        webprobe_support::mime::burp_mime(&cx.ct, &[])
    };
    if !(texty(stated) || texty(webprobe_support::mime::burp_mime("", cx.body))) {
        return;
    }
    let (found, flags) = code_blocks(scanned(cx));
    if found == 0 {
        return;
    }
    let mut langs = Vec::new();
    if flags & 1 != 0 {
        langs.push("PHP");
    }
    if flags & 6 != 0 {
        langs.push("JSP");
    }
    if flags & 8 != 0 {
        langs.push("ASP");
    }
    let c = CH_SOURCE_CODE;
    let t = format!(
        "The application appears to disclose some server-side source code written in {}.",
        join_and(&langs)
    );
    v.push(issue(c, cx, c.sev, c.confidence, String::new(), t));
}

/// burp.Zg7w.ZT(Collection): "A", "A and B", "A, B and C".
fn join_and(items: &[&str]) -> String {
    let mut s = String::new();
    for (n, it) in items.iter().enumerate() {
        if n > 0 {
            s.push_str(if n + 1 == items.len() { " and " } else { ", " });
        }
        s.push_str(it);
    }
    s
}

// ------------------------------------------------------------ 9. serialized objects

/// burp.Zq0.Zt: Base64 text (Burp's alphabet, `=` only as padding).
fn is_base64(b: &[u8]) -> bool {
    let n = b.len();
    if n == 0 || n % 4 == 1 {
        return false;
    }
    let bad_padding = if b[n - 1] == b'=' {
        !n.is_multiple_of(4)
    } else {
        b[n - 2] == b'='
    };
    !bad_padding
        && b.iter().enumerate().all(|(i, &c)| {
            !(c == b'=' && i + 2 < n)
                && (c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
        })
}

/// The serialization format of a value (burp.Zxc_.Zx in order: Zcrx Java,
/// Zphq Python 3 pickle, Zsu4 Ruby Marshal, Zpec Ruby YAML, Zb0_ PHP).
/// Returns Burp's variant byte. The YAML variant Burp only reports under
/// "minimise false negatives" (Tentative) is left out.
pub fn serialized_kind(s: &[u8]) -> Option<u8> {
    if s.iter().all(|&c| c <= b' ') {
        return None;
    }
    if s.starts_with(&[0xac, 0xed, 0x00, 0x05]) {
        return Some(0);
    }
    if s.starts_with(&[0x80, 0x03]) && s.ends_with(b".") {
        return Some(3);
    }
    if s.starts_with(&[0x04, 0x08]) && s.ends_with(b"\n") {
        return Some(4);
    }
    let printable = s
        .iter()
        .all(|&c| (c >= b' ' || c == b'\n' || c == b'\r' || c == b'\t') && c < 0x7f);
    if printable && s.starts_with(b"---") && s.ends_with(b"...") {
        return Some(5);
    }
    php::serialized(s).then_some(1)
}

/// The value as Burp decodes it before recognizing (burp.Zc1w.Zp): URL
/// decoding for URL, body and cookie parameters, then Base64 when it is
/// Base64.
fn decoded_param(p: &Param) -> Vec<u8> {
    let b = if matches!(p.kind, PKind::Url | PKind::Body | PKind::Cookie) {
        pct_decode(&p.raw)
    } else {
        p.raw.as_bytes().to_vec()
    };
    if is_base64(&b)
        && let Ok(d) = util::b64_decode(&latin1(&b))
    {
        return d;
    }
    b
}

fn kind_name(k: u8) -> &'static str {
    match k {
        0 => "<b>Java object</b>",
        1 => "<b>PHP object</b>",
        2 => "<b>Python 2 object</b>",
        3 => "<b>Python 3 object</b>",
        4 => "<b>Ruby object using Marshal</b>",
        5 => "<b>Ruby object using YAML</b>",
        _ => "object",
    }
}

/// Serialized object in HTTP message (request parameters: burp.Zcjj; link
/// parameters in the response: burp.Zpj4; factory burp.Zhcb.ZJ, text
/// burp.Zwu7). One issue per parameter name (per link for links).
pub fn serialized_object(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_SERIALIZED;
    let mut seen: Vec<String> = Vec::new();
    for p in request_params(cx) {
        if seen.contains(&p.name) {
            continue;
        }
        if let Some(k) = serialized_kind(&decoded_param(&p)) {
            seen.push(p.name.clone());
            let t = format!(
                "The parameter <b>{}</b> appears to contain a serialized {}.",
                util::html_encode(&p.name),
                kind_name(k)
            );
            v.push(issue(
                c,
                cx,
                c.sev,
                c.confidence,
                format!("{k}|{}", p.name),
                t,
            ));
        }
    }
    for l in links(cx) {
        let Some(q) = url_query(&l.url) else { continue };
        let mut ps = Vec::new();
        split_pairs(q, '&', PKind::Url, &mut ps);
        let mut names: Vec<String> = Vec::new();
        for p in ps {
            if names.contains(&p.name) {
                continue;
            }
            if let Some(k) = serialized_kind(&decoded_param(&p)) {
                names.push(p.name.clone());
                let t = format!(
                    "The parameter <b>{}</b> appears to contain a serialized {}.",
                    util::html_encode(&p.name),
                    kind_name(k)
                );
                v.push(issue(
                    c,
                    cx,
                    c.sev,
                    c.confidence,
                    format!("{k}|{}|{}", p.name, l.at),
                    t,
                ));
            }
        }
    }
}

/// burp.Zb0_: a PHP `serialize()` value, parsed the way Burp's recognizer
/// does (i, N, b, s, a, O; doubles and references are not recognized).
pub mod php {
    fn int_of(s: &[u8]) -> Option<i64> {
        std::str::from_utf8(s)
            .ok()?
            .parse::<i32>()
            .ok()
            .map(i64::from)
    }

    fn find(s: &[u8], c: u8, from: usize) -> Option<usize> {
        s.get(from..)?
            .iter()
            .position(|&x| x == c)
            .map(|i| from + i)
    }

    /// Java's `matches` with `.*$`: no line terminator in `s`.
    fn no_newline(s: &[u8]) -> bool {
        !s.iter().any(|&c| c == b'\n' || c == b'\r')
    }

    /// `^s:\d+:".*$` at `from`.
    fn string_head(s: &[u8], from: usize) -> bool {
        let t = &s[from..];
        if !t.starts_with(b"s:") || !no_newline(t) {
            return false;
        }
        let digits = t[2..].iter().take_while(|c| c.is_ascii_digit()).count();
        digits > 0 && t[2 + digits..].starts_with(b":\"")
    }

    /// Zb0_.Zz: end of `s:N:"…";` starting at `n`.
    fn string_end(s: &[u8], n: usize) -> Option<usize> {
        if s.len() < n || !string_head(s, n) {
            return None;
        }
        let colon = find(s, b':', n + 3)?;
        let len_txt = &s[n + 2..colon];
        let len = int_of(len_txt)?;
        let digits = if len == 0 { 1 } else { len_txt.len() as i64 };
        let total = 6 + digits + len;
        if total < 0 || total as usize > s.len() {
            return None;
        }
        let e = n + total as usize;
        (e <= s.len() && e >= 2 && &s[e - 2..e] == b"\";").then_some(e)
    }

    /// Zb0_.ZV: `s:N:"…";` with N the length of the quoted text.
    fn valid_string(t: &[u8]) -> bool {
        if t.len() < 7 {
            return false;
        }
        let Some(c) = find(t, b':', 2) else {
            return false;
        };
        let Some(n) = int_of(&t[2..c]) else {
            return false;
        };
        let inner = &t[c + 1..t.len() - 1];
        inner.len() >= 2
            && inner.starts_with(b"\"")
            && inner.ends_with(b"\"")
            && n + 2 == inner.len() as i64
    }

    /// Zb0_.Zo: end of the `{…}` block of an array or object starting at
    /// `n` (strings skipped, nested braces counted).
    fn block_end(s: &[u8], n: usize) -> Option<usize> {
        let mut i = find(s, b'{', n).map(|x| x + 1).unwrap_or(0);
        let mut depth = 0;
        while i < s.len() {
            if s[i..].starts_with(b"s:") {
                let e = string_end(&s[i..], 0)?;
                i += e;
                continue;
            }
            match s[i] {
                b'"' => i = find(s, b'"', i + 1)?,
                b'}' if depth == 0 => return Some(i + 1),
                b'}' => depth -= 1,
                b'{' => depth += 1,
                _ => {}
            }
            i += 1;
        }
        None
    }

    fn semicolon_end(s: &[u8], n: usize) -> Option<usize> {
        find(s, b';', n).map(|x| x + 1)
    }

    /// Deepest nesting of arrays/objects accepted: deeper input is not
    /// taken for serialized data (and cannot exhaust the stack).
    const MAX_DEPTH: usize = 64;

    /// Zb0_.ZK: a sequence of serialized values.
    pub fn serialized(s: &[u8]) -> bool {
        serialized_at(s, 0)
    }

    fn serialized_at(s: &[u8], depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let mut n = 0;
        while n < s.len() {
            let end = match s[n] {
                b'i' | b'N' | b'b' => semicolon_end(s, n),
                b's' => string_end(s, n),
                b'a' | b'O' => block_end(s, n),
                _ => return false,
            };
            let Some(e) = end.filter(|&e| e > n) else {
                return false;
            };
            let t = &s[n..e];
            let ok = match s[n] {
                b'i' => t.len() > 3 && int_of(&t[2..t.len() - 1]).is_some(),
                b'N' => t == b"N;",
                b'b' => t.len() == 4 && (&t[2..3] == b"1" || &t[2..3] == b"0"),
                b's' => valid_string(t),
                b'a' => array(t, depth + 1),
                _ => object(t, depth + 1),
            };
            if !ok {
                return false;
            }
            n = e;
        }
        true
    }

    /// Zb0_.Zs: `a:N:{…}` with valid contents.
    fn array(t: &[u8], depth: usize) -> bool {
        if t.len() < 5 || !t.starts_with(b"a:") || !no_newline(t) {
            return false;
        }
        let digits = t[2..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || !t[2 + digits..].starts_with(b":{") {
            return false;
        }
        let Some(c) = find(t, b':', 2) else {
            return false;
        };
        if int_of(&t[2..c]).is_none() {
            return false;
        }
        let Some(open) = find(t, b'{', 0) else {
            return false;
        };
        serialized_at(&t[open + 1..t.len() - 1], depth)
    }

    /// Zb0_.ZY: `O:N:"Class":M:{…}`, the class name checked like a string,
    /// the rest like an array.
    fn object(t: &[u8], depth: usize) -> bool {
        if t.len() < 11 || !t.starts_with(b"O:") || !no_newline(t) {
            return false;
        }
        let digits = t[2..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || !t[2 + digits..].starts_with(b":\"") {
            return false;
        }
        let name_start = 2 + digits + 2;
        let ident = |c: u8| c.is_ascii_alphabetic() || c == b'_' || c >= 0x7f;
        let name_len = t[name_start..]
            .iter()
            .take_while(|&&c| ident(c) || c.is_ascii_digit())
            .count();
        if name_len == 0 || !ident(t[name_start]) || !t[name_start + name_len..].starts_with(b"\":")
        {
            return false;
        }
        let Some(q1) = find(t, b'"', 0) else {
            return false;
        };
        let Some(q2) = find(t, b'"', q1 + 1) else {
            return false;
        };
        let n = q2 + 2;
        if n > t.len() || !valid_string(&t[..n]) {
            return false;
        }
        let mut rest = b"a:".to_vec();
        rest.extend_from_slice(&t[n..]);
        serialized_at(&rest, depth)
    }
}

// ------------------------------------------------------------ 10. DB connection strings

const DB_STARTS: [&[u8]; 4] = [b"driver=", b"provider=", b"server=", b"data source="];

fn db_key(b: &[u8]) -> String {
    latin1(b)
        .trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '\r' | '\n' | '\t'))
        .collect::<String>()
        .to_lowercase()
}

/// burp.Zbjg.checkForDbConnectionString: from each `driver=`, `provider=`,
/// `server=` or `data source=` (any case) to the next quote, angle bracket
/// or control character; after the first `;`, the `key=value` pairs are
/// classed (server, database, user, password, or one of the other known
/// keys). A string with at least one known key is reported, one issue per
/// distinct string. Severity follows what all strings in the response
/// revealed (burp.Zxgi.Zr): a password medium, other parts low, else info.
pub fn db_strings(b: &[u8]) -> (Vec<String>, u32) {
    let (mut out, mut flags) = (Vec::new(), 0u32);
    let n = b.len();
    let stop = |c: u8| {
        c == b'\''
            || c == b'"'
            || c == b'<'
            || c == b'>'
            || (c < 32 && c != b'\r' && c != b'\n' && c != b'\t')
            || c > 127
    };
    let mut i = 0;
    while n >= 20 && i < n - 20 {
        // Every start word begins with d, p or s: test that byte before
        // comparing the words.
        let Some(start) = (i..n).find(|&k| {
            matches!(b[k] | 0x20, b'd' | b'p' | b's')
                && DB_STARTS
                    .iter()
                    .any(|p| b.len() >= k + p.len() && b[k..k + p.len()].eq_ignore_ascii_case(p))
        }) else {
            break;
        };
        let mut end = (start..n).find(|&k| stop(b[k])).unwrap_or(n);
        while end > start && b[end - 1] <= 32 {
            end -= 1;
        }
        let mut p = (start..end).find(|&k| b[k] == b';').unwrap_or(end) + 1;
        let mut known = 0;
        while p < end {
            let Some(eq) = (p..end).find(|&k| b[k] == b'=') else {
                break;
            };
            let key = db_key(&b[p..eq]);
            p = eq + 1;
            let mut has = false;
            while p < end && b[p] != b';' {
                has |= (b[p] as char).is_alphanumeric();
                p += 1;
            }
            let class = match key.as_str() {
                "hostname" | "remoteserver" | "server" | "servername" | "srvr" => 1,
                "database" | "dbname" | "datasource" | "dbq" | "initialcatalog" | "systemdb"
                | "systemdatabase" | "sourcedb" => 2,
                "password" | "pwd" => 8,
                "uid" | "user" | "userid" => 4,
                "collatingsequence" | "defaultdir" | "driverid" | "extendedproperties"
                | "integratedsecurity" | "port" | "protocol" | "sourcetype"
                | "trusted_connection"
                    if known == 0 =>
                {
                    0
                }
                _ => u32::MAX,
            };
            if class != u32::MAX {
                known += 1;
                if has {
                    flags |= class;
                }
            }
            p += 1;
        }
        if known > 0 {
            let s = db_key(&b[start..end]);
            if !out.contains(&s) {
                out.push(s);
            }
        }
        i = end.max(start + 1);
    }
    (out, flags)
}

/// Database connection string disclosed (burp.Zbjg, factory burp.Zxgi.ZN,
/// text burp.Zwf2).
pub fn db_connection_string(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary {
        return;
    }
    let (strings, flags) = db_strings(scanned(cx));
    let sev = if flags & 8 != 0 {
        "medium"
    } else if flags != 0 {
        "low"
    } else {
        "info"
    };
    let c = CH_DB_CONNECTION;
    for s in strings {
        let mut t = format!(
            "The following database connection string was disclosed in the response:<ul><li>{}</li></ul>",
            util::html_encode(&s)
        );
        if flags != 0 {
            t.push_str("The connection string appears to contain:<ul>");
            for (bit, what) in [
                (1, "Database server name"),
                (2, "Database name or location"),
                (4, "Username"),
                (8, "Password"),
            ] {
                if flags & bit != 0 {
                    t.push_str(&format!("<li>{what}</li>"));
                }
            }
            t.push_str("</ul>");
        }
        v.push(issue(c, cx, sev, c.confidence, s, t));
    }
}

// ------------------------------------------------------------ forms (burp.Zxro)

/// burp.Zwhc: Zrh bytes 3 / 1.
pub const CH_CROSS_DOMAIN_POST: CheckDef = CheckDef {
    id: "passive.cross-domain-post",
    name: "Cross-domain POST",
    sev: "info",
    confidence: "Certain",
};
/// burp.Zbjr: Zrh bytes 3 / 1.
pub const CH_FILE_UPLOAD: CheckDef = CheckDef {
    id: "passive.file-upload",
    name: "File upload functionality",
    sev: "info",
    confidence: "Certain",
};

/// Cross-domain POST (burp.Zxro.ZA, factory burp.Zwhc, text burp.Zwfi): a
/// form that POSTs to another domain (burp.Zw4k.ZU against the page's
/// host). One issue per form; the pervasive identifier is the action host.
pub fn cross_domain_post(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !cx.html {
        return;
    }
    let c = CH_CROSS_DOMAIN_POST;
    let (base, host) = (page_url(cx.e), cx.e.host.to_lowercase());
    for f in forms(&cx.text, &cx.low)
        .into_iter()
        .filter(|f| f.method_post)
    {
        let target = url_host(&resolve(&base, &f.action));
        if !other_domain(&host, &target) {
            continue;
        }
        let mut t = format!(
            "The page contains a form which POSTs data to the domain <b>{}</b>. The form contains the following fields:<ul>",
            util::html_encode(&target)
        );
        for name in &f.fields {
            t.push_str(&format!("<li>{}</li>", util::html_encode(name)));
        }
        t.push_str("</ul>");
        v.push(issue(c, cx, c.sev, c.confidence, target, t));
    }
}

/// File upload functionality (burp.Zxro.Za, factory burp.Zbjr, text
/// burp.Zwff): a POST form with a named file input.
pub fn file_upload(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !cx.html {
        return;
    }
    let c = CH_FILE_UPLOAD;
    let base = page_url(cx.e);
    for f in forms(&cx.text, &cx.low) {
        if !(f.method_post && f.file_upload) {
            continue;
        }
        let t = format!(
            "The page contains a form which is used to submit a user-supplied file to the following URL:<ul><li>{}</li></ul>Note that WebProbe has not identified any specific security vulnerabilities with this functionality, and you should manually review it to determine whether any problems exist.",
            util::html_encode(&resolve(&base, &f.action))
        );
        v.push(issue(c, cx, c.sev, c.confidence, String::new(), t));
    }
}

/// burp.Zcxc: Zrh bytes 3 / 1.
pub const CH_REFERER_LEAK: CheckDef = CheckDef {
    id: "passive.cross-domain-referer-leakage",
    name: "Cross-domain Referer leakage",
    sev: "info",
    confidence: "Certain",
};

/// burp.Zgk4.ZD: the Referrer-Policy values Burp recognises.
const REFERRER_POLICIES: [&str; 8] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];
/// burp.Zgk4.Zj: the policies that keep the query string from another
/// origin.
const REFERRER_SAFE: [&str; 6] = [
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
];

/// burp.Zgk4.Ze: the last recognised value of the response's
/// Referrer-Policy headers is a safe one.
fn referrer_policy_safe(cx: &PassiveCtx) -> bool {
    let mut last = None;
    for (k, val) in &cx.p.headers {
        if k.eq_ignore_ascii_case("Referrer-Policy") {
            for token in val.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if REFERRER_POLICIES.contains(&t.as_str()) {
                    last = Some(t);
                }
            }
        }
    }
    last.is_some_and(|p| REFERRER_SAFE.contains(&p.as_str()))
}

/// Cross-domain Referer leakage (burp.Zgk4.ZT / ZB, factory burp.Zcxc,
/// text burp.Zwfb): the request URL has a query string and the response
/// links to another domain (burp.Zw4k.ZU). Not reported when the browser
/// would withhold the query: a safe Referrer-Policy header, a link from
/// HTTPS to HTTP, `rel="noreferrer"`, or a safe `referrerpolicy`
/// attribute. One issue per linked host, listing its URLs in order.
pub fn cross_domain_referer(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_REFERER_LEAK;
    let has_query =
        cx.e.path
            .split_once('?')
            .is_some_and(|(_, q)| !q.is_empty());
    if !has_query || referrer_policy_safe(cx) {
        return;
    }
    let host = cx.e.host.to_lowercase();
    let mut by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in links(cx) {
        let h = url_host(&l.url);
        if !other_domain(&host, &h) || (cx.e.https && !l.url.starts_with("https:")) {
            continue;
        }
        let end = tag_end(&cx.low, l.at);
        let (low_tag, tag) = (&cx.low[l.at..end], &cx.text[l.at..end]);
        let no_referrer = attr(low_tag, tag, "rel").is_some_and(|r| r == "noreferrer");
        let safe_attr = attr(low_tag, tag, "referrerpolicy")
            .is_some_and(|p| REFERRER_SAFE.contains(&p.trim().to_ascii_lowercase().as_str()));
        if !no_referrer && !safe_attr {
            by_host.entry(h).or_default().insert(l.url.clone());
        }
    }
    let page = util::html_encode(&page_url(cx.e));
    for (h, urls) in by_host {
        let mut t = format!(
            "The page was loaded from a URL containing a query string:<ul><li>{page}</li></ul>The response contains the following "
        );
        t.push_str(if urls.len() == 1 {
            "link to another domain:<ul>"
        } else {
            "links to other domains:<ul>"
        });
        for u in &urls {
            t.push_str(&format!("<li>{}</li>", util::html_encode(u)));
        }
        t.push_str("</ul>");
        v.push(issue(c, cx, c.sev, c.confidence, h, t));
    }
}

/// burp.Zw8m: Zrh bytes 2 / 1.
pub const CH_LONG_REDIRECT: CheckDef = CheckDef {
    id: "passive.long-redirection",
    name: "Long redirection response",
    sev: "info",
    confidence: "Firm",
};

/// Long redirection response (burp.Zg7g, factory burp.Zw8m; burp.Zwu5
/// gives it no detail text): a 3xx response with a body of 2,048 bytes or
/// more.
pub fn long_redirection(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_LONG_REDIRECT;
    let redirect = cx.p.status.len() == 3 && cx.p.status.starts_with('3');
    if redirect && cx.resp.len().saturating_sub(cx.p.head_len) >= 2048 {
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            String::new(),
            String::new(),
        ));
    }
}

// ------------------------------------------------------------ request parameters (burp.Zs8g)

/// burp.Zp_n: Zrh bytes 2 / 1.
pub const CH_BASE64_PARAM: CheckDef = CheckDef {
    id: "passive.base64-parameter",
    name: "Base64-encoded data in parameter",
    sev: "info",
    confidence: "Firm",
};
/// burp.Zgrf: Zrh bytes 1 / 3.
pub const CH_SQL_STATEMENT: CheckDef = CheckDef {
    id: "passive.sql-statement-in-parameter",
    name: "SQL statement in request parameter",
    sev: "medium",
    confidence: "Tentative",
};

/// burp.Zs8g.Zl with net.portswigger.Zq0.ZC and Zyn.Za: at least 16 bytes
/// of well-formed Base64 that decode to printable ASCII text. Returns the
/// decoded text.
fn base64_text(value: &[u8]) -> Option<String> {
    if value.len() < 16 || !is_base64(value) {
        return None;
    }
    let decoded = util::b64_decode(&latin1(value)).ok()?;
    decoded
        .iter()
        .all(|&b| (b >= 32 || matches!(b, b'\n' | b'\r' | b'\t')) && b < 127)
        .then(|| latin1(&decoded))
}

/// Base64-encoded data in parameter (burp.Zs8g.ZR / Zg, factory
/// burp.Zp_n, text burp.Zwjq): a request parameter other than
/// `__VIEWSTATE` whose URL-decoded value is Base64 text. One issue per
/// parameter name, listing `name = decoded`.
pub fn base64_parameter(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_BASE64_PARAM;
    let mut by_name: Vec<(String, Vec<String>)> = Vec::new();
    for p in request_params(cx) {
        if p.name == "__VIEWSTATE" {
            continue;
        }
        let Some(text) = base64_text(&pct_decode(&p.raw)) else {
            continue;
        };
        let item = format!("{} = {}", p.name, text.replace(['\r', '\n', '\t'], ""));
        match by_name.iter_mut().find(|(n, _)| *n == p.name) {
            Some((_, items)) if !items.contains(&item) => items.push(item),
            Some(_) => {}
            None => by_name.push((p.name, vec![item])),
        }
    }
    for (name, items) in by_name {
        let mut t = String::from(if items.len() == 1 {
            "The following parameter appears to contain Base64-encoded data:<ul>"
        } else {
            "The following parameters appear to contain Base64-encoded data:<ul>"
        });
        for it in &items {
            t.push_str(&format!("<li><b>{}</b></li>", util::html_encode(it)));
        }
        t.push_str("</ul>");
        v.push(issue(c, cx, c.sev, c.confidence, name, t));
    }
}

/// burp.Zmbb.Zf: per statement, the two keywords that must both appear,
/// in this order (the keywords after them only add highlights in Burp).
const SQL_STATEMENTS: [[&str; 2]; 4] = [
    ["select", "from"],
    ["insert", "into"],
    ["update", "set"],
    ["delete", "from"],
];

/// The character a `%xx` escape at `at` stands for (net.portswigger.Zel.Zr
/// on three characters); an invalid escape stays `%`.
fn escape_at(s: &[char], at: usize) -> char {
    match (s[at + 1].to_digit(16), s[at + 2].to_digit(16)) {
        (Some(h), Some(l)) => char::from_u32(h * 16 + l).unwrap_or('%'),
        _ => '%',
    }
}

/// burp.Zmbb.ZP: the first occurrence of `word` at or after `from`,
/// accepted only as a whole word that something follows. A neighbour that
/// is a letter or digit rejects it, whether literal or written as `%xx`;
/// a `%xx` that stands for anything else (`%20`) is a word boundary.
/// Returns the index after the word.
fn sql_word(s: &[char], word: &str, from: usize) -> Option<usize> {
    let w: Vec<char> = word.chars().collect();
    let at = (from..=s.len().checked_sub(w.len())?).find(|&i| s[i..i + w.len()] == w[..])?;
    let end = at + w.len();
    if end >= s.len() || s[end].is_alphanumeric() {
        return None;
    }
    let escaped_after = s.len() - end >= 3
        && s[end] == '%'
        && s[end + 1].is_alphanumeric()
        && s[end + 2].is_alphanumeric();
    if escaped_after && escape_at(s, end).is_alphanumeric() {
        return None;
    }
    if at >= 1 && s[at - 1].is_alphanumeric() {
        let escaped_before = at >= 3 && s[at - 2].is_alphanumeric() && s[at - 3] == '%';
        if !escaped_before || escape_at(s, at - 3).is_alphanumeric() {
            return None;
        }
    }
    Some(end)
}

/// burp.Zmbb.Z_: a lowercased parameter value that holds the two leading
/// keywords of one SQL statement form, in order.
fn sql_statement_in(value: &str) -> bool {
    let s: Vec<char> = value.chars().collect();
    SQL_STATEMENTS.iter().any(|[first, second]| {
        sql_word(&s, first, 0).is_some_and(|end| sql_word(&s, second, end).is_some())
    })
}

/// SQL statement in request parameter (burp.Zs8g.ZM / Zo, factory
/// burp.Zgrf; burp.Zwvb gives it no detail text): a request parameter
/// whose value, as sent, looks like an SQL statement. One issue a request.
pub fn sql_statement(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_SQL_STATEMENT;
    if request_params(cx)
        .iter()
        .any(|p| sql_statement_in(&p.raw.to_lowercase()))
    {
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            String::new(),
            String::new(),
        ));
    }
}

// ------------------------------------------------------------ content type (burp.Zf9p)

/// burp.Zur0: Zrh bytes 2 / 2.
pub const CH_CT_MISSTATED: CheckDef = CheckDef {
    id: "passive.content-type-incorrectly-stated",
    name: "Content type incorrectly stated",
    sev: "low",
    confidence: "Firm",
};

/// burp.Zucz.ZL: a value written into issue text. Line breaks become
/// `<br>`, a tab a space and three `&nbsp;`, `<`, `>` and `&` entities,
/// and any other character below space or above 127 a dot.
fn issue_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push_str("<br>"),
            '\r' if chars.peek() == Some(&'\n') => {
                chars.next();
                out.push_str("<br>");
            }
            '\r' => {}
            '\t' => out.push_str(" &nbsp;&nbsp;&nbsp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            c if c < ' ' || u32::from(c) > 127 => out.push('.'),
            c => out.push(c),
        }
    }
    out
}

/// burp.Zhk1.Zv: a set of browsers as list items, in burp.Zbt4 order.
fn browser_items(t: &mut String, set: u8) {
    for (i, name) in BROWSER_NAMES.iter().enumerate() {
        if set & (1 << i) != 0 {
            t.push_str(&format!("<li>{name}</li>"));
        }
    }
}

/// burp.Zhk1.ZD with no manipulated path: which browsers may render the
/// response as HTML at this path (`all`), and which more would if the path
/// ended with ".html" (`html`). Zhk1 tests the path as it is, where
/// burp.Zw8c.ZD ignores case. Its all-browsers sentence is written by the
/// caller, as burp.Zwuk does.
fn html_browsers_text(t: &mut String, all: u8, html: u8, path: &str) {
    if all != 0 {
        t.push_str("The following browsers may interpret the response as HTML:<ul>");
        if path.ends_with(".html") {
            browser_items(t, html);
            t.push_str("</ul>");
            return;
        }
        browser_items(t, all);
        t.push_str("</ul>");
    }
    if html != 0 && html != all {
        t.push_str(if all == 0 { "If" } else { "Additionally, if" });
        t.push_str(" the URL path can be manipulated to end with &quot;.html&quot;, the following browsers may interpret the response as HTML");
        if html == ALL_BROWSERS {
            t.push_str(". All browsers may interpret the response as HTML.");
        } else {
            t.push_str(":<ul>");
            browser_items(t, html & !all);
            t.push_str("</ul>");
        }
    }
}

/// Content type incorrectly stated (burp.Zf9p.ZT, factory burp.Zur0.ZM,
/// text burp.Zwuk with burp.Zhk1.ZD): the body is a binary format other
/// than the one the Content-Type header states, and some browser may
/// render it as HTML. The analysis is scan::misstated_type. Burp passes
/// Zhk1.ZD no manipulated path (0), so its "WebProbe was able to manipulate
/// the URL path" sentences cannot occur here.
pub fn content_type_misstated(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_CT_MISSTATED;
    let Some(m) = crate::scan::passive_library::misstated_type_parsed(cx.resp, &cx.p, &cx.e.path)
    else {
        return;
    };
    let (all, html) = (m.browsers, m.html_browsers);
    let mut t = format!(
        "The response states that the content type is <b>{}</b>. However, it actually appears to contain <b>{}</b>.",
        issue_text(&m.stated),
        m.inferred
    );
    if all == ALL_BROWSERS {
        t.push_str("<br><br>All browsers may interpret the response as HTML.");
    } else {
        t.push_str("<br><br>");
        // The same path the classification used (without the query), so the
        // text and the browser sets agree.
        html_browsers_text(&mut t, all, html, path_without_query(&cx.e.path));
    }
    v.push(issue(c, cx, c.sev, c.confidence, String::new(), t));
}

// ------------------------------------------------------------ ASP.NET ViewState (burp.Zg3y)

/// burp.Zbvv.ZC: Zrh bytes 3 / 2.
pub const CH_VIEWSTATE_MAC: CheckDef = CheckDef {
    id: "passive.viewstate-without-mac",
    name: "ASP.NET ViewState without MAC enabled",
    sev: "low",
    confidence: "Certain",
};

/// ASP.NET ViewState without MAC enabled (burp.Zg3y.ZT / Z_, factory
/// burp.Zbvv.ZC; burp.Zwu9 gives it no detail text). Two candidates: the
/// request's first `__VIEWSTATE` parameter, URL-decoded only when the
/// request body is URL-encoded (burp.Ze5g.Ze / Zt), and, on a page with
/// exactly one form, the `value` of that form's first field named
/// `__VIEWSTATE` (burp.Ze5g.ZG). A candidate counts when it parses
/// without errors and carries no MAC (burp.Zcnd.ZD). One issue a response.
pub fn viewstate_without_mac(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let c = CH_VIEWSTATE_MAC;
    let url_encoded = util::get_header(&cx.req.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("application/x-www-form-urlencoded");
    let request = request_params(cx)
        .into_iter()
        .find(|p| p.name == "__VIEWSTATE")
        .is_some_and(|p| {
            let value = if url_encoded {
                pct_decode(&p.raw)
            } else {
                p.raw.into_bytes()
            };
            viewstate::without_mac(&value)
        });
    let response = cx.html && {
        let page_forms = forms(&cx.text, &cx.low);
        match page_forms.as_slice() {
            [f] => f
                .fields
                .iter()
                .position(|n| n == "__VIEWSTATE")
                .and_then(|i| f.values[i].as_deref())
                .is_some_and(|value| viewstate::without_mac(value.as_bytes())),
            _ => false,
        }
    };
    if request || response {
        v.push(issue(
            c,
            cx,
            c.sev,
            c.confidence,
            String::new(),
            String::new(),
        ));
    }
}

/// burp.Zcnd.ZD: Burp's ASP.NET ViewState reader. The value must be Base64
/// (net.portswigger.Zq0.Zt); its decoded bytes are read as the 2.x
/// ObjectStateFormatter format (burp.Zpqd, first bytes FF 01) or the 1.x
/// LosFormatter text (burp.Zbdj, second byte `<`); anything else has
/// errors. After the root value, the bytes left decide (Zpqd.Zi, Zbdj.Zi):
/// none means no MAC, 20 or 32 a MAC, any other count errors.
pub mod viewstate {
    use super::is_base64;
    use std::collections::HashSet;

    /// Deepest nesting read. Burp recurses without a limit: it reads 1,000
    /// nested values and throws StackOverflowError somewhere past that
    /// (thread stack and JIT decide where), which its `catch (Exception)`
    /// does not catch, so the check reports nothing. Deeper values count
    /// as errors here, so a value nested between 257 levels and Burp's
    /// limit is not reported.
    const MAX_DEPTH: usize = 256;

    /// What burp.Zef0 tells the check: errors (Zh), else MAC enabled (ZI)
    /// or not.
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum State {
        Errors,
        Mac,
        NoMac,
    }

    /// burp.Zg3y.Z_: a value that parses without errors and has no MAC.
    pub fn without_mac(value: &[u8]) -> bool {
        state(value) == State::NoMac
    }

    /// burp.Zcnd.ZD.
    pub fn state(value: &[u8]) -> State {
        if !is_base64(value) {
            return State::Errors;
        }
        let Some(b) = java_base64(value) else {
            return State::Errors;
        };
        if b.len() > 1 && b[0] == 0xff && b[1] == 0x01 {
            let mut r = Los {
                b: &b,
                pos: 2,
                types: 4,
            };
            return match r.token(0) {
                Some(()) => trailer(b.len() - r.pos),
                None => State::Errors,
            };
        }
        if b.len() > 1 && b[1] == b'<' {
            let mut r = Text {
                b: &b,
                pos: 0,
                types: 0,
                keys: HashSet::new(),
            };
            return match r.token(0) {
                Some(()) => b.len().checked_sub(r.pos).map_or(State::Errors, trailer),
                None => State::Errors,
            };
        }
        State::Errors
    }

    /// Zpqd.Zi / Zbdj.Zi: the bytes left after the root value.
    fn trailer(left: usize) -> State {
        match left {
            0 => State::NoMac,
            20 | 32 => State::Mac,
            _ => State::Errors,
        }
    }

    /// net.portswigger.Zq0.Zw: java.util.Base64's basic decoder after
    /// tabs, line breaks and spaces are dropped. `=` ends the data and must
    /// complete its unit, a unit of one character is an error, and nothing
    /// may follow the padding.
    fn java_base64(src: &[u8]) -> Option<Vec<u8>> {
        let s: Vec<u8> = src
            .iter()
            .copied()
            .filter(|c| !matches!(c, b'\t' | b'\n' | b'\r' | b' '))
            .collect();
        if s.len() == 1 {
            return None;
        }
        let (mut out, mut bits, mut unit, mut i) = (Vec::new(), 0u32, 0, 0);
        while i < s.len() {
            let c = s[i];
            i += 1;
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    if unit == 0 || (unit == 2 && s.get(i) != Some(&b'=')) {
                        return None;
                    }
                    if unit == 2 {
                        i += 1;
                    }
                    break;
                }
                _ => return None,
            };
            bits = bits << 6 | u32::from(v);
            unit += 1;
            if unit == 4 {
                out.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
                (bits, unit) = (0, 0);
            }
        }
        match unit {
            1 => return None,
            2 => out.push((bits >> 4) as u8),
            3 => out.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
            _ => {}
        }
        (i == s.len()).then_some(out)
    }

    /// burp.Zpqd: the 2.x reader. `None` is Zpqd's error flag (ZC), which
    /// once set decides the result, so reading stops there.
    struct Los<'a> {
        b: &'a [u8],
        pos: usize,
        /// Entries of the type table (Zpqd.ZQ), four to start (Zpqd.Zt).
        types: usize,
    }

    impl Los<'_> {
        /// Zpqd.ZX: one byte; the end of the data is an error.
        fn byte(&mut self) -> Option<u8> {
            let c = *self.b.get(self.pos)?;
            self.pos += 1;
            Some(c)
        }

        /// Zpqd.ZG: `n` bytes, each through ZX.
        fn skip(&mut self, n: usize) -> Option<()> {
            if self.b.len() - self.pos < n {
                return None;
            }
            self.pos += n;
            Some(())
        }

        /// Zpqd.Zb: a 7-bit encoded int of at most five bytes; the fifth
        /// shifts by 28 and can make it negative.
        fn int(&mut self) -> Option<i32> {
            let (mut n, mut shift) = (0u32, 0);
            loop {
                if shift == 35 {
                    return None;
                }
                let c = self.byte()?;
                n |= u32::from(c & 0x7f) << shift;
                shift += 7;
                if c & 0x80 == 0 {
                    return Some(n as i32);
                }
            }
        }

        /// The size Zpqd.Zw (tokens 20 to 24 and 50) gives `new Zbky[n]`,
        /// `new ArrayList(n)` or `new byte[n]`: negative is an error (Java's
        /// NegativeArraySizeException, IllegalArgumentException).
        fn count(&mut self) -> Option<usize> {
            usize::try_from(self.int()?).ok()
        }

        /// Up to `n` bytes, as Zpqd.ZL and token 50 of Zpqd.Zw read them:
        /// InputStream.read copies what is left, so a length past the end
        /// is no error.
        fn read_up_to(&mut self, n: usize) {
            self.pos += n.min(self.b.len() - self.pos);
        }

        /// Zpqd.ZL: a string, its length first.
        fn string(&mut self) -> Option<()> {
            let n = self.count()?;
            self.read_up_to(n);
            Some(())
        }

        /// Zpqd.ZV: a type, by index into the table (43) or by name, which
        /// adds it to the table.
        fn type_ref(&mut self) -> Option<()> {
            if self.byte()? == 43 {
                let i = self.count()?;
                return (i < self.types).then_some(());
            }
            self.string()?;
            self.types += 1;
            Some(())
        }

        /// Zpqd.Zw: one token and what it holds.
        fn token(&mut self, depth: usize) -> Option<()> {
            if depth > MAX_DEPTH {
                return None;
            }
            let d = depth + 1;
            match self.byte()? {
                1 => self.skip(2),
                2 | 10 => self.int().map(drop),
                3 | 4 => self.byte().map(drop),
                // 30 and 31 are Zpqd.Ze: a new string for the string
                // table, or an index into its 255 entries.
                5 | 30 => self.string(),
                31 => (self.byte()? < 255).then_some(()),
                6 | 7 => self.skip(8),
                8 | 9 => self.skip(4),
                11 => {
                    self.type_ref()?;
                    self.int().map(drop)
                }
                12 | 28 | 100..=104 => Some(()),
                15 => {
                    self.token(d)?;
                    self.token(d)
                }
                16 => {
                    self.token(d)?;
                    self.token(d)?;
                    self.token(d)
                }
                20 => {
                    self.type_ref()?;
                    for _ in 0..self.count()? {
                        self.token(d)?;
                    }
                    Some(())
                }
                21 => {
                    for _ in 0..self.count()? {
                        self.string()?;
                    }
                    Some(())
                }
                22 => {
                    for _ in 0..self.count()? {
                        self.token(d)?;
                    }
                    Some(())
                }
                23 | 24 => {
                    for _ in 0..self.count()? {
                        self.token(d)?;
                        self.token(d)?;
                    }
                    Some(())
                }
                25 => self.type_ref(),
                27 => {
                    self.skip(8)?;
                    self.skip(4)
                }
                40 => {
                    self.type_ref()?;
                    self.string()
                }
                50 => {
                    let n = self.count()?;
                    self.read_up_to(n);
                    Some(())
                }
                60 => {
                    // A sparse array: its length, then how many (index,
                    // value) pairs follow.
                    self.type_ref()?;
                    let len = self.int()?;
                    let count = self.int()?;
                    if count > len || len < 0 {
                        return None;
                    }
                    for _ in 0..count {
                        let i = self.int()?;
                        if i < 0 || i >= len {
                            return None;
                        }
                        self.token(d)?;
                    }
                    Some(())
                }
                _ => None,
            }
        }
    }

    /// burp.Zbdj: the 1.x reader. `None` is Zbdj's error flag (ZN), set
    /// by any exception, reading past the end of the data among them.
    struct Text<'a> {
        b: &'a [u8],
        pos: usize,
        /// Length of the type list (Zbdj.Zm).
        types: usize,
        /// Keys of the type-converter map (Zbdj.ZK).
        keys: HashSet<Vec<u8>>,
    }

    /// Zbdj.ZJ(String): a decimal number in Java int arithmetic, -1 when
    /// anything but digits is in it.
    fn number(s: &[u8]) -> i32 {
        let mut n: i32 = 0;
        for &c in s {
            if !c.is_ascii_digit() {
                return -1;
            }
            n = n.wrapping_mul(10).wrapping_add(i32::from(c - b'0'));
        }
        n
    }

    impl Text<'_> {
        /// Zbdj's `ZP[ZL]`: the byte at the read position.
        fn at(&self) -> Option<u8> {
            self.b.get(self.pos).copied()
        }

        /// Zbdj.ZJ(): the text up to `;`, `<` or `>`. A backslash takes
        /// the next byte as it is; `\e` is the empty string.
        fn word(&mut self) -> Option<Vec<u8>> {
            let mut s = Vec::new();
            while let Some(c) = self.at() {
                match c {
                    b';' | b'<' | b'>' => break,
                    b'\\' => {
                        self.pos += 1;
                        let next = self.at()?;
                        if next == b'e' {
                            self.pos += 1;
                            return Some(Vec::new());
                        }
                        s.push(next);
                    }
                    _ => s.push(c),
                }
                self.pos += 1;
            }
            Some(s)
        }

        /// Zbdj.ZI: whether a type index names a type: -1 none, 0 to 4 the
        /// built-in ones (Zbdj.ZE), 50 and up the list read so far; any
        /// other index is an error.
        fn known(&self, n: i32) -> Option<bool> {
            if n == -1 {
                return Some(false);
            }
            if n <= 49 {
                return (0..5).contains(&n).then_some(true);
            }
            (usize::try_from(n - 50).ok()? < self.types).then_some(true)
        }

        /// Zbdj.Zx(String): a type by index, or by name, which joins the
        /// list.
        fn type_name(&mut self, s: &[u8]) -> Option<()> {
            if !self.known(number(s))? {
                self.types += 1;
            }
            Some(())
        }

        /// Zbdj.ZC: a type-converted value. A type index is looked up the
        /// first time its spelling is seen; a type name joins the list
        /// twice and its index the map. Then the value's text.
        fn converted(&mut self, s: &[u8]) -> Option<()> {
            let n = number(s);
            if n != -1 {
                if !self.keys.contains(s) {
                    self.known(n)?;
                    self.keys.insert(s.to_vec());
                }
            } else {
                self.types += 1;
                self.keys.insert((self.types + 50).to_string().into_bytes());
                self.types += 1;
            }
            self.word().map(drop)
        }

        /// A member of a pair or triplet (Zbdj.Zx, cases `p` and `t`):
        /// `stop` there is a null one. The byte after it is skipped.
        fn member(&mut self, stop: u8, depth: usize) -> Option<()> {
            if self.at()? != stop {
                self.token(depth)?;
            }
            self.pos += 1;
            Some(())
        }

        /// Zbdj.Zb and the `l` list: values up to `>`, each followed by
        /// one byte; `;` alone is a null value.
        fn items(&mut self, depth: usize) -> Option<()> {
            while self.at()? != b'>' {
                if self.at()? != b';' {
                    self.token(depth)?;
                }
                self.pos += 1;
            }
            Some(())
        }

        /// Zbdj.Zx(): one value. A word not followed by `<` is a string;
        /// otherwise the word names what follows.
        fn token(&mut self, depth: usize) -> Option<()> {
            if depth > MAX_DEPTH {
                return None;
            }
            let d = depth + 1;
            let s = self.word()?;
            if self.at() != Some(b'<') {
                return Some(());
            }
            self.pos += 1;
            match s.as_slice() {
                b"p" => {
                    self.member(b';', d)?;
                    self.member(b'>', d)?;
                }
                b"t" => {
                    self.member(b';', d)?;
                    self.member(b';', d)?;
                    self.member(b'>', d)?;
                }
                // Integer.parseInt, its NumberFormatException ignored.
                b"i" => {
                    self.word()?;
                    self.pos += 1;
                }
                b"o" => {
                    self.at()?;
                    self.pos += 2;
                }
                b"l" => {
                    self.items(d)?;
                    self.pos += 1;
                }
                b"@" => {
                    while self.at()? != b'>' {
                        if self.at()? != b';' {
                            self.word()?;
                        }
                        self.pos += 1;
                    }
                    self.pos += 1;
                }
                b"h" => {
                    while self.at()? != b'>' {
                        self.token(d)?;
                        self.pos += 1;
                        self.member(b';', d)?;
                    }
                    self.pos += 1;
                }
                b"b" => {
                    let w = self.word()?;
                    java_base64(&w)?;
                    self.pos += 1;
                }
                // String.charAt(0) of an empty word.
                [] => return None,
                [b'@', name @ ..] if !name.is_empty() => {
                    self.type_name(name)?;
                    self.items(d)?;
                    self.pos += 1;
                }
                other => {
                    self.converted(other)?;
                    self.pos += 1;
                }
            }
            Some(())
        }
    }
}

#[cfg(test)]
mod php_depth_tests {
    use super::php;

    fn nested(depth: usize) -> Vec<u8> {
        // depth arrays, each holding the next one as its single value.
        let mut s = Vec::new();
        for _ in 0..depth {
            s.extend_from_slice(b"a:1:{i:0;");
        }
        s.extend_from_slice(b"i:1;");
        s.extend(std::iter::repeat_n(b'}', depth));
        s
    }

    #[test]
    fn nesting_is_limited_and_deep_input_does_not_exhaust_the_stack() {
        // Audit H4.
        assert!(php::serialized(b"a:1:{i:0;i:1;}"));
        assert!(php::serialized(&nested(64)), "64 levels are accepted");
        assert!(!php::serialized(&nested(65)), "65 levels are not");
        let mut hostile = b"a:0:{".repeat(100_000);
        hostile.extend(b"}".repeat(100_000));
        assert!(!php::serialized(&hostile));
    }
}
