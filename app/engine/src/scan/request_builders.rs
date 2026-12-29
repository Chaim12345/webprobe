// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

pub use crate::scan_send::{same_origin_path, send_one};

/// A GET for `path` carrying the original request's headers (session
/// cookies, Host, User-Agent) minus the body headers.
pub fn get_request_like(req: &str, path: &str) -> String {
    let head = req.find("\r\n\r\n").map(|i| &req[..i]).unwrap_or(req);
    let mut out = format!("GET {path} HTTP/1.1\r\n");
    for line in head.split("\r\n").skip(1) {
        let name = line.split(':').next().unwrap_or("").trim();
        if name.eq_ignore_ascii_case("Content-Length")
            || name.eq_ignore_ascii_case("Content-Type")
            || name.eq_ignore_ascii_case("Transfer-Encoding")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// burp.Zwwb.Zv: reflected XSS severity by point type (a header point is
/// low, a cookie point medium, every other point high).
pub fn reflected_xss_severity(kind: &IpKind) -> &'static str {
    match kind {
        IpKind::Header => "low",
        IpKind::Cookie => "medium",
        IpKind::Query
        | IpKind::Body
        | IpKind::Json(_)
        | IpKind::GraphqlArg { .. }
        | IpKind::Multipart { .. }
        | IpKind::MultipartFilename { .. }
        | IpKind::PathFolder(_)
        | IpKind::PathFilename(_)
        | IpKind::EntireBody
        | IpKind::XmlParam { .. }
        | IpKind::XmlTag { .. }
        | IpKind::XmlAttr { .. }
        | IpKind::ParamName(_)
        | IpKind::Base64 { .. }
        | IpKind::Extension(_) => "high",
    }
}

/// The media type of a response that a browser does not render as markup.
/// None when it may: no Content-Type, one that names no type, or a markup
/// type. A browser guesses the type only then; `text/plain` is checked for
/// binary data and never becomes HTML, with or without
/// `X-Content-Type-Options: nosniff` (WHATWG MIME Sniffing, section 7).
pub fn unrendered_media_type(resp: &[u8]) -> Option<String> {
    let p = util::parse_http(resp);
    let ct = p
        .headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))?;
    let essence =
        ct.1.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
    let (main, sub) = essence.split_once('/')?;
    let unknown = main.is_empty()
        || sub.is_empty()
        || matches!(
            essence.as_str(),
            "unknown/unknown" | "application/unknown" | "*/*"
        );
    // The parts of a multipart/x-mixed-replace answer have their own types.
    let markup = main == "multipart"
        || matches!(
            essence.as_str(),
            "text/html" | "application/xhtml+xml" | "text/xml" | "application/xml" | "text/xsl"
        )
        || essence.ends_with("+xml");
    (!unknown && !markup).then_some(essence)
}

/// What an issue about reflected or stored markup says when the response is
/// not rendered as markup ([`unrendered_media_type`]). Such an issue is
/// rated Information.
pub fn unrendered_note(resp: &[u8]) -> Option<String> {
    unrendered_media_type(resp).map(|mt| {
        format!(
            " However, the response states the content type {mt}, which browsers do not render as markup: the payload runs only where something else shows this response as HTML."
        )
    })
}

/// Collaborator slots the scanner wants for a request: `#<point>:ext`,
/// `ext1`.. for the external-interaction probes of every insertion point
/// (one per burp.Zbxl URL variant), plus `#<point>:xsd`
/// and `#<point>:xi` for the out-of-band half of XML injection (burp.Zp7s ->
/// Zsrh with Ze_f / Zbiw) on the points that check applies to. The UI mints
/// one Collaborator payload per slot and passes them back as `oob`.
pub fn oob_slots(shared: &Shared, req_raw: &[u8]) -> Vec<String> {
    // Nothing to mint for: the audit itself fails (`audit_can_run`).
    if !checks_registered() {
        return Vec::new();
    }
    let config = crate::scan_config::run_config(shared).lock().clone();
    let mut slots = slots_for(
        req_raw,
        ScanSpeed::from_u8(crate::scan_config::run_speed(shared)),
        &config,
    );
    if crate::scan_config::run_extra_checks(shared) {
        slots.extend((active_checks_registered().extra_slots)(req_raw, &config));
    }
    slots
}

/// [`ActiveChecks::slots_for`] of the registered checks.
pub fn slots_for(
    req_raw: &[u8],
    speed: ScanSpeed,
    config: &crate::scan_config::ScanConfig,
) -> Vec<String> {
    let points = audit_points(&String::from_utf8_lossy(req_raw), config);
    (active_checks_registered().slots_for)(&points, config, speed)
}

/// The Collaborator payload for insertion point `idx` and slot `kind`
/// (`ext`, `xsd`, `xi`). A legacy entry keyed by the parameter name serves
/// the `ext` slot of the first point with that name. Each entry is used once.
pub fn oob_slot<'a>(
    oob: &'a [(String, String, String)],
    idx: usize,
    name: &str,
    kind: &str,
    used: &mut Vec<usize>,
) -> Option<&'a (String, String, String)> {
    let slot = format!("#{idx}:{kind}");
    let pos = oob.iter().enumerate().position(|(i, (k, _, _))| {
        !used.contains(&i) && (*k == slot || (kind == "ext" && !k.starts_with('#') && k == name))
    })?;
    used.push(pos);
    oob.get(pos)
}

/// A header value for a header insertion point: the URL-encoded payload the
/// probes build, decoded, with control characters kept percent-encoded so a
/// decoded CR/LF can never split the request.
pub fn header_value(encoded: &str) -> String {
    util::url_decode(encoded)
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || c as u32 == 0x7f {
                format!("%{:02X}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A cookie value: the URL-encoded payload with the cookie delimiters
/// (`;` and `,`) encoded too, so the payload stays inside its own cookie.
pub fn cookie_value(encoded: &str) -> String {
    encoded.replace(';', "%3B").replace(',', "%2C")
}

/// The request with one cookie's value replaced; the other cookies and
/// headers are left byte-for-byte.
pub fn with_cookie(req: &str, name: &str, value: &str) -> String {
    let Some(head_end) = req.find("\r\n\r\n") else {
        return req.to_string();
    };
    let (head, rest) = req.split_at(head_end);
    let mut done = false;
    let lines: Vec<String> = head
        .split("\r\n")
        .enumerate()
        .map(|(i, line)| {
            if i == 0 || done {
                return line.to_string();
            }
            let Some((k, v)) = line.split_once(':') else {
                return line.to_string();
            };
            if !k.trim().eq_ignore_ascii_case("cookie") {
                return line.to_string();
            }
            let pairs: Vec<String> = v
                .split(';')
                .map(|p| {
                    let t = p.trim();
                    let n = t.split('=').next().unwrap_or("");
                    if !done && n == name {
                        done = true;
                        format!("{n}={value}")
                    } else {
                        t.to_string()
                    }
                })
                .filter(|p| !p.is_empty())
                .collect();
            format!("{k}: {}", pairs.join("; "))
        })
        .collect();
    format!("{}{rest}", lines.join("\r\n"))
}

pub fn with_body(req: &str, body: &str) -> String {
    let head = req.find("\r\n\r\n").map(|i| &req[..i + 4]).unwrap_or(req);
    let mut out = head.to_string();
    out.push_str(body);
    String::from_utf8_lossy(&webprobe_support::util::replace_or_add_header(
        out.as_bytes(),
        "Content-Length",
        &body.len().to_string(),
    ))
    .into_owned()
}

/// `path` with a new value for the parameter `name`, the one at
/// `occurrence` (from 0) when the query string repeats it.
pub fn replace_param(path: &str, name: &str, occurrence: usize, new_value: &str) -> String {
    match path.split_once('?') {
        Some((base, query)) => format!(
            "{base}?{}",
            replace_pair_value(query, name, occurrence, new_value)
        ),
        None => path.to_string(),
    }
}

/// [`replace_param`] on the `name=value&...` text itself (a query string or
/// a form body). Every other pair stays as it is written.
pub fn replace_pair_value(pairs: &str, name: &str, occurrence: usize, new_value: &str) -> String {
    let mut before = 0;
    let parts: Vec<String> = pairs
        .split('&')
        .map(|kv| {
            if kv.is_empty() || kv.split('=').next() != Some(name) {
                return kv.to_string();
            }
            before += 1;
            if before == occurrence + 1 {
                format!("{name}={new_value}")
            } else {
                kv.to_string()
            }
        })
        .collect();
    parts.join("&")
}

pub fn rebuild_with_path(req: &str, new_path: &str) -> String {
    // Keep the body byte-for-byte; only the request line changes.
    if let Some(i) = req.find("\r\n\r\n") {
        let (head, body) = req.split_at(i);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or_default();
        let mut it = first.split_whitespace();
        let method = it.next().unwrap_or("GET");
        let _ = it.next();
        let ver = it.next().unwrap_or("HTTP/1.1");
        let rest: Vec<&str> = lines.collect();
        let mut out = format!("{method} {new_path} {ver}\r\n");
        for l in rest {
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str(&body[2..]);
        return out;
    }
    let mut lines = req.lines();
    let first = lines.next().unwrap_or_default();
    let mut it = first.split_whitespace();
    let method = it.next().unwrap_or("GET");
    let _ = it.next();
    let ver = it.next().unwrap_or("HTTP/1.1");
    let mut out = String::new();
    out.push_str(&format!("{method} {new_path} {ver}\r\n"));
    for line in lines {
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !out.ends_with("\r\n\r\n") {
        out.push_str("\r\n");
    }
    out
}
