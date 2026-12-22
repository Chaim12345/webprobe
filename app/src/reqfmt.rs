//! Request text as the tools edit it. Below `ui`, so tool modules can use
//! these without depending on the UI module.

use crate::util;

/// Characters "URL-encode as you type" replaces. Burp's documentation names
/// "& and ="; the set is Burp's own key-character list (the Intruder
/// payload-encoding default, Zg3x/Zr71).
pub const LIVE_ENCODE_CHARS: &str = " ./\\=<>?+&*;:\"{}|^`#";

/// Burp's "Update Content-Length" (the engine's `util::update_content_length`).
///
/// The length is that of the bytes that will be sent: a binary body shows
/// in the editor as lossy text, which is longer than the body (AR-09).
pub(crate) fn update_content_length(req: &str) -> String {
    let wire = util::update_content_length(&util::restore_binary_body(req.as_bytes()));
    let (Some(head), Some(body)) = (
        wire.windows(4).position(|w| w == b"\r\n\r\n"),
        req.find("\r\n\r\n"),
    ) else {
        return String::from_utf8_lossy(&wire).into_owned();
    };
    // The new head with the editor's own body text, so the remembered
    // bytes of that text are still found when the request is sent.
    format!("{}{}", String::from_utf8_lossy(&wire[..head]), &req[body..])
}

/// The request as Burp hands it to Repeater/Intruder: origin form, without
/// the hop-by-hop Proxy-Connection header the browser sent to the proxy.
pub(crate) fn request_for_tools(raw: &[u8]) -> String {
    let req = String::from_utf8_lossy(&util::origin_form(raw)).into_owned();
    let (head, body) = match req.find("\r\n\r\n") {
        Some(i) => (&req[..i], &req[i..]),
        None => (req.as_str(), ""),
    };
    let kept: Vec<&str> = head
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("proxy-connection:"))
        .collect();
    let text = format!("{}{}", kept.join("\r\n"), body);
    // The text cannot carry a non-UTF-8 body; keep the bytes aside so a send
    // can put them back (AR-09). They are remembered under the head the tool
    // will show (origin form, no Proxy-Connection), because that is the head
    // a later lookup compares with.
    if let (Some(text_body), Some(raw_body)) = (
        text.find("\r\n\r\n").map(|i| i + 4),
        raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4),
    ) {
        let shown = [&text.as_bytes()[..text_body], &raw[raw_body..]].concat();
        util::remember_binary_body(&shown);
    }
    text
}

/// URL-encode the key characters of typed text; None when nothing changes.
pub(crate) fn encode_typed(inserted: &str) -> Option<String> {
    if !inserted.chars().any(|ch| LIVE_ENCODE_CHARS.contains(ch)) {
        return None;
    }
    let mut out = String::with_capacity(inserted.len() * 3);
    for ch in inserted.chars() {
        if LIVE_ENCODE_CHARS.contains(ch) {
            out.push_str(&format!("%{:02x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// "URL-encode as you type": compare the text before and after an edit;
/// when the edit typed (inserted at most a few characters, not a paste)
/// key characters on one line, return the text with them encoded and the
/// cursor (char index) after the encoded run.
pub(crate) fn live_url_encode(before: &str, after: &str) -> Option<(String, usize)> {
    if after.len() <= before.len() {
        return None;
    }
    let prefix = before
        .bytes()
        .zip(after.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let mut prefix = prefix.min(before.len());
    while !after.is_char_boundary(prefix) || !before.is_char_boundary(prefix) {
        prefix -= 1;
    }
    let max_suffix = before.len() - prefix;
    let suffix = before
        .bytes()
        .rev()
        .zip(after.bytes().rev())
        .take(max_suffix)
        .take_while(|(a, b)| a == b)
        .count();
    let mut end = after.len() - suffix;
    while !after.is_char_boundary(end) {
        end += 1;
    }
    if before.len() - suffix != prefix && before.len() - suffix > prefix {
        return None; // a replacement, not a pure insertion
    }
    let inserted = &after[prefix..end];
    if inserted.is_empty() || inserted.chars().count() > 4 || inserted.contains(['\r', '\n']) {
        return None;
    }
    let enc = encode_typed(inserted)?;
    let text = format!("{}{enc}{}", &after[..prefix], &after[end..]);
    let cursor = after[..prefix].chars().count() + enc.chars().count();
    Some((text, cursor))
}

/// UAT-06: text pasted into an HTTP message editor. egui-winit turns CRLF
/// into LF before the paste reaches the widget; an editor holding a CRLF
/// message (or an empty one: HTTP/1 is CRLF) gets its line breaks back as
/// CRLF, an LF-only buffer keeps LF. Lone CRs stay as they are.
pub(crate) fn paste_line_breaks(buffer: &str, pasted: &str) -> String {
    let crlf = buffer.is_empty() || buffer.contains("\r\n");
    if !crlf {
        return pasted.replace("\r\n", "\n");
    }
    let mut out = String::with_capacity(pasted.len() + 16);
    let mut prev = '\0';
    for ch in pasted.chars() {
        if ch == '\n' && prev != '\r' {
            out.push('\r');
        }
        out.push(ch);
        prev = ch;
    }
    out
}

/// The request with its request line's version switched: HTTP/2 or
/// HTTP/1.1 (Burp's Inspector "Protocol" control).
#[cfg(test)]
pub(crate) fn with_protocol(req: &str, http2: bool) -> String {
    with_version(req, if http2 { "HTTP/2" } else { "HTTP/1.1" })
}

/// The request with its request line's version set to `version`
/// (`HTTP/1.1`, `HTTP/2`, or WebProbe's `HTTP/3`, #1318).
pub(crate) fn with_version(req: &str, version: &str) -> String {
    let (first, rest) = match req.find('\n') {
        Some(i) => (&req[..i], &req[i..]),
        None => (req, ""),
    };
    let cr = first.ends_with('\r');
    let words: Vec<&str> = first.trim_end_matches('\r').split_whitespace().collect();
    if words.len() < 2 {
        return req.to_string();
    }
    format!(
        "{} {} {version}{}{rest}",
        words[0],
        words[1],
        if cr { "\r" } else { "" }
    )
}

/// True when a request is written as HTTP/3 (#1318: WebProbe's HTTP/3 entry
/// in Repeater's protocol control).
pub(crate) fn is_http3(req: &str) -> bool {
    let first = req.lines().next().unwrap_or("");
    matches!(first.split_whitespace().nth(2), Some(v) if v.eq_ignore_ascii_case("HTTP/3"))
}

/// True when a request is written as HTTP/2 (its request line's version).
pub(crate) fn is_http2(req: &str) -> bool {
    let first = req.lines().next().unwrap_or("");
    matches!(first.split_whitespace().nth(2), Some(v) if v.eq_ignore_ascii_case("HTTP/2") || v.eq_ignore_ascii_case("HTTP/2.0"))
}

/// Links found in a response body (href/src/action attribute values and bare
/// absolute URLs), for "Copy links in response".
pub(crate) fn links_in_response(e: &crate::net::HistEntry) -> String {
    let Some(resp) = &e.resp_raw else {
        return String::new();
    };
    let rp = crate::util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]);
    let mut links = Vec::new();
    for attr in ["href", "src", "action"] {
        // Every index is into `rest` and `rest` only moves forward: the old
        // loop indexed the whole body with an offset found in `rest`, which
        // looped forever (or panicked inside a multi-byte character) from
        // the second link on.
        let needle = format!("{attr}=\"");
        let mut rest = body.as_ref();
        while let Some(at) = rest.find(&needle) {
            rest = &rest[at + needle.len()..];
            let Some(end) = rest.find('"') else { break };
            let link = &rest[..end];
            if (link.starts_with("http://") || link.starts_with("https://"))
                && !links.contains(&link)
            {
                links.push(link);
            }
            rest = &rest[end + 1..];
        }
    }
    links.join("\n")
}
