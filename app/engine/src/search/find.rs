//! What the Locator finds in a response besides plain text: comments, scripts
//! and references to an address.

use super::address::Address;
use webprobe_support::util;

/// A finding is kept up to this many characters: enough to read a comment,
/// not a whole script bundle for each row.
const KEPT: usize = 1_000;

/// `text` as a result keeps it.
pub(super) fn kept(text: &str) -> String {
    match text.char_indices().nth(KEPT) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text.to_string(),
    }
}

/// Whether [`kept`] left some of a finding out.
pub(super) fn is_cut(excerpt: &str) -> bool {
    excerpt.char_indices().nth(KEPT).is_some()
}

/// Tells a finding from another one that begins alike.
pub(super) fn mark(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish().max(1)
}

/// Decoded response: (lower-case content type, body text).
pub(super) fn response_text(resp: &[u8]) -> (String, String) {
    let norm = webprobe_codec::codec::normalize_response(resp);
    let parts = webprobe_support::util::parse_http(&norm);
    let ct = webprobe_support::util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let body = &norm[parts.head_len.min(norm.len())..];
    (ct, String::from_utf8_lossy(body).into_owned())
}

fn is_script(ct: &str, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    ct.contains("javascript")
        || ct.contains("ecmascript")
        || p.ends_with(".js")
        || p.ends_with(".mjs")
}

fn is_html(ct: &str, body: &str) -> bool {
    ct.contains("html")
        || ct.contains("xml")
        || (ct.is_empty() && body.trim_start().starts_with('<'))
}

/// `//` and `/* */` comments in JavaScript source. String and template
/// literals are skipped, so `"http://x"` is not a comment.
pub(super) fn js_comments(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' {
                        i += 1;
                    } else if q != b'`' && b[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map(|n| i + n).unwrap_or(b.len());
                let c = src[i..end].trim_end();
                if c.len() > 2 {
                    out.push(c.to_string());
                }
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..]
                    .find("*/")
                    .map(|n| i + 2 + n + 2)
                    .unwrap_or(b.len());
                out.push(src[i..end].to_string());
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

/// Inline `<script>` bodies and `src` references of an HTML document:
/// (src attribute if any, inline text).
fn script_blocks(html: &str) -> Vec<(Option<String>, String)> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(at) = lower[pos..].find("<script") {
        let start = pos + at;
        let Some(gt) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + gt + 1];
        let body_start = start + gt + 1;
        let body_end = lower[body_start..]
            .find("</script")
            .map(|n| body_start + n)
            .unwrap_or(html.len());
        let src = attr_value(tag, "src");
        out.push((src, html[body_start..body_end].to_string()));
        pos = body_end.max(body_start);
        if pos >= html.len() {
            break;
        }
    }
    out
}

/// Value of attribute `name` in a start tag (quoted or bare).
fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find(name) {
        let i = from + at;
        from = i + name.len();
        let before_ok = i > 0 && lower.as_bytes()[i - 1].is_ascii_whitespace();
        let rest = lower[from..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let vstart = tag.len() - rest.len() + 1;
        let v = tag[vstart..].trim_start();
        return Some(match v.chars().next() {
            Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or("").to_string(),
            _ => v
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or("")
                .to_string(),
        });
    }
    None
}

/// Find comments: HTML `<!-- -->` comments and the comments inside inline
/// scripts of HTML responses, and `//` / `/* */` comments of script responses.
pub(super) fn find_comments(ct: &str, path: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if is_script(ct, path) {
        return js_comments(body);
    }
    if !is_html(ct, body) {
        return out;
    }
    let mut pos = 0;
    while let Some(at) = body[pos..].find("<!--") {
        let start = pos + at;
        let end = body[start + 4..]
            .find("-->")
            .map(|n| start + 4 + n + 3)
            .unwrap_or(body.len());
        out.push(body[start..end].to_string());
        pos = end;
    }
    for (src, inline) in script_blocks(body) {
        if src.is_none() {
            out.extend(js_comments(&inline));
        }
    }
    out
}

/// Find scripts: `<script src>` references and non-empty inline script
/// blocks of HTML responses; a script response is itself one script.
pub(super) fn find_scripts(ct: &str, path: &str, body: &str) -> Vec<String> {
    if is_script(ct, path) {
        return if body.trim().is_empty() {
            Vec::new()
        } else {
            vec![body.trim().to_string()]
        };
    }
    if !is_html(ct, body) {
        return Vec::new();
    }
    script_blocks(body)
        .into_iter()
        .filter_map(|(src, inline)| match src {
            Some(s) => Some(format!("<script src=\"{s}\">")),
            None if !inline.trim().is_empty() => Some(inline.trim().to_string()),
            None => None,
        })
        .collect()
}

/// Whether `text` has `url` as a whole, or something below it: `/admin` is
/// not named by `/admin2` or `/admin.css`, but it is by `/admin/x` and at
/// the end of a sentence.
fn names_url(text: &str, url: &str) -> bool {
    text.match_indices(url).any(|(at, _)| {
        let mut after = text[at + url.len()..].chars();
        let goes_on = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '~' | '%');
        url.ends_with('/')
            || match after.next() {
                Some('.') => !after.next().is_some_and(goes_on),
                Some(c) => !goes_on(c),
                None => true,
            }
    })
}

/// What in the response `resp` to `path` of `origin` refers to `target`: its
/// whole address, a link that leads to it or below it, or (on the same
/// origin) its path in a quoted attribute or string.
pub(super) fn reference_in(
    target: &Address,
    (https, host, port): (bool, &str, u16),
    path: &str,
    resp: &[u8],
) -> Option<String> {
    let (_, body) = response_text(resp);
    for whole in target.written() {
        if names_url(&body, &whole) {
            return Some(whole);
        }
    }
    if !target.is_origin(https, host, port) {
        return None;
    }
    // Same-origin pages: their links resolved the way the crawler resolves
    // them, so relative links (href="admin/") count, and any link under the
    // address is a reference to it.
    let bare = target.path.split('?').next().unwrap_or_default();
    let origin = super::origin_of(https, host, port);
    let link = crate::crawl::crawl_links(&origin, path, resp)
        .into_iter()
        .find(|link| util::path_in_branch(link, bare));
    link.or_else(|| {
        (bare.len() > 1)
            .then(|| ['"', '\''].map(|q| format!("{q}{bare}")))?
            .into_iter()
            .find(|needle| names_url(&body, needle))
            .map(|needle| needle[1..].to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_comments_skip_strings_and_urls() {
        let src = "var u = \"http://x/y\"; // real comment\nlet t = `a // not ${b}`; /* block\n two */ x = '/*no*/';";
        assert_eq!(
            js_comments(src),
            vec![
                "// real comment".to_string(),
                "/* block\n two */".to_string()
            ]
        );
    }

    #[test]
    fn comments_in_html_and_inline_scripts() {
        let html = "<html><!-- TODO: remove admin link --><script>// debug only\nvar a=1;</script><script src=\"/x.js\">// ignored</script></html>";
        let c = find_comments("text/html", "/", html);
        assert_eq!(
            c,
            vec![
                "<!-- TODO: remove admin link -->".to_string(),
                "// debug only".to_string()
            ]
        );
        // Script responses are scanned as JavaScript; other types are skipped.
        assert_eq!(
            find_comments("application/javascript", "/a.js", "x=1;/*k*/"),
            vec!["/*k*/".to_string()]
        );
        assert!(find_comments("image/png", "/a.png", "<!-- no -->").is_empty());
    }

    #[test]
    fn scripts_lists_src_and_inline_blocks() {
        let html = "<SCRIPT type=text/javascript SRC='/main.js'></SCRIPT><script>\n alert(1)\n</script><script> </script>";
        assert_eq!(
            find_scripts("text/html", "/", html),
            vec![
                "<script src=\"/main.js\">".to_string(),
                "alert(1)".to_string()
            ]
        );
        assert_eq!(find_scripts("", "/app.js", "f()"), vec!["f()".to_string()]);
    }

    #[test]
    fn response_text_decodes_chunked_and_gzip() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<!-- zipped -->").unwrap();
        let body = gz.finish().unwrap();
        let mut raw = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend(body);
        let (ct, text) = response_text(&raw);
        assert_eq!(ct, "text/html");
        assert_eq!(text, "<!-- zipped -->");
    }
}
