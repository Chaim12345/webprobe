//! Script links through Markdown (WebProbe extra, run only with "WebProbe
//! extra checks" on). An application that turns a value into HTML with a
//! Markdown converter escapes `<`, so no tag gets in, but `[text](address)`
//! becomes a link of the converter's own making. A `javascript:` address then
//! runs script when somebody follows the link. Converters that filter the
//! scheme have missed it when the colon is a character reference.

use super::*;

/// `{t}` is a random word, in the link's text and its address.
const PAYLOADS: &[&str] = &[
    "[{t}](javascript:{t})",
    "[{t}](javascript&#58;{t})",
    // No semicolon: the filter reads the reference as `58this`, a browser
    // as a colon.
    "[{t}](javascript&#58this;{t})",
];

/// `s` as a browser reads an attribute value, as far as a scheme goes: tabs
/// and newlines out, numeric character references with or without their
/// semicolon, and the names of a colon.
fn attribute(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        if c != '&' {
            out.push(c);
            continue;
        }
        if let Some(after) = rest.strip_prefix("colon;") {
            out.push(':');
            rest = after;
            continue;
        }
        let (digits, radix) = match rest.strip_prefix('#') {
            Some(n) => match n.strip_prefix(['x', 'X']) {
                Some(n) => (n, 16),
                None => (n, 10),
            },
            None => ("", 10),
        };
        let end = (digits.find(|c: char| !c.is_digit(radix))).unwrap_or(digits.len());
        let code = u32::from_str_radix(&digits[..end], radix).ok();
        match code.and_then(char::from_u32) {
            Some(c) => {
                out.push(c);
                let after = &digits[end..];
                rest = after.strip_prefix(';').unwrap_or(after);
            }
            None => out.push('&'),
        }
    }
    out.retain(|c| !matches!(c, '\t' | '\n' | '\r'));
    out
}

/// The address of the link in `html` whose text is `word`, when following it
/// runs script.
fn script_link(resp: &[u8], word: &str) -> Option<String> {
    let p = util::parse_http(resp);
    let kind = util::get_header(&p.headers, "Content-Type").unwrap_or_default();
    if !kind.is_empty() && !kind.to_ascii_lowercase().contains("html") {
        return None;
    }
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]);
    let text = format!(">{word}</a>");
    let mut from = 0;
    while let Some(at) = body[from..].find(&text).map(|i| from + i) {
        from = at + text.len();
        let tag = &body[body[..at].rfind('<')?..at];
        if !tag.to_ascii_lowercase().starts_with("<a ") {
            continue;
        }
        let Some((_, value)) = tag.split_once("href=") else {
            continue;
        };
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) => value[1..].split(q).next(),
            _ => value.split_ascii_whitespace().next(),
        }?;
        let address = attribute(value);
        let start = address.trim_start_matches(|c: char| c <= ' ');
        if (start.get(..11)).is_some_and(|s| s.eq_ignore_ascii_case("javascript:")) {
            return Some(value.to_string());
        }
    }
    None
}

/// The first payload that `send` gets back as a link that runs script.
fn find(send: impl Fn(&str) -> Option<Vec<u8>>) -> Option<(String, String)> {
    PAYLOADS.iter().find_map(|p| {
        let word = format!("zq{}", rnd_letters(8));
        let payload = p.replace("{t}", &word);
        let link = script_link(&send(&payload)?, &word)?;
        Some((payload, link))
    })
}

fn takes_text(ip: &InsertionPoint) -> bool {
    matches!(
        ip.kind,
        IpKind::Query | IpKind::Body | IpKind::Json(_) | IpKind::Multipart { filename: None, .. }
    )
}

fn detail(ip: &InsertionPoint, payload: &str, link: &str, came_back: &str) -> String {
    let e = util::html_encode;
    format!(
        "The value of the {} is turned into HTML as Markdown. The payload <b>{}</b> {came_back} as a link to <b>{}</b>, which a browser reads as a <b>javascript:</b> address. Whoever follows such a link runs the script in it, in the application's own origin. The payload's script does nothing.",
        ip.describe_short(false),
        e(payload),
        e(link),
    )
}

pub struct MarkdownLinkReflected;

impl PointCheck for MarkdownLinkReflected {
    fn id(&self) -> &'static str {
        "active.markdown-link-xss"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (reflected)"
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        takes_text(ip)
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        let rec = Recorder::default();
        let hit = find(|payload| {
            let raw = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, raw.as_bytes())
        });
        if let Some((payload, link)) = hit {
            let text = detail(ip, &payload, &link, "came back");
            let issue = mk_point(self.issue(), "high", "Firm", &cx.entry, ip, text);
            cx.report(vec![issue.with_evidence(evidence([rec.last(&payload)]))]);
        }
        cx.progress();
    }
}

pub struct MarkdownLinkStored;

impl StoredCheck for MarkdownLinkStored {
    fn id(&self) -> &'static str {
        "active.markdown-link-xss-stored"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (stored)"
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        takes_text(ip)
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &PairCtx) {
        if cx.stopped()
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !cx.retrieval_is_safe()
        {
            return;
        }
        let (pair, ip) = (&cx.pair, &cx.pair.point);
        let log: std::cell::RefCell<Vec<ScanEvidence>> = Default::default();
        let record = |exchange: Option<(String, Option<Vec<u8>>)>| {
            let (req, resp) = exchange?;
            (log.borrow_mut()).push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            resp
        };
        let hit = find(|payload| {
            if cx.stopped() {
                return None;
            }
            let injected = inject_payload(&pair.item.req, ip, payload);
            record(cx.send_following(&pair.item, &injected).into_iter().next())?;
            if cx.stopped() {
                return None;
            }
            record(
                (cx.send_following(&pair.retrieval, &pair.retrieval.req)
                    .into_iter())
                .last(),
            )
        });
        if let Some((payload, link)) = hit {
            let came_back = format!(
                "was stored and came back in the answer to a later request for {}",
                util::html_encode(&pair.retrieval.url())
            );
            let text = detail(ip, &payload, &link, &came_back);
            let issue = mk_point(self.issue(), "high", "Firm", &pair.item.entry, ip, text);
            let shown = log.borrow().iter().rev().take(2).rev().cloned().collect();
            cx.report(vec![issue.with_evidence(shown)]);
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(html: &str) -> Option<String> {
        script_link(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}").as_bytes(),
            "zqword",
        )
    }

    #[test]
    fn a_link_counts_when_a_browser_runs_it() {
        for address in [
            "javascript:zqword",
            " JavaScript&#58;zqword",
            // As marked 0.3.5, which NodeGoat uses, writes the third payload.
            "javascript&#58this;zqword",
            "java&#x9;script&colon;zqword",
        ] {
            let html = format!("<p><a href=\"{address}\">zqword</a></p>");
            assert!(link(&html).is_some(), "{address}");
        }
    }

    #[test]
    fn other_links_and_plain_text_do_not() {
        for html in [
            "<p>[zqword](javascript:zqword)</p>",
            "<a href=\"\">zqword</a>",
            "<a href=\"/javascript:zqword\">zqword</a>",
            "<a href=\"javascript&amp;#58;zqword\">zqword</a>",
            "<a href=\"javascript:open()\"><b>zqword</b></a> <b>zqword</b>",
            "zqword</a>",
        ] {
            assert_eq!(link(html), None, "{html}");
        }
    }

    #[test]
    fn a_later_payload_is_used_when_a_filter_stops_the_first() {
        let page = |href: &str, t: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"{href}\">{t}</a>")
                .into_bytes()
        };
        let hit = find(|payload| {
            let (t, href) = payload[1..].split_once("](").unwrap();
            let href = href.trim_end_matches(')');
            let caught = href.contains("javascript:") || href.contains("&#58;");
            Some(page(if caught { "" } else { href }, t))
        });
        assert!(hit.unwrap().0.contains("&#58this;"));
    }
}
