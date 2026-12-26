//! Where a value that was sent comes back in a response, encoded or not
//! (#2101): the forms a value is echoed in, which the scanner strips from a
//! response before it compares two of them, and the search behind Repeater's
//! "Reflections" button.

use crate::scan::insertion::{InsertionPoint, IpKind, audit_points};
use crate::scan_config::ScanConfig;
use webprobe_support::util;

/// `%2F` as `%2f`: servers echo either case.
fn lowercase_escapes(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut hex = 0;
    for c in encoded.chars() {
        if hex > 0 {
            out.push(c.to_ascii_lowercase());
            hex -= 1;
        } else {
            out.push(c);
            if c == '%' {
                hex = 2;
            }
        }
    }
    out
}

/// The forms a page echoes `payload` in, the longest first, so that a form is
/// not broken up by a shorter one inside it.
pub fn echoed_forms(payload: &str) -> Vec<String> {
    // The payload as text, HTML-encoded, and in the URL-encoded forms it
    // travels in (a page that prints the request URL echoes those): an
    // echo is not the application evaluating the condition.
    let mut forms = vec![
        payload.to_string(),
        util::html_encode(payload),
        crate::scan::encode_query_payload(payload),
        crate::scan::encode_form_payload(payload),
        util::encode_url_param(payload),
        payload.replace(' ', "+"),
        // Everything but unreserved characters, as a strict encoder writes it.
        payload
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect(),
    ];
    forms.extend(
        forms
            .clone()
            .iter()
            .filter(|f| f.contains('%'))
            .map(|f| lowercase_escapes(f)),
    );
    // With the quotes gone: a shell, or a filter, that drops them.
    forms.push(payload.replace(['\'', '"'], ""));
    // Inside a JSON string: quotes and backslashes escaped.
    if let Ok(json) = serde_json::to_string(payload) {
        forms.push(json[1..json.len() - 1].to_string());
    }
    // HTML escapers differ on quotes: &#39; / &#x27; / &apos; and
    // &quot; / &#34; / &#x22;.
    let html = util::html_encode(payload);
    for apos in ["&#39;", "&#x27;", "&apos;"] {
        for quot in ["&quot;", "&#34;", "&#x22;"] {
            forms.push(html.replace("&#39;", apos).replace("&quot;", quot));
        }
    }
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    forms.dedup();
    forms
}

/// [`echoed_forms`] and the ones only a reader wants to see: they would
/// change what the scanner compares.
fn shown_forms(value: &str) -> Vec<String> {
    let mut forms = echoed_forms(value);
    // HTML with the quotes, or everything beyond ASCII, left as they are.
    let html = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    forms.push(html.replace('"', "&quot;"));
    forms.push(html.replace('"', "&quot;").replace('\'', "&#039;"));
    forms.push(html);
    if let Ok(json) = serde_json::to_string(value) {
        let json = &json[1..json.len() - 1];
        forms.push(json.replace('/', "\\/"));
        // As Go, .NET and Rails write markup in JSON, in either case.
        let upper = (json.replace('&', "\\u0026"))
            .replace('<', "\\u003C")
            .replace('>', "\\u003E");
        forms.push(
            upper
                .replace("\\u003C", "\\u003c")
                .replace("\\u003E", "\\u003e"),
        );
        forms.push(upper);
    }
    forms.retain(|f| !f.is_empty());
    forms
}

/// A parameter's value shorter than this is not looked for: it is all over
/// any page. Selected text is, whatever its length.
pub const MIN_VALUE_CHARS: usize = 3;

/// Matches of one form of one value that are counted.
pub const MAX_MATCHES: usize = 10_000;

/// Parameters of one request that are looked for.
const MAX_PARAMETERS: usize = 500;

/// Something that was sent and is looked for in the response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// "id (URL)"
    pub label: String,
    forms: Vec<String>,
}

impl Probe {
    /// `values` are one value in the ways it was written.
    fn new(label: String, values: &[&str]) -> Probe {
        let mut forms: Vec<String> = values.iter().flat_map(|v| shown_forms(v)).collect();
        // The text that is searched has its line ends as `\n`.
        for form in &mut forms {
            if form.contains('\r') {
                *form = form.replace("\r\n", "\n");
            }
        }
        forms.sort_unstable();
        forms.dedup();
        Probe { label, forms }
    }

    /// Where the value is in `text`, whose line ends are `\n`: byte ranges in
    /// their order, none over another. Up to [`MAX_MATCHES`] of each form.
    /// `stop` is asked between the forms.
    pub fn find(&self, text: &str, stop: &dyn Fn() -> bool) -> Vec<(usize, usize)> {
        let mut all = Vec::new();
        for form in &self.forms {
            if stop() {
                return Vec::new();
            }
            let mut from = 0;
            for _ in 0..MAX_MATCHES {
                let Some(at) = util::find_sub(&text.as_bytes()[from..], form.as_bytes()) else {
                    break;
                };
                all.push((from + at, from + at + form.len()));
                from += at + form.len();
            }
        }
        // The longest of those that start together.
        all.sort_unstable_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
        let mut end = 0;
        all.retain(|&(s, e)| {
            let free = s >= end;
            if free {
                end = e;
            }
            free
        });
        all
    }
}

/// What is looked for in the response to a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probes {
    pub probes: Vec<Probe>,
    /// The parameters whose value is too short, by their labels.
    pub too_short: Vec<String>,
}

/// The place of a parameter, or `None` for a point that is not one (a
/// header, a part of the path, the whole body).
fn place(point: &InsertionPoint) -> Option<&'static str> {
    if point.parent.is_some() {
        return None;
    }
    Some(match point.kind {
        IpKind::Query => "URL",
        IpKind::Body => "body",
        IpKind::Cookie => "cookie",
        IpKind::Json(_) => "JSON",
        IpKind::Multipart { .. } => "multipart",
        IpKind::MultipartFilename { .. } => "file name",
        IpKind::XmlParam { .. } => "XML",
        IpKind::XmlAttr { .. } => "XML attribute",
        _ => return None,
    })
}

/// A value as a server reads it from a query or a form, where `+` is a space.
fn form_decode(raw: &str) -> String {
    util::url_decode(&raw.replace('+', " "))
}

/// The parameters of `request`: their place and what they are.
fn all_parameters(request: &str) -> impl Iterator<Item = (&'static str, InsertionPoint)> {
    let config = ScanConfig {
        max_points: MAX_PARAMETERS,
        // A scan leaves some parameters out; a reader wants to see them.
        skip_all: Some(Vec::new()),
        ..ScanConfig::default()
    };
    (audit_points(request, &config).into_iter()).filter_map(|p| Some((place(&p)?, p)))
}

/// The parameters of `request` that have a value, with their labels.
fn parameters(request: &str) -> Vec<(String, InsertionPoint)> {
    all_parameters(request)
        .filter(|(_, p)| !p.value.is_empty())
        .map(|(place, p)| (format!("{} ({place})", p.name), p))
        .collect()
}

/// The name, place ("URL", "body", "cookie", ...) and decoded value of each
/// parameter of `request`, up to [`MAX_PARAMETERS`].
pub fn request_parameters(request: &str) -> Vec<(String, &'static str, String)> {
    all_parameters(request)
        .map(|(place, p)| (p.name.clone(), place, p.decoded_value()))
        .collect()
}

/// What to look for: the values of the parameters of `request`, as `wire` has
/// them when that is what a macro, a tag or a rule made of it, and the text
/// `selected` in the request.
pub fn probes(request: &str, wire: Option<&str>, selected: Option<&str>) -> Probes {
    let crlf = |text: &str| text.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut out = Probes::default();
    if let Some(selected) = selected.filter(|s| !s.is_empty()) {
        let decoded = util::url_decode(selected);
        let spaced = form_decode(selected);
        let probe = Probe::new("Selected text".into(), &[selected, &decoded, &spaced]);
        out.probes.push(probe);
    }
    let mut sent = wire.map(|w| parameters(&crlf(w))).unwrap_or_default();
    for (label, mut point) in parameters(&crlf(request)) {
        // The nth of a name is the nth on the wire.
        if let Some(at) = sent.iter().position(|(l, _)| *l == label) {
            point = sent.remove(at).1;
        }
        let decoded = point.decoded_value();
        if decoded.chars().count() < MIN_VALUE_CHARS {
            out.too_short.push(label);
        } else {
            let raw = point.raw_value();
            let spaced = match point.kind {
                IpKind::Query | IpKind::Body => form_decode(raw),
                _ => decoded.clone(),
            };
            let probe = Probe::new(label, &[&decoded, raw, &spaced]);
            out.probes.push(probe);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found<'a>(probe: &Probe, text: &'a str) -> Vec<&'a str> {
        let ranges = probe.find(text, &|| false);
        ranges.into_iter().map(|(a, b)| &text[a..b]).collect()
    }

    fn labels(probes: &Probes) -> Vec<&str> {
        probes.probes.iter().map(|p| p.label.as_str()).collect()
    }

    #[test]
    fn a_value_is_found_plain_and_encoded() {
        let request = "GET /s?q=%3Cb%3E%22x+y%22%2F HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let all = probes(request, None, None);
        assert_eq!(labels(&all), ["q (URL)"]);
        for echo in [
            "<b>\"x y\"/",
            "&lt;b&gt;&quot;x y&quot;/",
            "&lt;b&gt;\"x y\"/",
            "%3Cb%3E%22x+y%22%2F",
            "%3cb%3e%22x%20y%22%2f",
            r#"<b>\"x y\"\/"#,
            r#"\u003cb\u003e\"x y\"/"#,
            r#"\u003Cb\u003E\"x y\"/"#,
        ] {
            let page = format!("1 {echo} 2 {echo}");
            assert_eq!(found(&all.probes[0], &page), [echo, echo]);
        }
        assert!(found(&all.probes[0], "<b>x</b>").is_empty());
        assert!(all.probes[0].find("<b>\"x y\"/", &|| true).is_empty());
    }

    #[test]
    fn matches_do_not_overlap_and_the_longest_wins() {
        let probe = Probe::new(String::new(), &["a&b", "a&amp;b"]);
        assert_eq!(found(&probe, "a&b a&amp;b"), ["a&b", "a&amp;b"]);
        let probe = Probe::new(String::new(), &["aa"]);
        assert_eq!(found(&probe, "aaaaa"), ["aa", "aa"]);
        let many = "ab".repeat(MAX_MATCHES + 5);
        let probe = Probe::new(String::new(), &["ab"]);
        assert_eq!(found(&probe, &many).len(), MAX_MATCHES);
    }

    #[test]
    fn every_kind_of_parameter_is_looked_for_and_nothing_else() {
        let json = concat!(
            "POST /p/folder?page=intro&n=7&empty= HTTP/1.1\r\nHost: a.test\r\n",
            "User-Agent: browser\r\nCookie: sid=s3ssion; k=v\r\n",
            "Content-Type: application/json\r\n\r\n{\"user\":{\"name\":\"alice\"}}"
        );
        let all = probes(json, None, None);
        let names = labels(&all);
        assert!(names.contains(&"page (URL)") && names.contains(&"sid (cookie)"));
        assert!(names.iter().any(|n| n.ends_with("(JSON)")), "{names:?}");
        assert_eq!(names.len(), 3, "{names:?}");
        assert_eq!(all.too_short, ["n (URL)", "k (cookie)"]);
        // More of them than a scan attacks.
        let query: Vec<String> = (0..60).map(|i| format!("p{i}=value{i}")).collect();
        let request = format!("GET /?{} HTTP/1.1\nHost: a.test\n\n", query.join("&"));
        assert_eq!(probes(&request, None, None).probes.len(), 60);
        assert_eq!(probes("", None, None), Probes::default());
    }

    #[test]
    fn the_wire_has_the_values_and_the_selection_comes_first() {
        let at = |a: &str, b: &str| format!("GET /?id={a}&id={b} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let all = probes(
            &at("{{tag}}", "second"),
            Some(&at("made-of-it", "2nd")),
            Some("%26"),
        );
        assert_eq!(labels(&all), ["Selected text", "id (URL)", "id (URL)"]);
        assert_eq!(
            found(&all.probes[0], "x %26 &amp; &"),
            ["%26", "&amp;", "&"]
        );
        assert_eq!(found(&all.probes[1], "made-of-it {{tag}}"), ["made-of-it"]);
        assert_eq!(found(&all.probes[2], "2nd second"), ["2nd"]);
        // A redirect's own request does not have them: the values as typed.
        let next = "GET /next HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let all = probes(&at("first", "second"), Some(next), None);
        assert_eq!(found(&all.probes[0], "first"), ["first"]);
    }
}
