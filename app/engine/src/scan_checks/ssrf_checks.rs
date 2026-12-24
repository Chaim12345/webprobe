//! In-band server-side request forgery (WebProbe extra; Burp finds SSRF
//! out of band through Collaborator, as "Out-of-band resource load").
//!
//! For a parameter that carries a URL (or whose name says it does), the
//! value is replaced by a URL of the target itself: its own host name, then
//! loopback spellings that slip past filters which refuse only the literal
//! `127.0.0.1` and `localhost` (`0.0.0.0`, `127.1`, `[::1]`, `2130706433`).
//! The page pointed at is the target's `/robots.txt`, or else its home
//! page. When the original URL's path ends in a file extension (an image
//! fetcher that takes only `.png` URLs, say), a made-up path with that
//! extension is tried first, since many targets answer any path with a page
//! of their own. If a line of that page, which the original response did not carry,
//! comes back in the answer (also inside a JSON string), the server fetched
//! the URL and returned what it got. A last request with a host name that
//! does not exist makes sure of it: a page that shows the same line for that
//! one too shows it for any value it does not know, and fetched nothing.

use super::*;

pub const SSRF_IN_BAND_ISSUE: &str = "Server-side request forgery (in-band)";

/// The host spellings tried after the target's own name, in order.
const LOOPBACK: &[&str] = &[
    "0.0.0.0",
    "127.1",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "2130706433",
];

/// Parameter names that usually carry a URL.
const URL_NAMES: &[&str] = &[
    "url", "uri", "src", "source", "href", "link", "dest", "target", "feed", "fetch", "proxy",
    "image", "img", "avatar", "callback", "webhook", "site", "page", "file", "load", "preview",
];

/// Whether a point probably carries a URL: its value is one, or its name
/// says so.
pub fn url_like(name: &str, value: &str) -> bool {
    let v = util::url_decode(value).to_ascii_lowercase();
    if v.starts_with("http://") || v.starts_with("https://") || v.starts_with("//") {
        return true;
    }
    let n = name.to_ascii_lowercase();
    URL_NAMES.iter().any(|w| {
        n == *w || n.ends_with(&format!("_{w}")) || n.ends_with(w) && n.len() <= w.len() + 4
    })
}

/// A JSON- or HTML-escaped answer with the common escapes undone, so a
/// fetched page returned inside a JSON string can be matched.
pub fn unescaped(text: &str) -> String {
    text.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace("\\/", "/")
        .replace("\\u003c", "<")
        .replace("\\u003e", ">")
        .replace("\\u0026", "&")
        .replace("\\\"", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The marker line of a canary page: its longest line of at least 12
/// characters that `baseline` does not contain.
pub fn marker(page_body: &str, baseline: &str) -> Option<String> {
    page_body
        .lines()
        .map(str::trim)
        .filter(|l| l.len() >= 12 && l.len() <= 200 && !baseline.contains(*l))
        .max_by_key(|l| l.len())
        .map(str::to_string)
}

pub struct SsrfInBand;

impl PointCheck for SsrfInBand {
    fn id(&self) -> &'static str {
        "active.ssrf-in-band"
    }
    fn issue(&self) -> &'static str {
        SSRF_IN_BAND_ISSUE
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query | IpKind::Body | IpKind::Json(_) | IpKind::GraphqlArg { .. } => {
                ip.parent.is_none()
            }
            IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. } => false,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !cx.runs(self.issue()) || !url_like(&ip.name, &ip.value) {
            return;
        }
        let Some(baseline) = cx.baseline.resp.as_deref() else {
            return;
        };
        let baseline = unescaped(&String::from_utf8_lossy(baseline));
        let (scheme, _) = origin_of(cx);
        let authority = |host: &str| -> String { format!("{host}:{}", cx.port) };
        // The canary page and its marker line, fetched from the target.
        let get = |path: &str| -> Option<String> {
            let raw = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                authority(&cx.host)
            );
            let resp = cx.send(raw.as_bytes())?;
            status_of(&resp).starts_with('2').then(|| {
                let text = String::from_utf8_lossy(&resp).into_owned();
                text.split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default()
            })
        };
        let own = url_extension(&ip.value).map(|ext| {
            let name: String = (0..10)
                .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
                .collect();
            format!("/{name}.{ext}")
        });
        let Some((path, mark)) = own
            .iter()
            .map(String::as_str)
            .chain(["/robots.txt", "/"])
            .find_map(|p| Some((p.to_string(), marker(&get(p)?, &baseline)?)))
        else {
            return;
        };
        let rec = Recorder::default();
        let hosts = std::iter::once(cx.host.as_str()).chain(
            LOOPBACK
                .iter()
                .copied()
                .filter(|h| !h.eq_ignore_ascii_case(&cx.host)),
        );
        // Whether the answer to `url` as the value has the marker line; None
        // without an answer.
        let shows_mark = |key: &str, url: &str| -> Option<bool> {
            let payload = match &ip.kind {
                IpKind::Json(_) | IpKind::GraphqlArg { .. } => url.to_string(),
                _ => util::encode_url_param(url),
            };
            let req = inject_payload(&cx.req, ip, &payload);
            let resp = rec.send(cx, key, req.as_bytes())?;
            Some(unescaped(&String::from_utf8_lossy(&resp)).contains(&mark))
        };
        for host in hosts {
            if cx.stopped() {
                return;
            }
            let url = format!("{scheme}://{}{path}", authority(host));
            if shows_mark("ssrf", &url) == Some(true) {
                let nowhere = format!("{}.invalid", util::rnd_id(10));
                let control = format!("{scheme}://{}{path}", authority(&nowhere));
                // No answer is not the line: the server may still be
                // looking for the host.
                if shows_mark("control", &control) == Some(true) || cx.stopped() {
                    return;
                }
                let via = if host == cx.host {
                    String::new()
                } else {
                    format!(
                        " The target's own name was not needed: the loopback spelling <b>{host}</b> reached it."
                    )
                };
                let how = format!(
                    "The {} was set to <b>{url}</b>, a URL of the target itself, and the response carried the line <b>{}</b> from that page, which the original response did not. A URL on a host that does not exist did not bring that line. The server fetched the URL and returned what it got, so it can be made to send requests to internal hosts and services.{via}",
                    ip.describe_short(false),
                    html_escape(&mark),
                );
                cx.report(vec![
                    mk_point(SSRF_IN_BAND_ISSUE, "high", "Firm", &cx.entry, ip, how)
                        .with_evidence(evidence(["ssrf", "control"].map(|k| rec.last(k)))),
                ]);
                return;
            }
        }
    }
}

/// The file extension of a URL value's path (`png` for
/// `https://cdn.test/logo.png?v=2`), lower case, if it has a short one.
pub fn url_extension(value: &str) -> Option<String> {
    let v = util::url_decode(value);
    let rest = v
        .strip_prefix("https://")
        .or_else(|| v.strip_prefix("http://"))
        .or_else(|| v.strip_prefix("//"))?;
    let path = rest.split(['?', '#']).next()?;
    let last = path.split_once('/')?.1.rsplit('/').next()?;
    let (stem, ext) = last.rsplit_once('.')?;
    (!stem.is_empty()
        && (1..=5).contains(&ext.len())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then(|| ext.to_ascii_lowercase())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_points_are_recognised_by_value_or_name() {
        assert!(url_like(
            "item",
            "https%3A%2F%2Fcdn.example.test%2Flogo.png"
        ));
        assert!(url_like("src", "about.html"));
        assert!(url_like("image_url", "x"));
        assert!(!url_like("id", "7"));
        assert!(!url_like("q", "hello"));
    }

    #[test]
    fn the_extension_of_a_url_path_is_found() {
        assert_eq!(
            url_extension("https%3A%2F%2Fcdn.example.test%2Flogo.png").as_deref(),
            Some("png")
        );
        assert_eq!(
            url_extension("http://h.test/a/b.JPEG?x=1.html").as_deref(),
            Some("jpeg")
        );
        assert_eq!(url_extension("//h.test/img.gif#f").as_deref(), Some("gif"));
        assert_eq!(url_extension("https://h.test/"), None);
        assert_eq!(url_extension("https://h.test"), None);
        assert_eq!(url_extension("https://h.test/v1.2/"), None);
        assert_eq!(url_extension("https://h.test/.htaccess"), None);
        assert_eq!(url_extension("logo.png"), None);
    }

    #[test]
    fn the_marker_is_a_line_the_baseline_lacks_and_json_escapes_are_undone() {
        let page = "User-agent: *\nDisallow: /admin\n";
        assert_eq!(
            marker(page, "nothing here").as_deref(),
            Some("Disallow: /admin")
        );
        assert_eq!(
            marker(page, "Disallow: /admin and User-agent: *"),
            None,
            "every long line is in the baseline"
        );
        let json = r#"{"ok":true,"preview":"User-agent: *\nDisallow: \/admin\n"}"#;
        assert!(unescaped(json).contains("Disallow: /admin"));
    }
}
