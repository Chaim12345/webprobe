//! Target analyzer (Burp's Engagement tools > Analyze target): which URLs of a
//! host or branch are dynamic and which are static, and what parameters they
//! take. It reads captured requests only; nothing is sent.
//!
//! As in Burp a URL is dynamic when a request to it carried a parameter in the
//! query string or the body. A cookie is sent to every URL of a site, so it is
//! listed but neither counted as a parameter nor makes a URL dynamic. A
//! picture, script, style sheet, font, sound or video without parameters is
//! counted apart instead of being listed as a static URL.
//!
//! The window, the saved report and the `target_analyze` tool all work from
//! [`analyze`], so they cannot disagree.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use webprobe_support::util::html_encode;

use crate::net::{HistEntry, Listed, history_host};
use crate::scan::insertion::{IpKind, request_parameters};

/// Where a parameter sits, as Burp counts them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ParamKind {
    Url,
    Body,
    Cookie,
    Json,
    Xml,
    Multipart,
}

impl ParamKind {
    pub fn label(self) -> &'static str {
        match self {
            ParamKind::Url => "URL",
            ParamKind::Body => "body",
            ParamKind::Cookie => "cookie",
            ParamKind::Json => "JSON",
            ParamKind::Xml => "XML",
            ParamKind::Multipart => "multipart",
        }
    }

    fn of(kind: &IpKind) -> Option<Self> {
        match kind {
            IpKind::Query => Some(ParamKind::Url),
            IpKind::Body => Some(ParamKind::Body),
            IpKind::Cookie => Some(ParamKind::Cookie),
            IpKind::Json(_) => Some(ParamKind::Json),
            IpKind::XmlParam { .. } | IpKind::XmlAttr { .. } => Some(ParamKind::Xml),
            IpKind::Multipart { .. } => Some(ParamKind::Multipart),
            _ => None,
        }
    }
}

/// A parameter (or cookie) a URL took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taken {
    pub name: String,
    pub kind: ParamKind,
    /// A value it was sent with: the first that is not empty, cut to
    /// [`VALUE_CHARS`].
    pub value: String,
    /// The `id` of the item with that value.
    pub item: u64,
}

/// One URL (without query and fragment) and what the requests to it carried,
/// each name and place once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlRow {
    pub url: String,
    pub taken: Vec<Taken>,
    /// The `id` of the first item of the URL.
    pub item: u64,
}

impl UrlRow {
    /// What it took, without the cookies.
    pub fn parameters(&self) -> impl Iterator<Item = &Taken> {
        self.taken.iter().filter(|t| t.kind != ParamKind::Cookie)
    }
}

/// One parameter (or cookie) name in one place, and the number of URLs that
/// took it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamRow {
    pub name: String,
    pub kind: ParamKind,
    pub urls: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetAnalysis {
    /// URLs some request to which carried a parameter.
    pub dynamic_urls: Vec<UrlRow>,
    /// URLs no request to which carried one.
    pub static_urls: Vec<UrlRow>,
    pub parameters: Vec<ParamRow>,
    /// URLs of pictures, scripts and the like that took no parameter; they
    /// are in neither list.
    pub assets: usize,
}

impl TargetAnalysis {
    /// Parameters over all URLs: one taken by two URLs counts twice.
    pub fn parameter_count(&self) -> usize {
        let of = |u: &UrlRow| u.parameters().count();
        self.dynamic_urls.iter().map(of).sum()
    }

    fn unique_names(&self, cookies: bool) -> usize {
        self.parameters
            .iter()
            .filter(|p| (p.kind == ParamKind::Cookie) == cookies)
            .map(|p| p.name.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// The Summary tab's rows, also the report's.
    pub fn summary(&self) -> [(&'static str, usize); 6] {
        [
            ("Dynamic URLs", self.dynamic_urls.len()),
            ("Static URLs", self.static_urls.len()),
            ("Parameters", self.parameter_count()),
            ("Unique parameter names", self.unique_names(false)),
            ("Unique cookie names", self.unique_names(true)),
            (
                "Images, scripts, styles, fonts and media without parameters (not listed)",
                self.assets,
            ),
        ]
    }

    /// The URLs that took `param`, each with what it was sent.
    pub fn takers(&self, param: &ParamRow) -> Vec<(&UrlRow, &Taken)> {
        let is_it = |t: &&Taken| t.kind == param.kind && t.name == param.name;
        self.dynamic_urls
            .iter()
            .chain(&self.static_urls)
            .filter_map(|u| Some((u, u.taken.iter().find(is_it)?)))
            .collect()
    }
}

/// How much of a value is kept.
pub const VALUE_CHARS: usize = 300;

/// Whether `e` brought a picture, script, style sheet, font, sound or video:
/// by its response's type or, without one, by the extension of its path.
fn is_asset(e: &HistEntry, path: &str) -> bool {
    match e.mime_code() {
        0 => {
            let file = path.rsplit('/').next().unwrap_or("");
            let extension = file.rsplit_once('.').map_or("", |(_, x)| x);
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "css"
                    | "js"
                    | "mjs"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "gif"
                    | "ico"
                    | "svg"
                    | "webp"
                    | "avif"
                    | "bmp"
                    | "woff"
                    | "woff2"
                    | "ttf"
                    | "otf"
                    | "eot"
                    | "mp3"
                    | "mp4"
                    | "webm"
            )
        }
        code => matches!(
            code,
            // CSS, script, the pictures, sound, video, flash, fonts.
            258 | 259 | 512..=518 | 768 | 769 | 1026 | 1536 | 1537
        ),
    }
}

/// Whether `e` belongs to the target: `host` is a host name or a site map
/// origin (`http://h.test:8080`), `path` a site map branch ("" or "/" for the
/// whole host). A folder holds what is under it; an item holds its query
/// variants and sub-paths, not a sibling that shares its first letters.
pub fn selects(e: &(impl Listed + ?Sized), host: &str, path: &str) -> bool {
    let host = host.trim_end_matches('/');
    let same_host = if host.contains("://") {
        history_host(e).eq_ignore_ascii_case(host)
    } else {
        e.host().eq_ignore_ascii_case(host)
    };
    same_host
        && (path.is_empty()
            || e.path().strip_prefix(path).is_some_and(|rest| {
                path.ends_with('/') || rest.is_empty() || rest.starts_with(['?', '/', '#'])
            }))
}

/// Analyze the requests of `entries`, as far as it got when `stop` is set.
pub fn analyze<E: Borrow<HistEntry>>(
    entries: impl IntoIterator<Item = E>,
    stop: &AtomicBool,
) -> TargetAnalysis {
    struct Seen {
        taken: BTreeMap<(String, ParamKind), (String, u64)>,
        item: u64,
        asset: bool,
    }
    let mut urls: BTreeMap<String, Seen> = BTreeMap::new();
    for e in entries {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let e: &HistEntry = e.borrow();
        let path = e.path.split(['?', '#']).next().unwrap_or("");
        let asset = is_asset(e, path);
        let seen = urls
            .entry(format!("{}{path}", history_host(e)))
            .or_insert_with(|| Seen {
                taken: BTreeMap::new(),
                item: e.id,
                asset,
            });
        seen.asset &= asset;
        for (kind, name, value) in request_parameters(&e.req_raw) {
            if let Some(kind) = ParamKind::of(&kind) {
                let kept = seen.taken.entry((name, kind)).or_insert_with(|| {
                    // Its first request is the one to show, until one with
                    // a value comes.
                    (String::new(), e.id)
                });
                if kept.0.is_empty() && !value.is_empty() {
                    *kept = (value.chars().take(VALUE_CHARS).collect(), e.id);
                }
            }
        }
    }
    let mut out = TargetAnalysis::default();
    let mut names: BTreeMap<(String, ParamKind), usize> = BTreeMap::new();
    for (url, seen) in urls {
        let taken = seen.taken.into_iter();
        let row = UrlRow {
            url,
            taken: taken
                .map(|((name, kind), (value, item))| Taken {
                    name,
                    kind,
                    value,
                    item,
                })
                .collect(),
            item: seen.item,
        };
        let dynamic = row.parameters().next().is_some();
        if !dynamic && seen.asset {
            out.assets += 1;
            continue;
        }
        for t in &row.taken {
            *names.entry((t.name.clone(), t.kind)).or_default() += 1;
        }
        if dynamic {
            out.dynamic_urls.push(row);
        } else {
            out.static_urls.push(row);
        }
    }
    out.parameters = names
        .into_iter()
        .map(|((name, kind), urls)| ParamRow { name, kind, urls })
        .collect();
    out
}

fn html_table(out: &mut String, heading: &str, columns: &[&str], rows: Vec<Vec<String>>) {
    out.push_str(&format!("<h2>{}</h2>\n<table>\n<tr>", html_encode(heading)));
    for c in columns {
        out.push_str(&format!("<th>{}</th>", html_encode(c)));
    }
    out.push_str("</tr>\n");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            out.push_str(&format!("<td>{}</td>", html_encode(&cell)));
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</table>\n");
}

/// "Save report": the four tabs as one HTML page. Everything that came from
/// traffic is escaped. The values stay out: they may be passwords and tokens,
/// and a report is passed on.
pub fn report_html(analysis: &TargetAnalysis, target: &str) -> String {
    let title = html_encode(&format!("Target analysis of {target}"));
    let mut out = format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n\
         <style>body{{font-family:sans-serif}}table{{border-collapse:collapse}}\
         th,td{{border:1px solid #999;padding:2px 8px;text-align:left}}</style>\n\
         </head>\n<body>\n<h1>{title}</h1>\n"
    );
    html_table(
        &mut out,
        "Summary",
        &["Item", "Count"],
        analysis
            .summary()
            .iter()
            .map(|(label, n)| vec![label.to_string(), n.to_string()])
            .collect(),
    );
    html_table(
        &mut out,
        "Dynamic URLs",
        &["URL", "Parameters"],
        analysis
            .dynamic_urls
            .iter()
            .map(|u| {
                let names: Vec<String> = u
                    .parameters()
                    .map(|t| format!("{} ({})", t.name, t.kind.label()))
                    .collect();
                vec![u.url.clone(), names.join(", ")]
            })
            .collect(),
    );
    html_table(
        &mut out,
        "Static URLs",
        &["URL"],
        analysis
            .static_urls
            .iter()
            .map(|u| vec![u.url.clone()])
            .collect(),
    );
    html_table(
        &mut out,
        "Parameters",
        &["Name", "Type", "URLs"],
        analysis
            .parameters
            .iter()
            .map(|p| {
                vec![
                    p.name.clone(),
                    p.kind.label().to_string(),
                    p.urls.to_string(),
                ]
            })
            .collect(),
    );
    out.push_str("</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, head: &str, body: &str) -> HistEntry {
        let method = if body.is_empty() { "GET" } else { "POST" };
        HistEntry {
            host: "h.test".into(),
            port: 80,
            method: method.into(),
            path: path.into(),
            req_raw: format!("{method} {path} HTTP/1.1\r\nHost: h.test\r\n{head}\r\n{body}")
                .into_bytes()
                .into(),
            ..Default::default()
        }
    }

    fn fixture() -> Vec<HistEntry> {
        let form = "Content-Type: application/x-www-form-urlencoded\r\n";
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--\r\n";
        vec![
            entry("/", "", ""),
            entry("/logo.png", "", ""),
            entry("/search?q=1&page=2", "", ""),
            // The same URL again: its names are counted once.
            entry("/search?q=3", "Cookie: sid=1\r\n", ""),
            entry("/login", form, "user=a&q=b"),
            entry("/login?q=1", "", ""),
            entry(
                "/api/items",
                "Content-Type: application/json\r\n",
                r#"{"ids":[1,2],"owner":{"name":"n"}}"#,
            ),
            entry(
                "/api/xml",
                "Content-Type: application/xml\r\n",
                r#"<order ref="7"><qty>1</qty></order>"#,
            ),
            entry(
                "/upload",
                "Content-Type: multipart/form-data; boundary=b\r\n",
                multipart,
            ),
        ]
    }

    #[test]
    fn urls_are_dynamic_when_a_request_carried_parameters_of_any_place() {
        let a = analyze(fixture(), &AtomicBool::new(false));
        let urls = |rows: &[UrlRow]| {
            rows.iter()
                .map(|u| (u.url.clone(), u.parameters().count()))
                .collect::<Vec<_>>()
        };
        let row = |p: &str, n: usize| (format!("http://h.test{p}"), n);
        assert_eq!(
            urls(&a.dynamic_urls),
            vec![
                row("/api/items", 2),
                row("/api/xml", 2),
                row("/login", 3),
                row("/search", 2),
                row("/upload", 1),
            ]
        );
        assert_eq!(urls(&a.static_urls), vec![row("/", 0)]);
        assert_eq!(
            a.summary().map(|(_, n)| n),
            [5, 1, 10, 8, 1, 1],
            "q is one name in two places; sid is a cookie; the logo is an asset"
        );
        let params: Vec<(&str, &str, usize)> = a
            .parameters
            .iter()
            .map(|p| (p.name.as_str(), p.kind.label(), p.urls))
            .collect();
        assert_eq!(
            params,
            vec![
                ("file", "multipart", 1),
                ("ids", "JSON", 1),
                ("name", "JSON", 1),
                ("page", "URL", 1),
                ("q", "URL", 2),
                ("q", "body", 1),
                ("qty", "XML", 1),
                ("ref", "XML", 1),
                ("sid", "cookie", 1),
                ("user", "body", 1),
            ]
        );
    }

    /// A session cookie goes to every URL of a site: were it a parameter, no
    /// URL of a site someone signed in to would be static.
    #[test]
    fn a_cookie_does_not_make_a_url_dynamic() {
        let cookie = "Cookie: sid=1; theme=dark\r\n";
        let a = analyze(
            [
                entry("/about", cookie, ""),
                entry("/find?q=1", cookie, ""),
                entry("/app.js", cookie, ""),
            ],
            &AtomicBool::new(false),
        );
        assert_eq!(a.summary().map(|(_, n)| n), [1, 1, 1, 1, 2, 1]);
        assert_eq!(a.static_urls[0].url, "http://h.test/about");
        let sid = a.parameters.iter().find(|p| p.name == "sid").unwrap();
        assert_eq!((sid.kind, sid.urls), (ParamKind::Cookie, 2));
        let takers: Vec<_> = a.takers(sid).iter().map(|(u, _)| u.url.clone()).collect();
        assert_eq!(takers, ["http://h.test/find", "http://h.test/about"]);
    }

    #[test]
    fn a_parameter_is_shown_with_a_value_and_the_item_it_came_from() {
        let form = "Content-Type: application/x-www-form-urlencoded\r\n";
        let mut entries = vec![
            entry("/find?q=", "", ""),
            entry("/find?q=a%20b", "", ""),
            entry("/find?q=c", "", ""),
            entry("/find", form, "q=in+body"),
            entry(
                "/api",
                "Content-Type: application/json\r\n",
                r#"{"n":"x\ny","k":7}"#,
            ),
        ];
        for (id, e) in (1..).zip(&mut entries) {
            e.id = id;
        }
        let a = analyze(entries, &AtomicBool::new(false));
        let taken = |url: usize| {
            let row = &a.dynamic_urls[url];
            let of = |t: &Taken| (t.kind.label(), t.value.clone(), t.item);
            (row.item, row.taken.iter().map(of).collect::<Vec<_>>())
        };
        assert_eq!(
            taken(0),
            (5, vec![("JSON", "7".into(), 5), ("JSON", "x\ny".into(), 5)])
        );
        assert_eq!(
            taken(1),
            (
                1,
                vec![("URL", "a b".into(), 2), ("body", "in body".into(), 4)]
            )
        );
    }

    /// What the answer is decides, not the name of the file: a script with a
    /// version in its query takes a parameter, and a page may end in ".js".
    #[test]
    fn assets_are_counted_and_not_listed() {
        let answered = |path: &str, kind: &str, body: &str| {
            let mut e = entry(path, "", "");
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\n{body}");
            e.resp_raw = Some(resp.into_bytes().into());
            e
        };
        let a = analyze(
            [
                answered("/picture", "image/png", "x"),
                answered("/app.css", "text/css", "a{}"),
                answered("/app.js?v=3", "application/javascript", "1"),
                answered("/node.js", "text/html", "<html></html>"),
            ],
            &AtomicBool::new(false),
        );
        assert_eq!(a.assets, 2);
        assert_eq!(a.dynamic_urls[0].url, "http://h.test/app.js");
        assert_eq!(a.static_urls.len(), 1);
        assert_eq!(a.static_urls[0].url, "http://h.test/node.js");
    }

    #[test]
    fn a_target_is_a_host_or_an_origin_and_a_branch_under_it() {
        let e = entry("/api/items?x=1", "", "");
        assert!(selects(&e, "h.test", ""));
        assert!(selects(&e, "http://h.test", "/"));
        assert!(selects(&e, "http://h.test/", "/api/"));
        assert!(selects(&e, "h.test", "/api/items"));
        assert!(!selects(&e, "h.test", "/api/item"), "a sibling");
        assert!(!selects(&e, "https://h.test", ""));
        assert!(!selects(&e, "api.test", ""));
    }

    #[test]
    fn the_report_escapes_what_came_from_traffic() {
        let a = analyze(
            [entry("/<script>?%3Cb%3E=its-value", "", "")],
            &AtomicBool::new(false),
        );
        let html = report_html(&a, "http://h.test/<i>\"");
        assert!(!html.contains("<script>"), "{html}");
        assert!(!html.contains("<b>"), "{html}");
        assert!(!html.contains("<i>"), "{html}");
        assert!(html.contains("/&lt;script&gt;"), "{html}");
        assert!(html.contains("<td>&lt;b&gt;</td>"), "{html}");
        assert!(html.contains("<td>&lt;b&gt; (URL)</td>"), "{html}");
        assert!(!html.contains("its-value"), "values stay out: {html}");
        assert!(html.contains("&lt;i&gt;&quot;</h1>"), "{html}");
    }
}
