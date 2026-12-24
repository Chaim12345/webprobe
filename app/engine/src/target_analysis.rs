//! Target analyzer (Burp's Engagement tools > Analyze target): which URLs of a
//! host or branch are dynamic and which are static, and what parameters they
//! take. It reads captured requests only; nothing is sent.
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

/// One URL (without query and fragment) and how many parameters the
/// requests to it carried, each name and place counted once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlRow {
    pub url: String,
    pub parameters: usize,
}

/// One parameter name in one place, and the number of URLs that took it.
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
}

impl TargetAnalysis {
    /// Parameters over all URLs: one taken by two URLs counts twice.
    pub fn parameter_count(&self) -> usize {
        self.dynamic_urls.iter().map(|u| u.parameters).sum()
    }

    pub fn unique_parameter_names(&self) -> usize {
        self.parameters
            .iter()
            .map(|p| p.name.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// The Summary tab's rows, also the report's.
    pub fn summary(&self) -> [(&'static str, usize); 4] {
        [
            ("Dynamic URLs", self.dynamic_urls.len()),
            ("Static URLs", self.static_urls.len()),
            ("Parameters", self.parameter_count()),
            ("Unique parameter names", self.unique_parameter_names()),
        ]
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
    let mut urls: BTreeMap<String, BTreeSet<(String, ParamKind)>> = BTreeMap::new();
    for e in entries {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let e: &HistEntry = e.borrow();
        let path = e.path.split(['?', '#']).next().unwrap_or("");
        let taken = urls
            .entry(format!("{}{path}", history_host(e)))
            .or_default();
        for (kind, name) in request_parameters(&e.req_raw) {
            if let Some(kind) = ParamKind::of(&kind) {
                taken.insert((name, kind));
            }
        }
    }
    let mut out = TargetAnalysis::default();
    let mut names: BTreeMap<(String, ParamKind), usize> = BTreeMap::new();
    for (url, taken) in urls {
        let row = UrlRow {
            url,
            parameters: taken.len(),
        };
        if taken.is_empty() {
            out.static_urls.push(row);
        } else {
            out.dynamic_urls.push(row);
        }
        for p in taken {
            *names.entry(p).or_default() += 1;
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
/// traffic is escaped.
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
    for (heading, rows) in [
        ("Dynamic URLs", &analysis.dynamic_urls),
        ("Static URLs", &analysis.static_urls),
    ] {
        html_table(
            &mut out,
            heading,
            &["URL", "Parameters"],
            rows.iter()
                .map(|u| vec![u.url.clone(), u.parameters.to_string()])
                .collect(),
        );
    }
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
                .map(|u| (u.url.clone(), u.parameters))
                .collect::<Vec<_>>()
        };
        let row = |p: &str, n: usize| (format!("http://h.test{p}"), n);
        assert_eq!(
            urls(&a.dynamic_urls),
            vec![
                row("/api/items", 2),
                row("/api/xml", 2),
                row("/login", 3),
                row("/search", 3),
                row("/upload", 1),
            ]
        );
        assert_eq!(urls(&a.static_urls), vec![row("/", 0), row("/logo.png", 0)]);
        assert_eq!(
            a.summary().map(|(_, n)| n),
            [5, 2, 11, 9],
            "q is one name in two places"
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
            [entry("/<script>?%3Cb%3E=1", "", "")],
            &AtomicBool::new(false),
        );
        let html = report_html(&a, "http://h.test/<i>\"");
        assert!(!html.contains("<script>"), "{html}");
        assert!(!html.contains("<b>"), "{html}");
        assert!(!html.contains("<i>"), "{html}");
        assert!(html.contains("/&lt;script&gt;"), "{html}");
        assert!(html.contains("<td>&lt;b&gt;</td>"), "{html}");
        assert!(html.contains("&lt;i&gt;&quot;</h1>"), "{html}");
    }
}
