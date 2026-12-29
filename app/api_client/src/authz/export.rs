//! The matrix as a file for a report or a spreadsheet (#1752): one row for
//! each request, one group of columns for each identity. No message and no
//! credential is in it.

use std::fmt::Write as _;

use webprobe_support::logger::csv_field;

use super::message::{REDACTED, names_secret};
use super::{Cell, NONE_LABEL, ProjectAuthz, Row, Verdict};

/// How the matrix is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Html,
}

impl Format {
    /// The format named by a file's ending, or by its name alone.
    pub fn of(name: &str) -> Option<Format> {
        let end = name.rsplit('.').next().unwrap_or(name);
        match end.to_ascii_lowercase().as_str() {
            "csv" => Some(Format::Csv),
            "html" | "htm" => Some(Format::Html),
            _ => None,
        }
    }
}

/// The rows `keep` is true of.
pub fn export(section: &ProjectAuthz, format: Format, keep: &dyn Fn(&Row) -> bool) -> String {
    let rows: Vec<&Row> = (section.rows.iter())
        .map(|r| &**r)
        .filter(|r| keep(r))
        .collect();
    let who = columns(section, &rows);
    match format {
        Format::Csv => csv(&rows, &who),
        Format::Html => html(&rows, &who),
    }
}

/// Who has a column: the identities in their order, then those only the rows
/// still know, then nobody.
fn columns<'a>(section: &'a ProjectAuthz, rows: &[&'a Row]) -> Vec<Option<&'a str>> {
    let mut names: Vec<&str> = section.identities.iter().map(|i| i.name.as_str()).collect();
    for cell in rows.iter().flat_map(|r| &r.cells) {
        if !cell.anonymous && !names.contains(&cell.identity.as_str()) {
            names.push(&cell.identity);
        }
    }
    names.into_iter().map(Some).chain([None]).collect()
}

fn cell_of<'a>(row: &'a Row, who: Option<&str>) -> Option<&'a Cell> {
    row.cells.iter().find(|c| match who {
        Some(name) => !c.anonymous && c.identity == name,
        None => c.anonymous,
    })
}

/// The URL with the credentials in its query and in its path parameters
/// (`/cart;jsessionid=1A2B/items`) hidden.
fn shown_url(url: &str) -> String {
    fn hidden(pair: &str) -> Option<String> {
        let (name, _) = pair.split_once('=')?;
        names_secret(name).then(|| format!("{name}={REDACTED}"))
    }
    // What stands before the first `;` is no path parameter.
    let parameters = |text: &str| -> String {
        let mut parts = text.split(';');
        let mut out = parts.next().unwrap_or_default().to_string();
        for part in parts {
            out.push(';');
            out.push_str(&hidden(part).unwrap_or_else(|| part.to_string()));
        }
        out
    };
    let (path, query) = match url.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (url, None),
    };
    let segments: Vec<String> = path.split('/').map(parameters).collect();
    let mut out = segments.join("/");
    if let Some(query) = query {
        // Some servers take `;` between the pairs too.
        let pairs = (query.split('&')).map(|pair| hidden(pair).unwrap_or_else(|| parameters(pair)));
        out.push('?');
        out.push_str(&pairs.collect::<Vec<_>>().join("&"));
    }
    out
}

fn csv(rows: &[&Row], who: &[Option<&str>]) -> String {
    let mut out = String::new();
    let mut line = |fields: Vec<String>| {
        let fields: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&fields.join(","));
        out.push_str("\r\n");
    };
    let names = who.iter().map(|w| w.unwrap_or(NONE_LABEL));
    let first = ["History item", "Method", "URL", "Status", "Length"].map(String::from);
    let groups = names
        .flat_map(|n| ["verdict", "status", "length", "note"].map(|field| format!("{n}: {field}")));
    let last = ["Lowest with access", "Note"].map(String::from);
    line(first.into_iter().chain(groups).chain(last).collect());
    for row in rows {
        let mut fields = vec![
            row.history_id.to_string(),
            row.method.clone(),
            shown_url(&row.url),
            row.original_status.to_string(),
            row.original_length.to_string(),
        ];
        for who in who {
            fields.extend(match cell_of(row, *who) {
                Some(c) => {
                    let answered = c.status != 0;
                    let number = |n: String| if answered { n } else { String::new() };
                    [
                        c.verdict.label().to_string(),
                        number(c.status.to_string()),
                        number(c.length.to_string()),
                        c.note.clone(),
                    ]
                }
                None => Default::default(),
            });
        }
        fields.push(row.lowest().unwrap_or_default().to_string());
        fields.push(row.note.clone());
        line(fields);
    }
    out
}

/// `text` as the content of an element or a quoted attribute.
fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn class(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Same => "same",
        Verdict::Different => "different",
        Verdict::Refused => "refused",
        Verdict::Skipped => "skipped",
        Verdict::Failed => "failed",
    }
}

const HEAD: &str = "<!DOCTYPE html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<title>Authorization matrix</title>
<style>
body { font: 14px/1.4 system-ui, sans-serif; margin: 2em; color: #222; background: #fff; }
table { border-collapse: collapse; }
th, td { border: 1px solid #ccc; padding: 4px 8px; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
td.url { word-break: break-all; }
small { display: block; color: #555; }
.same { background: #f8d7da; }
.different, .failed { background: #fff3cd; }
.refused { background: #d4edda; }
</style>
</head>
<body>
<h1>Authorization matrix</h1>
<p>Each request was sent again as every identity and with no credential, and the answer compared
with the original. <b>Same</b>: access is not enforced. <b>Refused</b>: access is enforced.
<b>Different</b>: another answer, to be read before deciding.</p>
";

fn html(rows: &[&Row], who: &[Option<&str>]) -> String {
    let mut out = HEAD.to_string();
    out.push_str("<table>\n<tr><th>#</th><th>Method</th><th>URL</th><th>Original</th>");
    for who in who {
        let _ = write!(out, "<th>{}</th>", esc(who.unwrap_or(NONE_LABEL)));
    }
    out.push_str("<th>Lowest with access</th></tr>\n");
    let small = |note: &str| match note {
        "" => String::new(),
        note => format!("<small>{}</small>", esc(note)),
    };
    for row in rows {
        let _ = write!(
            out,
            "<tr><td>{}</td><td>{}</td><td class=\"url\">{}{}</td><td>{}<small>{} bytes</small></td>",
            row.history_id,
            esc(&row.method),
            esc(&shown_url(&row.url)),
            small(&row.note),
            row.original_status,
            row.original_length,
        );
        for who in who {
            let Some(c) = cell_of(row, *who) else {
                out.push_str("<td></td>");
                continue;
            };
            let (label, note) = (c.verdict.label(), small(&c.note));
            let answer = match c.status {
                0 => String::new(),
                status => format!("<small>{status}, {} bytes</small>", c.length),
            };
            let class = class(c.verdict);
            let _ = write!(out, "<td class=\"{class}\">{label}{answer}{note}</td>");
        }
        let lowest = row.lowest().unwrap_or_default();
        let _ = writeln!(out, "<td>{}</td></tr>", esc(lowest));
    }
    out.push_str("</table>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::site_tests::{Site, entry, identity, shared_for};
    use super::super::{RunOptions, current, run, set_identities};
    use super::*;

    fn tested() -> Arc<ProjectAuthz> {
        let site = Site::start();
        let shared = shared_for(&site);
        let who = ["=1+1", "<b>\"user\""];
        let who = [
            identity(who[0], "admin-session"),
            identity(who[1], "user-session"),
        ];
        set_identities(&shared, who.to_vec()).unwrap();
        let items = [
            entry(
                site.port,
                "GET",
                "/admin?token=secret-1&User_Password=secret-2&x=<i>,",
                1,
            ),
            entry(site.port, "GET", "/me", 2),
            entry(site.port, "POST", "/public", 3),
        ];
        run(&shared, &items, RunOptions::default(), &|_| true, &|| false).unwrap();
        current(&shared)
    }

    #[test]
    fn a_csv_has_a_group_of_columns_for_each_identity_and_no_formula() {
        let section = tested();
        let text = export(&section, Format::Csv, &|_| true);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(
            lines[0]
                .starts_with("History item,Method,URL,Status,Length,'=1+1: verdict,'=1+1: status,")
        );
        assert!(lines[0].contains("No credential: note,Lowest with access,Note"));
        assert!(
            lines[1].contains("token=[redacted]&User_Password=[redacted]&x=<i>,\""),
            "{text}"
        );
        assert!(lines[2].contains(",Same,200,"), "{text}");
        assert!(lines[2].contains(",Refused,401,"), "{text}");
        assert!(lines[3].contains(",Not sent,,,"), "{text}");
        for secret in ["secret-1", "secret-2", "admin-session", "user-session"] {
            assert!(!text.contains(secret), "{secret}: {text}");
        }
        let one = export(&section, Format::Csv, &|r| r.history_id == 2);
        assert_eq!(one.lines().count(), 2);
    }

    #[test]
    fn an_html_file_escapes_what_came_from_the_traffic() {
        let mut section = ProjectAuthz::clone(&tested());
        let text = export(&section, Format::Html, &|_| true);
        assert!(
            text.contains("<th>&lt;b&gt;&quot;user&quot;</th>"),
            "{text}"
        );
        assert!(text.contains("x=&lt;i&gt;,"), "{text}");
        assert!(
            text.contains("<td class=\"same\">Same<small>200, "),
            "{text}"
        );
        assert!(text.contains("<td class=\"refused\">Refused<small>401, "));
        assert!(
            !text.contains("<i>") && !text.contains("secret-1"),
            "{text}"
        );
        // An identity that is gone keeps its column.
        section.identities.remove(1);
        assert_eq!(export(&section, Format::Html, &|_| true), text);
    }

    #[test]
    fn a_session_in_the_path_is_hidden_as_one_in_the_query_is() {
        for (url, shown) in [
            (
                "http://h/shop;JSESSIONID=1A2B;v=2/cart;jsessionid=3C?x=1&sid=4",
                "http://h/shop;JSESSIONID=[redacted];v=2/cart;jsessionid=[redacted]?x=1&sid=[redacted]",
            ),
            (
                "http://h/a;jsessionid=5D",
                "http://h/a;jsessionid=[redacted]",
            ),
            ("http://h/?a=1;token=6", "http://h/?a=1;token=[redacted]"),
            ("http://h/?token=7;8", "http://h/?token=[redacted]"),
            ("http://h/a;b/c=d?", "http://h/a;b/c=d?"),
        ] {
            assert_eq!(shown_url(url), shown);
        }
    }

    #[test]
    fn the_format_is_read_from_the_name() {
        assert_eq!(Format::of("/tmp/a.b/out.CSV"), Some(Format::Csv));
        assert_eq!(Format::of("html"), Some(Format::Html));
        assert_eq!(Format::of("/tmp/out.txt"), None);
    }
}
