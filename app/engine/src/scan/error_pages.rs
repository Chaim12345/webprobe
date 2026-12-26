//! Pages that tell about the inside of the application: database errors, stack
//! traces, debuggers. The passive check reads the pages of the site with them;
//! [`ScanCtx`] reads the answers to the scan's own requests, since most
//! applications only fail like this on input nobody sends in normal use.

use super::*;
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

/// A kind of page and how it is recognised.
pub struct ErrorPage {
    pub name: &'static str,
    pub sev: &'static str,
    /// The message is a database's: input that causes it reaches a statement.
    pub database: bool,
    pattern: &'static str,
}

const fn trace(name: &'static str, pattern: &'static str) -> ErrorPage {
    ErrorPage {
        name,
        sev: "low",
        database: false,
        pattern,
    }
}

const fn database(name: &'static str, pattern: &'static str) -> ErrorPage {
    ErrorPage {
        name,
        sev: "medium",
        database: true,
        pattern,
    }
}

static PAGES: [ErrorPage; 21] = [
    database("SQL error message in response", r"(?i)sql syntax"),
    database(
        "SQLite error message in response",
        r"(?i)SQLite3::|SQLITE_ERROR|sqlite3\.(?:Operational|Programming|Database)Error|SQLiteException",
    ),
    database(
        "Oracle database error message in response",
        r"\bORA-\d{4,5}\b",
    ),
    database(
        "PostgreSQL error message in response",
        r"org\.postgresql\.util\.PSQLException|PG::\w{1,40}Error|psycopg2\.errors\.|(?:syntax error|unterminated quoted string) at or near",
    ),
    database(
        "SQL Server error message in response",
        r"Unclosed quotation mark (?:after|before) the character string|Incorrect syntax near ",
    ),
    database(
        "MongoDB error message in response",
        r"\bMongo(?:Server|Parse|Network)?Error\b|Cast to ObjectId failed",
    ),
    database("MySQL warning in response", r"(?i)Warning: mysqli?_"),
    database(
        "Database error message in response",
        r"SQLSTATE\[\w{5}\]|SequelizeDatabaseError|ActiveRecord::StatementInvalid",
    ),
    ErrorPage {
        name: "Interactive debugger reachable",
        sev: "high",
        database: false,
        pattern: r"// Werkzeug Debugger</title>(?s:.{0,2000}?)EVALEX = true",
    },
    ErrorPage {
        name: "Debug page of the framework in response",
        sev: "medium",
        database: false,
        pattern: r"seeing this error because you have <code>DEBUG = True</code>|<title>Action Controller: Exception caught</title>",
    },
    trace(
        "PHP runtime warning in response",
        r"(?i)PHP Warning|<b>(?:Warning|Notice|Deprecated)</b>: [^\n]{1,400}? on line <b>\d",
    ),
    trace(
        "Server exception message in response",
        r"(?i)System\.Exception|\bSystem\.[\w.]{1,80}Exception: ",
    ),
    trace("Stack trace disclosed in response", r"(?i)Stack Trace"),
    trace(
        "Python stack trace disclosed in response",
        r"(?i)Traceback \(most recent call last\)",
    ),
    trace(
        "Java stack trace disclosed in response",
        r"\bat java\.\w|\bat [\w.$]{3,200}\([\w$]{1,80}\.(?:java|kt|scala|groovy):\d",
    ),
    trace(
        "Go stack trace disclosed in response",
        r"goroutine \d{1,9} \[running\]:",
    ),
    trace(
        "JavaScript stack trace disclosed in response",
        r"\bat [^<>\n]{1,160}\((?:file:///|node:|/|[A-Za-z]:\\)[^()<>\n]{1,260}:\d{1,6}:\d{1,6}\)",
    ),
    trace(
        ".NET stack trace disclosed in response",
        r"Server Error in '[^'<\n]{1,200}' Application|\) in [A-Za-z]:\\[^<>\n]{1,260}:line \d",
    ),
    trace(
        "Ruby stack trace disclosed in response",
        "\\.rb:\\d{1,6}:in [`'&]",
    ),
    trace(
        "PHP fatal error disclosed in response",
        r"(?i)Fatal error:|<b>(?:Fatal|Parse) error</b>: ",
    ),
    trace("PHP notice disclosed in response", r"(?i)Notice: Undefined"),
];

/// The kinds of error page `text` is, each with the words that show it.
pub fn error_pages(text: &str) -> Vec<(&'static ErrorPage, String)> {
    static ANY: LazyLock<RegexSet> = LazyLock::new(|| {
        RegexSet::new(PAGES.iter().map(|p| p.pattern)).expect("the patterns are constants")
    });
    static EACH: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        (PAGES.iter())
            .map(|p| Regex::new(p.pattern).expect("the patterns are constants"))
            .collect()
    });
    (ANY.matches(text).into_iter())
        .filter_map(|i| {
            let shown = EACH[i].find(text)?.as_str();
            Some((&PAGES[i], shown.chars().take(160).collect()))
        })
        .collect()
}

/// Whether a page of this content type can be an error page. A script that
/// handles errors holds the words too.
pub fn may_be_error_page(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ![
        "javascript",
        "ecmascript",
        "text/css",
        "image/",
        "font",
        "video/",
        "audio/",
    ]
    .iter()
    .any(|no| ct.contains(no))
}

/// How many pages of one host are named for one kind of error page.
const PLACES: usize = 20;
/// How much of an answer is read.
const READ: usize = 256 * 1024;

fn start_of_body<'a>(resp: &'a [u8], parts: &util::HttpParts) -> &'a [u8] {
    let body = &resp[parts.head_len.min(resp.len())..];
    &body[..body.len().min(READ)]
}

/// What the answer to the scan's request `raw` shows that the page itself does
/// not, once per page of the site and kind.
pub(super) fn in_answer(cx: &ScanCtx, raw: &[u8], resp: &[u8]) -> Vec<ScanIssue> {
    let parts = util::parse_http(resp);
    let body = start_of_body(resp, &parts);
    let base = &cx.baseline.raw;
    let base = start_of_body(base, &util::parse_http(base));
    let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    if body.is_empty() || body == base || !may_be_error_page(&ct) {
        return Vec::new();
    }
    let mut found = error_pages(&String::from_utf8_lossy(body));
    if found.is_empty() {
        return Vec::new();
    }
    let usual = error_pages(&String::from_utf8_lossy(base));
    found.retain(|(kind, _)| !usual.iter().any(|(u, _)| u.name == kind.name));
    let page = cx.entry.path.split('?').next().unwrap_or_default();
    let state = cx.state();
    let mut seen = state.error_pages.lock();
    found.retain(|(kind, _)| {
        let places = seen
            .entry(format!("{}:{} {}", cx.host, cx.port, kind.name))
            .or_default();
        places.len() < PLACES && places.insert(page.to_string())
    });
    drop(seen);
    (found.into_iter())
        .map(|(kind, shown)| {
            let hint = if kind.database {
                " Input that makes the database fail reaches a statement: look at whether it can change that statement."
            } else {
                ""
            };
            mk(
                kind.sev,
                kind.name,
                &cx.entry,
                format!(
                    "The page itself does not show this, but the answer to a request of the scan does: <b>{}</b>. The request is in the evidence.{hint}",
                    util::html_encode(&shown)
                ),
            )
            .with_evidence(vec![ScanEvidence::new(raw, Some(resp))])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Vec<&'static str> {
        error_pages(text)
            .iter()
            .map(|(kind, _)| kind.name)
            .collect()
    }

    #[test]
    fn the_error_pages_of_common_frameworks_are_known() {
        let express = "<pre>Error: ENOENT<br> &nbsp; &nbsp;at Layer.handle [as handle_request] (/srv/app/node_modules/express/lib/router/layer.js:95:5)<br></pre>";
        let werkzeug = "<title>sqlalchemy.exc.OperationalError: (sqlite3.OperationalError) unrecognized token\n // Werkzeug Debugger</title>\n<script>\n var CONSOLE_MODE = false,\n EVALEX = true,</script>";
        for (page, kinds) in [
            (
                express,
                &["JavaScript stack trace disclosed in response"][..],
            ),
            (
                werkzeug,
                &[
                    "SQLite error message in response",
                    "Interactive debugger reachable",
                ],
            ),
            (
                "Error: SQLITE_ERROR: near \"(\": syntax error",
                &["SQLite error message in response"],
            ),
            (
                "ERROR: syntax error at or near \"x\"",
                &["PostgreSQL error message in response"],
            ),
            (
                "SQLSTATE[42S02]: Base table or view not found",
                &["Database error message in response"],
            ),
            (
                "<b>Warning</b>:  include(x.php): failed in <b>/var/www/a.php</b> on line <b>12</b>",
                &["PHP runtime warning in response"],
            ),
            (
                "java.lang.NullPointerException\n\tat com.shop.Cart.add(Cart.java:12)",
                &["Java stack trace disclosed in response"],
            ),
            (
                "Server Error in '/' Application.",
                &[".NET stack trace disclosed in response"],
            ),
            (
                "app/models/cart.rb:12:in `add'",
                &["Ruby stack trace disclosed in response"],
            ),
        ] {
            assert_eq!(names(page), kinds, "{page}");
        }
    }

    #[test]
    fn ordinary_text_is_no_error_page() {
        for page in [
            "The Aurora-12 lamp; look at Java. Meet at the station (see /map/12).",
            "Sync error: try again. Incorrect password.",
            "<title>Console // Werkzeug Debugger</title> EVALEX = false",
            "Paris is at 48:51:24 (north).",
        ] {
            assert_eq!(names(page), [""; 0], "{page}");
        }
        assert!(!may_be_error_page("application/javascript; charset=utf-8"));
        assert!(may_be_error_page("application/json"));
    }
}
