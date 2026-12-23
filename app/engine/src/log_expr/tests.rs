use super::*;

const REQUEST: &[u8] = b"POST /api/login?next=1 HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\nX-Trace: abc-123\r\n\r\n{\"user\":\"alice\"}";
const RESPONSE: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 17\r\nSet-Cookie: a=1\r\nSet-Cookie: sid=xyz9; Path=/\r\n\r\n<p>Admin only</p>";

fn row() -> LogEntry {
    LogEntry {
        id: 1,
        // 2026-12-22 10:00:00 UTC.
        ts: 1_797_933_600,
        tool: "Repeater".into(),
        method: "POST".into(),
        host: "api.test".into(),
        port: 8443,
        path: "/api/login?next=1".into(),
        status: "403".into(),
        resp_len: 150,
        mime: "text/html".into(),
        ..Default::default()
    }
}

fn is(expression: &str) -> bool {
    let entry = row();
    let exchange = Exchange::new(&entry, true, Some(REQUEST), Some(RESPONSE));
    Expr::parse(expression)
        .unwrap_or_else(|e| panic!("{expression}: {e}"))
        .matches(&exchange)
}

#[test]
fn each_operator_compares_each_kind_of_field() {
    for yes in [
        "tool == \"repeater\"",
        "method != 'GET'",
        "host contains \"API\"",
        "path matches /log(in|out)/",
        "path matches /LOGIN/i",
        "path matches \"next=\\d\"",
        "url == \"https://api.test:8443/api/login?next=1\"",
        "status == 403",
        "status == \"403\"",
        "status != 200",
        "status > 399",
        "status < 500",
        "status >= 403 && status <= 403",
        "status matches /^4/",
        "length > 100",
        "mime contains \"html\"",
        "time > \"2026-12-22\"",
        "time < \"2026-12-22 10:00:01\"",
        "time == 1797933600",
        "request.header.x-trace == \"ABC-123\"",
        "request.header.Content-Type contains \"json\"",
        "response.header.set-cookie contains \"sid=\"",
        "response.header.content-length > 16",
        "request.body contains \"alice\"",
        "response.body matches /Admin \\w+/",
        "response.body contains \"</p>\"",
    ] {
        assert!(is(yes), "{yes}");
    }
    // A string needs its quotes.
    assert!(Expr::parse("mime contains html").is_err());
    for no in [
        "tool == \"Repeat\"",
        "host != \"API.test\"",
        "path matches /LOGIN/",
        "status < 403",
        "status > 403",
        "length <= 149",
        "request.header.missing contains \"\"",
        "request.header.missing == \"\"",
        "response.body contains \"alice\"",
    ] {
        assert!(!is(no), "{no}");
    }
    assert!(is("request.header.missing != \"x\""));
}

#[test]
fn not_binds_tighter_than_and_which_binds_tighter_than_or() {
    let (t, f) = ("status == 403", "status == 200");
    assert!(is(&format!("{t} OR {f} AND {f}")));
    assert!(!is(&format!("({t} OR {f}) AND {f}")));
    assert!(is(&format!("NOT {f} AND {t}")));
    assert!(!is(&format!("NOT ({f} OR {t})")));
    assert!(is(&format!("!{f} && not not {t} || {f}")));
}

#[test]
fn an_error_names_the_place_and_what_was_expected() {
    for (text, position, expected) in [
        ("", 1, "a field"),
        ("colour == 1", 1, "a field"),
        ("status 200", 8, "an operator"),
        ("status == ", 11, "a number"),
        ("status == abc", 11, "a number"),
        ("host > 3", 6, "==, !=, contains or matches"),
        ("host == \"a", 9, "a closing quote"),
        ("path matches /(/", 14, "a valid regular expression"),
        ("path matches /a/x", 14, "no flag or the flag i"),
        ("(status == 1", 13, "AND, OR or \")\""),
        ("status == 1 status == 2", 13, "AND or OR"),
        ("status = 1", 8, "=="),
        ("status == 1 & status == 2", 13, "&&"),
        ("time > \"yesterday\"", 8, "Unix seconds"),
    ] {
        let e = Expr::parse(text).expect_err(text);
        assert_eq!(e.position, position, "{text}: {e}");
        assert!(e.expected.starts_with(expected), "{text}: {e}");
    }
    let deep = format!("{}status == 1", "NOT ".repeat(200));
    assert_eq!(
        Expr::parse(&deep).expect_err("deep").expected,
        "less nesting"
    );
}

#[test]
fn rules_filter_colour_by_the_first_match_and_fill_regex_columns() {
    let rule = |expression: &str, colour| HighlightRule {
        expression: expression.into(),
        colour,
    };
    let column = |field: &str, pattern: &str| RegexColumn {
        name: field.into(),
        field: field.into(),
        pattern: pattern.into(),
    };
    let rules = LoggerRules {
        expression: "method == \"POST\"".into(),
        highlights: vec![
            rule("status == 200", 0),
            rule("status >= 400", 1),
            rule("method == \"POST\"", 2),
            rule("nonsense", 3),
        ],
        columns: vec![
            column("response.header.set-cookie", "sid=(\\w+)"),
            column("path", "next=\\d"),
            column("response.body", "nothing"),
            column("colour", "."),
        ],
    };
    let compiled = Compiled::new(&rules);
    assert_eq!(compiled.errors.len(), 2, "{:?}", compiled.errors);
    assert!(compiled.needs_history());
    let entry = row();
    let verdict = compiled.evaluate(&Exchange::new(&entry, true, Some(REQUEST), Some(RESPONSE)));
    assert!(verdict.keep);
    assert_eq!(verdict.colour, Some(1));
    assert_eq!(verdict.cells, ["xyz9", "next=1", "", ""]);

    let mut get = row();
    get.method = "GET".into();
    get.status = "200".into();
    let verdict = compiled.evaluate(&Exchange::new(&get, true, None, None));
    assert!(!verdict.keep);
    assert_eq!(verdict.colour, Some(0));
}

#[test]
fn a_chunked_body_is_read_as_its_content() {
    let entry = row();
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nsec\r\n3\r\nret\r\n0\r\n\r\n";
    let exchange = Exchange::new(&entry, false, None, Some(response));
    let found = Expr::parse("response.body == \"secret\"").unwrap();
    assert!(found.matches(&exchange));
}
