//! What the export of comments and scripts writes.

use super::export::{ExportOptions, Written, write_text};
use super::*;

fn page(id: u64, path: &str, kind: &str, body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "GET".into(),
        host: "app.local".into(),
        port: 80,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: app.local\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(
            format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\n{body}")
                .into_bytes()
                .into(),
        ),
        ..Default::default()
    }
}

fn project(pages: &[(&str, &str, &str)]) -> Arc<Shared> {
    let shared = Shared::in_memory();
    for (n, (path, kind, body)) in pages.iter().enumerate() {
        shared.history.push(page(n as u64 + 1, path, kind, body));
    }
    shared
}

fn listed(shared: &Shared, kind: SearchKind) -> (Vec<SearchHit>, SearchSummary) {
    let opts = SearchOptions {
        kind,
        ..SearchOptions::text("")
    };
    search_all(shared, &opts).unwrap()
}

fn text(
    shared: &Shared,
    (hits, summary): &(Vec<SearchHit>, SearchSummary),
    options: ExportOptions,
) -> (String, Written) {
    let mut out = Vec::new();
    let written = write_text(shared, hits, options, Some(summary), &mut out).unwrap();
    (String::from_utf8(out).unwrap(), written)
}

/// A script longer than what a hit keeps, several lines of it.
fn bundle(end: &str) -> String {
    let lines: String = (0..200).map(|n| format!("var v{n} = {n};\r\n")).collect();
    assert!(lines.len() > 2_000);
    format!("{lines}{end}")
}

#[test]
fn a_long_script_is_written_whole_with_its_line_ends() {
    let script = bundle("last();");
    let shared = project(&[("/app.js", "application/javascript", &script)]);
    let hits = listed(&shared, SearchKind::Scripts);
    assert!(hits.0[0].excerpt.len() < script.len());
    let (out, written) = text(&shared, &hits, ExportOptions::default());
    assert_eq!(out, format!("# http://app.local/app.js\n{script}\n\n"));
    assert_eq!(
        written,
        Written {
            findings: 1,
            cut: 0
        }
    );
}

#[test]
fn the_same_comment_on_two_pages_is_written_once_with_both_addresses() {
    let shared = project(&[
        ("/a", "text/html", "<!-- todo\n later --><!-- a -->"),
        ("/b", "text/html", "<p></p><!-- todo\n later -->"),
    ]);
    let hits = listed(&shared, SearchKind::Comments);
    let (out, _) = text(&shared, &hits, ExportOptions::default());
    assert_eq!(
        out,
        "# http://app.local/a\n# http://app.local/b\n<!-- todo\n later -->\n\n\
         # http://app.local/a\n<!-- a -->\n\n"
    );
    let each = ExportOptions {
        once: false,
        addresses: false,
    };
    let (out, written) = text(&shared, &hits, each);
    assert_eq!(
        out,
        "<!-- todo\n later -->\n\n<!-- a -->\n\n<!-- todo\n later -->\n\n"
    );
    assert_eq!(written.findings, 3);
}

/// A bundle that was built again differs after what a hit keeps of it.
#[test]
fn scripts_that_begin_alike_are_two_findings_and_written_apart() {
    let (one, two) = (bundle("one();"), bundle("two();"));
    let shared = project(&[
        ("/app.js", "application/javascript", &one),
        ("/app.js", "application/javascript", &two),
        ("/app.js", "application/javascript", &one),
    ]);
    let hits = listed(&shared, SearchKind::Scripts);
    assert_eq!(hits.0.len(), 2);
    let (out, _) = text(&shared, &hits, ExportOptions::default());
    assert!(out.contains("one();") && out.contains("two();"), "{out}");
}

#[test]
fn what_is_missing_is_said() {
    let script = bundle("last();");
    let shared = project(&[
        ("/a.js", "application/javascript", &script),
        ("/b.js", "application/javascript", &script),
        ("/c", "text/html", "<script>short()</script>"),
    ]);
    let mut hits = listed(&shared, SearchKind::Scripts);
    // Another page still has it.
    shared.history.update(1, |e| e.resp_raw = None);
    let (out, written) = text(&shared, &hits, ExportOptions::default());
    assert!(out.contains("last();") && written.cut == 0, "{out}");
    shared.history.update(2, |e| {
        e.resp_raw = Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into())
    });
    shared.history.update(3, |e| e.resp_raw = None);
    hits.1.truncated = true;
    let (out, written) = text(&shared, &hits, ExportOptions::default());
    assert!(
        out.starts_with("# The search stopped at its limit"),
        "{out}"
    );
    assert!(!out.contains("last();"), "{out}");
    assert_eq!(out.matches("# Only the beginning").count(), 1, "{out}");
    // A short one is in the hit as it was.
    assert!(out.ends_with("# http://app.local/c\nshort()\n\n"), "{out}");
    assert_eq!(
        written,
        Written {
            findings: 2,
            cut: 1
        }
    );
}
