//! Which links of the answers to an audit go back to the crawl (#2259).

use super::late_links::{LateLink, watch};
use super::*;

const ORIGINAL: &[u8] = b"GET /item?id=1 HTTP/1.1\r\nHost: app.test\r\n\r\n";

fn page(status: &str, links: &[&str]) -> Vec<u8> {
    let links: String = links
        .iter()
        .map(|l| format!("<a href=\"{l}\">x</a>"))
        .collect();
    format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n\r\n{links}").into_bytes()
}

/// The links kept from the answers to these targets, asked in turn on a port,
/// while the page the crawl had links to `/seen`.
fn kept(answers: &[(u16, &str, Vec<u8>)]) -> Vec<LateLink> {
    let shared = Shared::in_memory();
    let crawled = HistEntry {
        host: "app.test".into(),
        port: 80,
        method: "GET".into(),
        path: "/item?id=1".into(),
        status: "200".into(),
        resp_raw: Some(page("200 OK", &["/seen"]).into()),
        ..Default::default()
    };
    let watching = watch(&shared, &[crawled]);
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    ctx.audited = Some(Audited(Arc::new(ORIGINAL.to_vec())));
    for (port, target, resp) in answers {
        let request = format!("GET {target} HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let up = Upstream {
            resp: Some(resp.clone()),
            ..Upstream::default()
        };
        log_tool_exchange(
            &shared,
            &ctx,
            "app.test",
            *port,
            false,
            request.as_bytes(),
            &up,
        );
    }
    watching.take()
}

fn links(answers: &[(u16, &str, Vec<u8>)]) -> Vec<String> {
    kept(answers).into_iter().map(|l| l.link).collect()
}

#[test]
fn an_error_page_gives_its_links() {
    let error = page("500 Internal Server Error", &["/seen", "/debug/trace"]);
    let found = kept(&[(80, "/item?id=1'", error)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].link, "/debug/trace");
    assert_eq!(found[0].method, "GET");
    assert!(found[0].from.ends_with("/item?id=1"), "{found:?}");
    let gone = page("404 Not Found", &["/home"]);
    assert!(links(&[(80, "/item?id=2", gone)]).is_empty());
}

/// An address with a space in it is not taken, whatever was sent.
#[test]
fn an_odd_path_is_not_taken() {
    let odd = page("200 OK", &["/docs/User%20Guide.pdf", "/hidden"]);
    assert_eq!(links(&[(80, "/item?id=1'", odd)]), ["/hidden"]);
}

#[test]
fn another_path_is_not_read() {
    let other = page("200 OK", &["/hidden"]);
    assert!(links(&[(80, "/item.bak?id=1", other)]).is_empty());
}

#[test]
fn the_attack_repeated_is_no_link() {
    let echo = |path: &str| page("200 OK", &[path, "/hidden"]);
    for (target, path) in [
        ("/item?id=1abcd", "/echo/1abcd"),
        ("/item?id=1%61bcd", "/echo/1abcd"),
        ("/item?id=1]]", "/echo/1]]"),
        ("/item?id=1%27", "/echo/1%27"),
        ("/item?id=1$(x)", "/echo?q=1$(x)"),
    ] {
        assert_eq!(links(&[(80, target, echo(path))]), ["/hidden"], "{target}");
    }
}

/// A link that one attack happens to name is kept from the next answer, even
/// when the page is the same.
#[test]
fn a_link_that_one_attack_names_is_not_lost() {
    let same = page("200 OK", &["/user/config"]);
    let found = links(&[
        (80, "/item?id=config", same.clone()),
        (80, "/item?id=1'", same),
    ]);
    assert_eq!(found, ["/user/config"]);
}

#[test]
fn each_origin_has_its_own_links() {
    let same = page("200 OK", &["/hidden"]);
    let found = links(&[
        (80, "/item?id=1'", same.clone()),
        (80, "/item?id=1''", same.clone()),
        (8080, "/item?id=1'", same),
    ]);
    assert_eq!(found, ["/hidden", "/hidden"]);
}
