//! The pages the crawls keep (#2099), against a site on 127.0.0.1.

use std::io::{Read as _, Write as _};
use std::sync::Arc;

use super::{CrawledPage, Way, all, at, row_address, way_to};
use crate::net::Shared;

/// A site whose answers `answer` gives by path: status line's end, and body.
pub(super) fn site(answer: fn(&str) -> (&'static str, String)) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    // A thread for each connection: the browser opens some it does not use.
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&raw);
                let path = head.split(' ').nth(1).unwrap_or("/");
                let (status, body) = answer(path);
                let kind = if path.ends_with(".json") {
                    "application/json"
                } else {
                    "text/html"
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

fn shop(path: &str) -> (&'static str, String) {
    let page = |title: &str, body: &str| {
        format!("<html><head><title>{title}</title></head><body>{body}</body></html>")
    };
    match path {
        "/" => (
            "200 OK",
            page(
                "Home",
                "<a href=/old>news</a><form action=/found><input name=q><input type=submit></form>\
                 <p id=price></p><script>fetch('/price.json').then(r => r.text()).then(t => {\
                 document.getElementById('price').textContent = 'costs ' + t; })</script>",
            ),
        ),
        "/old" => ("302 Found\r\nLocation: /news", String::new()),
        "/news" => ("200 OK", page("News", "<a href='/news#later'>later</a>")),
        "/price.json" => ("200 OK", "42".into()),
        p if p.starts_with("/found") => ("200 OK", page("Found", "<a href=/item>item</a>")),
        "/item" => ("200 OK", page("Item", "an item")),
        _ => ("404 Not Found", page("Missing", "none")),
    }
}

fn titled(shared: &Shared, title: &str) -> Arc<CrawledPage> {
    let pages = all(shared);
    let urls: Vec<_> = pages.iter().map(|p| (&p.title, &p.url)).collect();
    let found = pages.iter().find(|p| p.title == title);
    found
        .unwrap_or_else(|| panic!("no {title} in {urls:?}"))
        .clone()
}

#[test]
fn the_crawl_without_a_browser_keeps_title_and_way() {
    let port = site(shop);
    let shared = Shared::in_memory();
    let base = format!("http://127.0.0.1:{port}");
    crate::crawl::crawl(&shared, &format!("{base}/"));
    let home = titled(&shared, "Home");
    assert_eq!((home.way, home.from.as_str()), (Way::Start, ""));
    assert!(!home.has_dom() && home.picture.is_none());
    assert_eq!(home.requests.len(), 1);
    assert_eq!(home.requests[0].status, "200");
    // The redirect is no page, and neither is what is not HTML.
    assert!(all(&shared).iter().all(|p| !p.url.ends_with("/old")));
    assert!(all(&shared).iter().all(|p| !p.url.ends_with(".json")));
}

/// Against a real Chromium; without one there is nothing to see.
#[test]
fn the_browsers_crawl_keeps_dom_picture_requests_and_way() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let port = site(shop);
    let shared = Shared::in_memory();
    // Where Obscura is installed it would come first, and it draws nothing.
    crate::scan_config::shared_config(&shared)
        .lock()
        .crawl
        .engine = "Chromium".into();
    let base = format!("http://127.0.0.1:{port}");
    crate::crawl::browser_crawl(&shared, &format!("{base}/")).unwrap();

    let home = titled(&shared, "Home");
    assert_eq!(
        (home.way, home.url.as_str()),
        (Way::Start, &*format!("{base}/"))
    );
    // The DOM after the page's script ran, not the page as it was sent.
    let dom = home.dom().unwrap();
    assert!(dom.contains("costs 42"), "{dom}");
    let picture = home.picture.as_ref().unwrap();
    assert!(picture.starts_with(&[0xff, 0xd8, 0xff]), "a JPEG");
    let asked: Vec<&str> = home.requests.iter().map(|r| &r.url[base.len()..]).collect();
    assert!(
        asked.contains(&"/") && asked.contains(&"/price.json"),
        "{asked:?}"
    );
    assert!(!asked.contains(&"/old"), "another page's: {asked:?}");

    // A link that leads on is the page it leads to, and says so.
    let news = titled(&shared, "News");
    assert_eq!(news.url, format!("{base}/news"));
    assert_eq!(
        (news.asked.as_str(), news.way),
        (&*format!("{base}/old"), Way::Link)
    );
    assert_eq!(news.from, home.url);

    // Two places of one address are on one row.
    let row = at(
        &shared,
        "GET",
        &row_address(false, "127.0.0.1", port, "/news"),
    );
    let mut places: Vec<_> = row.iter().map(|p| &p.url[base.len()..]).collect();
    places.sort();
    assert_eq!(places, ["/news", "/news#later"]);

    // The page a form led to is one, and the link on it was found there.
    let item = titled(&shared, "Item");
    let way = way_to(&shared, &item);
    assert_eq!(way.first().map(|(w, _)| *w), Some(Way::Start), "{way:?}");
    assert_eq!(way.last().map(|(_, u)| u.as_str()), Some(item.url.as_str()));
    let ways: Vec<Way> = way.iter().map(|(way, _)| *way).collect();
    assert_eq!(ways, [Way::Start, Way::Form, Way::Link], "{way:?}");
    let found = titled(&shared, "Found");
    assert!(found.url.contains("/found?q=") && found.has_dom());
}

/// Obscura tells neither a redirect nor a raw answer; the crawl's proxy does.
#[test]
fn obscuras_crawl_keeps_every_request_with_its_answer() {
    if webprobe_support::paths::obscura().is_err() {
        return;
    }
    let port = site(shop);
    let shared = Shared::in_memory();
    crate::scan_config::shared_config(&shared)
        .lock()
        .crawl
        .engine = "Obscura".into();
    let base = format!("http://127.0.0.1:{port}");
    let seen = crate::crawl::browser_crawl(&shared, &format!("{base}/")).unwrap();
    let answer = |path: &str| {
        let of = |r: &&crate::crawl::SeenRequest| r.url[base.len()..] == *path;
        let r = (seen.iter().filter(of).find(|r| r.resp_head.is_some()))
            .unwrap_or_else(|| panic!("no answer to {path}: {seen:?}"));
        let status = r.resp_head.as_deref().unwrap().lines().next().unwrap();
        let body = String::from_utf8_lossy(r.resp_body.as_ref().unwrap());
        (status.to_string(), body.into_owned())
    };
    assert_eq!(answer("/old").0, "HTTP/1.1 302 Found");
    assert!(answer("/news").1.contains("<title>News</title>"));
    assert_eq!(answer("/price.json").1, "42");
    assert!(answer("/item").1.contains("an item"));
}
