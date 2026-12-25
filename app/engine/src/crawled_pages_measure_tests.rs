//! What keeping pages costs (#2099). Run by hand:
//! `cargo test --release -p webprobe-engine-base --lib -- crawled_pages::measure --ignored --nocapture`

use super::{CrawledPage, all, crawl_tests::site};
use crate::net::Shared;

/// 60 pages of 40 KB, each with a table: an ordinary shop's listing.
fn listing(path: &str) -> (&'static str, String) {
    let n: usize = path.trim_start_matches("/p").parse().unwrap_or(0);
    let links: String = (1..60)
        .map(|i| format!("<a href=/p{i}>page {i}</a> "))
        .collect();
    let rows: String = (0..300)
        .map(|i| {
            format!(
                "<tr><td>Item {i} of {n}</td><td>{}</td><td>a description of the item</td></tr>",
                i * n
            )
        })
        .collect();
    let body = format!(
        "<html><head><title>Page {n}</title></head><body>{links}<table>{rows}</table></body></html>"
    );
    ("200 OK", body)
}

#[test]
#[ignore = "a measurement"]
fn a_crawl_of_sixty_pages() {
    let port = site(listing);
    let shared = Shared::in_memory();
    crate::scan_config::shared_config(&shared)
        .lock()
        .crawl
        .max_depth = 1;
    let start = std::time::Instant::now();
    let seen = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/")).unwrap();
    let took = start.elapsed();
    let pages = all(&shared);
    let bytes = |f: fn(&CrawledPage) -> usize| {
        pages.iter().map(|p| f(p)).sum::<usize>() / pages.len().max(1)
    };
    println!(
        "{} requests, {} pages in {took:.2?}",
        seen.len(),
        pages.len()
    );
    println!(
        "a page: DOM {} bytes packed, picture {} bytes",
        bytes(|p| p.packed_dom.as_ref().map_or(0, |b| b.len())),
        bytes(|p| p.picture.as_ref().map_or(0, |b| b.len()))
    );
}
