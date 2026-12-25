//! What keeping pages costs (#2099). Run by hand:
//! `cargo test --release -p webprobe-engine --lib -- crawled_pages::measure --ignored --nocapture`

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

#[test]
#[ignore = "a measurement"]
fn a_save_of_a_full_store() {
    let shared = Shared::in_memory();
    let mut n = 0u32;
    // Bytes that do not compress, as a JPEG's.
    let mut noise = 0x9e37_79b9u32;
    while !all(&shared).first().is_some_and(|p| p.bodies_dropped) {
        let mut page = CrawledPage::new(&format!("http://h.test/{n}"), "Title");
        page.set_picture(
            (0..80_000)
                .map(|_| {
                    noise ^= noise << 13;
                    noise ^= noise >> 17;
                    noise ^= noise << 5;
                    noise as u8
                })
                .collect(),
        );
        super::keep(&shared, page);
        n += 1;
    }
    println!("{n} pages of 80 KB fill the store");
    let dir = std::env::temp_dir().join(format!("wp-pages-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["p.wpdb", "p.json"] {
        let path = dir.join(name);
        for round in ["first save", "again, unchanged", "again, unchanged"] {
            let start = std::time::Instant::now();
            crate::project::save(&path, &crate::project::capture_engine(&shared)).unwrap();
            println!(
                "{name}, {round}: {:.0?}, file {} MB",
                start.elapsed(),
                std::fs::metadata(&path).unwrap().len() >> 20
            );
        }
        let start = std::time::Instant::now();
        let back = crate::project::load(&path).unwrap();
        println!(
            "{name}, opened: {:.0?}, {} pages",
            start.elapsed(),
            back.crawled_pages.len()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
