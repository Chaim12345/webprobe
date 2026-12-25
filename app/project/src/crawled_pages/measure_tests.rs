//! What keeping pages costs in a project file (#2099). Run by hand:
//! `cargo test --release -p webprobe-project --lib -- crawled_pages::measure --ignored --nocapture`

use super::{CrawledPage, all};
use crate::net::Shared;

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
