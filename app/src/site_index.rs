//! The site map's view of the captured traffic: proxy history plus crawl
//! items, and their origins. A leaf module so the discovery, comparison and
//! engagement modules can share it without depending on each other.

use crate::net::HistEntry;

/// Everything the site map shows: proxy history plus crawler items.
pub fn site_entries(app: &crate::App) -> Vec<HistEntry> {
    let mut v = app.shared.history.snapshot();
    v.extend(app.shared.crawl.items.snapshot().iter().cloned());
    v
}

/// Burp's site-map host label for an entry (`scheme://host[:port]`).
pub fn origin_of(e: &HistEntry) -> String {
    crate::net::history_host(e)
}

/// Absolute URL of a stored item (origin plus the request path).
pub fn url_of(e: &HistEntry) -> String {
    format!("{}{}", origin_of(e), e.path)
}
