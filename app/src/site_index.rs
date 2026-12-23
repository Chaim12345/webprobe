//! The site map's view of the captured traffic: proxy history plus crawl
//! items, and their origins. A leaf module so the discovery, comparison and
//! engagement modules can share it without depending on each other.

use crate::net::{HistEntry, HistRow, Shared};
use webprobe_core::history::Which;

/// What the site map shows (proxy history plus crawler items) that `keep`
/// accepts, as handles (nothing is copied).
pub fn site_entries(shared: &Shared, mut keep: impl FnMut(&HistEntry) -> bool) -> Vec<HistRow> {
    // Proxied rows only: the Scanner's and the crawl's own requests listed
    // in history (#1666) do not add site map items; the crawl's items do.
    let mut v = shared.history.select(Which::Proxied, &mut keep);
    v.extend(shared.crawl.items.select(Which::All, keep));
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
