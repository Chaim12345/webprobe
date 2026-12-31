//! The last step of a crawl: addresses that no link leads to and that only a
//! comment or a script of the site names. Each is asked for once, and what it
//! answers is crawled like any other page.

use std::collections::BTreeSet;
use std::sync::Arc;

use webprobe_crawl::crawl::{destructive, resolve_links};
use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::util;

use crate::crawl::{CrawlMemory, CrawlScope, crawl_linked, fingerprint, location_id, same_origin};
use crate::crawl_forms::{follow_pages, location, url_of};
use crate::crawled_pages::Way;
use crate::net::{HistEntry, Shared};

/// Go on from the `items` that the crawl of `start` brought: first the forms
/// and links nobody followed, then the hidden links of all of them. See
/// [`follow_pages`] for the arguments.
pub(crate) fn go_on(
    shared: &Arc<Shared>,
    start: &str,
    items: &mut Vec<HistEntry>,
    unfollowed: usize,
    opened: &BTreeSet<String>,
    audited: &BTreeSet<String>,
    memory: &mut CrawlMemory,
) -> BTreeSet<String> {
    let mut expanded = follow_pages(shared, start, items, unfollowed, opened, audited, memory);
    let known = items.len();
    let links = hidden_links(shared, start, items, audited, memory);
    if links.is_empty()
        || shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        return expanded;
    }
    memory.hidden += links.len();
    let (found, followed) = crawl_linked(shared, start, Way::Script, &links, memory);
    expanded.extend(followed);
    // An application that answers any address with one page has nothing there.
    let mut seen: BTreeSet<u64> = items.iter().filter_map(page).collect();
    items.extend(found.into_iter().filter(|e| {
        !matches!(e.status.as_str(), "" | "404" | "410") && page(e).is_none_or(|p| seen.insert(p))
    }));
    shared.event(
        Level::Info,
        "crawl.hidden_links.followed",
        "Requested what only comments and scripts name",
        &[
            Field::Count("requested", links.len() as u64),
            Field::Count("found", (items.len() - known) as u64),
        ],
    );
    if items.len() > known {
        let before: BTreeSet<String> = items[..known].iter().map(location).collect();
        expanded.extend(follow_pages(
            shared, start, items, known, &before, audited, memory,
        ));
    }
    expanded
}

/// The body of a page that was found, to tell it from the others.
fn page(e: &HistEntry) -> Option<u64> {
    let raw = e.resp_raw.as_ref().filter(|_| e.status.starts_with('2'))?;
    let body = &raw[util::parse_http(raw).head_len.min(raw.len())..];
    (!body.is_empty()).then(|| fingerprint(body))
}

/// Whether an address names a picture, a font, a style sheet or a recording:
/// nothing of these is audited or leads on.
fn is_asset(link: &str) -> bool {
    const ASSETS: [&str; 16] = [
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "woff", "woff2", "ttf", "eot",
        "otf", "css", "mp3", "mp4",
    ];
    let path = link.split('?').next().unwrap_or(link);
    let name = path.rsplit('/').next().unwrap_or(path);
    (name.rsplit_once('.'))
        .is_some_and(|(_, ext)| ASSETS.iter().any(|a| ext.eq_ignore_ascii_case(a)))
}

/// The addresses to ask for, each with the one of the item that names it.
fn hidden_links(
    shared: &Arc<Shared>,
    start: &str,
    items: &[HistEntry],
    audited: &BTreeSet<String>,
    memory: &CrawlMemory,
) -> Vec<(String, String)> {
    let most = (memory.limits(shared).hidden_links).saturating_sub(memory.hidden);
    let origin = crate::net::origin_key(start);
    let scope = CrawlScope::of(shared, start);
    let mut have: BTreeSet<String> = items.iter().map(location).collect();
    let mut links = Vec::new();
    for e in items {
        let from = url_of(e, &e.path);
        let Some(resp) = e.resp_raw.as_ref().filter(|_| same_origin(&from, &origin)) else {
            continue;
        };
        for link in resolve_links(
            &origin,
            &e.path,
            crate::crawl_extended::hidden_targets(resp),
        ) {
            if links.len() >= most {
                return links;
            }
            let url = format!("{origin}{link}");
            let id = location_id("GET", e.https, &e.host, e.port, &link);
            if is_asset(&link)
                || destructive(&util::url_decode(&link))
                || crate::crawl_login::ends_session(&link)
                || !scope.follows(&url)
                || audited.contains(&id)
                || !have.insert(id)
            {
                continue;
            }
            links.push((link, from.clone()));
        }
    }
    links
}
