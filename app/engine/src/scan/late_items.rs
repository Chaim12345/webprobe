//! The crawl goes on from what the audit found (#2259).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::crawl::{CrawlMemory, crawl_linked, no_response, origin_key};
use crate::net::late_links::LateLink;
use crate::net::{HistEntry, Shared};
use crate::scan_config::CrawlLimits;

/// Links requested before the answers are looked at: a server that is gone
/// by now is not asked for all of them.
const AT_ONCE: usize = 10;

/// Crawl from `links`, that answers to the audit named, within what the
/// crawl settings leave after the `crawled` items. Returns the new items.
pub(super) fn crawl(
    shared: &Arc<Shared>,
    (starts, links): (&[String], &[LateLink]),
    crawled: usize,
    audited: &mut BTreeSet<String>,
    expanded: &mut BTreeSet<String>,
    memory: &mut CrawlMemory,
) -> Vec<HistEntry> {
    let limits = crate::scan_config::run_config(shared).lock().crawl.clone();
    let most = match limits.max_requests {
        0 => limits.max_locations,
        requests => limits.max_locations.min(requests),
    };
    let room = most.saturating_sub(crawled);
    // One time limit for all of it, and the run's own.
    let ends = (limits.max_minutes > 0)
        .then(|| Instant::now() + Duration::from_secs(limits.max_minutes * 60));
    let deadline = [ends, limits.deadline].into_iter().flatten().min();
    // Links by the server they are on and how far from the start their page
    // is: the crawl goes no deeper from there than from any other page.
    let mut by_place: BTreeMap<(&str, usize), Vec<(String, String)>> = BTreeMap::new();
    for l in links {
        let page = crate::site_graph::place(shared, &l.method, &l.from);
        // From a page at an unknown distance, no further than the link.
        let far = limits.max_depth.saturating_sub(1);
        let depth = page.map_or(far, |p| p.depth as usize);
        let link = (l.link.clone(), l.from.clone());
        by_place.entry((&l.origin, depth)).or_default().push(link);
    }
    let mut out: Vec<HistEntry> = Vec::new();
    let mut done = BTreeSet::new();
    'starts: for start in starts {
        let origin = origin_key(start);
        if !done.insert(origin.clone()) {
            continue;
        }
        for ((_, depth), links) in by_place.iter().filter(|((at, _), _)| *at == origin) {
            if *depth >= limits.max_depth {
                continue;
            }
            for some in links.chunks(AT_ONCE) {
                let left = CrawlLimits {
                    max_depth: limits.max_depth - depth,
                    max_locations: room - out.len(),
                    max_requests: room - out.len(),
                    max_minutes: 0,
                    deadline,
                    ..limits.clone()
                };
                let stopped = shared.scan.run().stop.load(Ordering::SeqCst);
                if stopped || left.max_locations == 0 || left.out_of_time() {
                    break 'starts;
                }
                memory.left = Some(left);
                let (mut items, pages) =
                    crawl_linked(shared, start, crate::crawled_pages::Way::Link, some, memory);
                expanded.extend(pages);
                if !items.is_empty() && items.iter().all(no_response) {
                    break 'starts;
                }
                let fetched = items.len();
                expanded.extend(crate::crawl_hidden::go_on(
                    shared,
                    start,
                    &mut items,
                    fetched,
                    &BTreeSet::new(),
                    audited,
                    memory,
                ));
                items.truncate(room - out.len());
                items.retain(|e| {
                    !no_response(e)
                        && !e.status.starts_with("404")
                        && !e.status.starts_with("410")
                        && audited.insert(super::item_location(e))
                });
                out.extend(items);
            }
        }
    }
    memory.left = None;
    out
}
