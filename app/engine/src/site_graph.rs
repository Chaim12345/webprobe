//! What a scan knows of the site (#2259): the places requests go to, how each
//! was first reached, and how many steps it is from a start. The crawlers
//! write it; the audit queue reads it.

use std::collections::HashMap;
use std::sync::Arc;

use webprobe_support::sync::Mutex;

use crate::crawled_pages::Way;
use crate::net::Shared;

/// The most places kept; what comes after is not remembered.
const MAX_PLACES: usize = 50_000;

/// One place and the shortest way found to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// Steps from a start.
    pub depth: u32,
    /// The place it was reached from; None for a start.
    pub from: Option<Arc<str>>,
    pub way: Way,
}

#[derive(Clone, Default)]
struct Slot(Arc<Mutex<HashMap<Arc<str>, Place>>>);

fn slot(shared: &Shared) -> Slot {
    shared.tool_state.get_or_insert()
}

/// The name of a place: method, origin, path and the names of its parameters.
pub(crate) fn key(method: &str, url: &str) -> Arc<str> {
    let url = url.split('#').next().unwrap_or_default();
    let origin = crate::net::origin_key(url);
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.find(['/', '?']).map_or("/", |at| &rest[at..]);
    let path = webprobe_crawl::crawl::location_key(path);
    format!("{method} {origin}{path}").into()
}

/// The kind of page an address asks for, in whatever folder: its last part
/// and the names of its parameters. A number stands for any number, and keeps
/// the folder it counts in. `at` is a URL or a path; a single-page app's
/// route after `#` is its path.
pub fn shape(at: &str) -> String {
    let at = match at.split_once('#') {
        Some((_, route)) if route.starts_with(['/', '!']) => route.trim_start_matches('!'),
        Some((before, _)) => before,
        None => at,
    };
    let at = match at.split_once("://") {
        Some((_, rest)) => rest.find(['/', '?']).map_or("/", |i| &rest[i..]),
        None => at,
    };
    let (path, query) = at.split_once('?').unwrap_or((at, ""));
    let mut parts = path.rsplit('/').filter(|p| !p.is_empty());
    let numbered = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let last = parts.next().unwrap_or_default();
    let tail = if numbered(last) {
        format!("{}/{{n}}", parts.next().unwrap_or_default())
    } else {
        last.to_string()
    };
    let mut names: Vec<&str> = query
        .split('&')
        .map(|pair| pair.split_once('=').map_or(pair, |(name, _)| name))
        .filter(|name| !name.is_empty())
        .collect();
    names.sort_unstable();
    names.dedup();
    format!("{tail}?{}", names.join("&"))
}

/// Remember that `method url` was reached from the page at `from`, which is
/// empty for a start.
pub fn reached(shared: &Shared, from: &str, method: &str, url: &str, way: Way) {
    // A replaced project's crawl adds nothing to the opened one.
    if shared.scan.fenced(None) {
        return;
    }
    let slot = slot(shared);
    let mut places = slot.0.lock();
    let from = (!from.is_empty()).then(|| key("GET", from));
    let depth = match &from {
        Some(from) => places.get(from).map_or(0, |p| p.depth) + 1,
        None => 0,
    };
    let place = key(method, url);
    let room = places.len() < MAX_PLACES;
    match places.get_mut(&place) {
        Some(known) if known.depth > depth => *known = Place { depth, from, way },
        None if room => {
            places.insert(place, Place { depth, from, way });
        }
        _ => {}
    }
}

/// Forget the places on the servers of `starts`: a new crawl begins there, and
/// what an earlier one was given to start from may be deep in this one.
pub(crate) fn forget(shared: &Shared, starts: &[String]) {
    let slot = slot(shared);
    (slot.0.lock()).retain(|place, _| !on_server_of(place, starts));
}

/// Whether a place ([`key`]) is on the server of one of `urls`.
pub(crate) fn on_server_of(place: &str, urls: &[String]) -> bool {
    let at = place.split_once(' ').map_or(place, |(_, at)| at);
    (urls.iter()).any(|url| {
        at.strip_prefix(crate::net::origin_key(url).as_str())
            .is_some_and(|path| path.starts_with('/'))
    })
}

/// What is known of `method url`.
pub fn place(shared: &Shared, method: &str, url: &str) -> Option<Place> {
    let slot = slot(shared);
    let places = slot.0.lock();
    places.get(&key(method, url)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shape_is_the_same_in_any_folder() {
        assert_eq!(
            shape("/a/item?id=1&b=2"),
            shape("http://a.test/x/y/item?b=9&id=7")
        );
        assert_eq!(shape("/socket.io/"), shape("/contact/socket.io"));
        assert_eq!(shape("/products/17"), shape("/products/4"));
        assert_ne!(shape("/products/17"), shape("/users/17"));
        assert_ne!(shape("/item?id=1"), shape("/item?page=1"));
        assert_eq!(shape("http://a.test/#/basket"), shape("/basket"));
        assert_eq!(shape("http://a.test/help#top"), shape("/help"));
    }

    #[test]
    fn a_place_keeps_the_shortest_way_to_it() {
        let shared = Shared::in_memory();
        reached(&shared, "", "GET", "http://a.test/", Way::Start);
        reached(
            &shared,
            "http://a.test/",
            "GET",
            "http://a.test/list?page=1",
            Way::Link,
        );
        reached(
            &shared,
            "http://a.test/list?page=2",
            "GET",
            "http://a.test/item?id=7",
            Way::Link,
        );
        reached(
            &shared,
            "http://a.test/list?page=1",
            "POST",
            "http://a.test/item",
            Way::Form,
        );
        let item = place(&shared, "GET", "http://a.test:80/item?id=9#x").unwrap();
        assert_eq!((item.depth, item.way), (2, Way::Link));
        assert_eq!(item.from.as_deref(), Some("GET http://a.test/list?page"));
        assert_eq!(
            place(&shared, "POST", "http://a.test/item").unwrap().depth,
            2
        );
        // A shorter way takes over; a longer one does not.
        reached(
            &shared,
            "http://a.test/",
            "GET",
            "http://a.test/item?id=1",
            Way::Click,
        );
        reached(
            &shared,
            "http://a.test/item?id=1",
            "GET",
            "http://a.test/list?page=3",
            Way::Link,
        );
        assert_eq!(
            place(&shared, "GET", "http://a.test/item?id=1")
                .unwrap()
                .depth,
            1
        );
        assert_eq!(
            place(&shared, "GET", "http://a.test/list?page=1")
                .unwrap()
                .depth,
            1
        );
        assert_eq!(place(&shared, "GET", "http://a.test/none"), None);
    }
}
