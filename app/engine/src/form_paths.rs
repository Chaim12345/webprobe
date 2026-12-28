//! Which form led to which request (#2259). The crawls write it down; the
//! audit reads it to send a form again before a request that only works after
//! it (scan/page_path.rs).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use webprobe_session::history::Which;
use webprobe_support::sync::Mutex;

use crate::net::{HistEntry, Shared};

/// The most forms told for one request, and the furthest way back to them.
const MOST_FORMS: usize = 2;
const FURTHEST: usize = 8;
/// The most places kept.
const MOST_PLACES: usize = 50_000;

type Place = Arc<str>;

/// The place that led to a place, where a form was sent on the way.
#[derive(Clone, Default)]
struct LedFrom(Arc<Mutex<HashMap<Place, Place>>>);

fn slot(shared: &Shared) -> LedFrom {
    shared.tool_state.get_or_insert()
}

pub(crate) fn url_of(e: &HistEntry) -> String {
    let service = webprobe_support::ext::HttpService::new(&e.host, e.port, e.https);
    format!("{}{}", service.origin(), e.path)
}

/// The name of the place `e` asks for.
pub(crate) fn place_of(e: &HistEntry) -> Place {
    crate::site_graph::key(&e.method, &url_of(e))
}

/// Remember that the request `from` (method and address) led to `to`. The
/// first way found stays.
pub(crate) fn led(shared: &Shared, from: (&str, &str), to: (&str, &str)) {
    if shared.scan.fenced(None) {
        return;
    }
    let (from, to) = (
        crate::site_graph::key(from.0, from.1),
        crate::site_graph::key(to.0, to.1),
    );
    let slot = slot(shared);
    let mut led_from = slot.0.lock();
    if from != to && led_from.len() < MOST_PLACES {
        led_from.entry(to).or_insert(from);
    }
}

/// [`led`], for two requests the crawl made.
pub(crate) fn led_to(shared: &Shared, from: &HistEntry, method: &str, url: &str) {
    led(shared, (&from.method, &url_of(from)), (method, url));
}

/// A new crawl from `starts` begins: what is known of their servers is old.
pub(crate) fn forget(shared: &Shared, starts: &[String]) {
    (slot(shared).0.lock()).retain(|place, _| !crate::site_graph::on_server_of(place, starts));
}

/// The forms that led to `e`, the nearest first; none when no form did.
pub(crate) fn forms_before(shared: &Shared, e: &HistEntry) -> Vec<HistEntry> {
    let slot = slot(shared);
    let place = place_of(e);
    let forms: Vec<Place> = {
        let led_from = slot.0.lock();
        let mut seen = HashSet::from([place.clone()]);
        std::iter::successors(led_from.get(&place), |p| led_from.get(*p))
            .take(FURTHEST)
            .take_while(|p| seen.insert((*p).clone()))
            .filter(|p| !p.starts_with("GET "))
            .take(MOST_FORMS)
            .cloned()
            .collect()
    };
    let mut out = Vec::new();
    for form in forms {
        let method = form.split(' ').next().unwrap_or_default();
        let recorded = shared.crawl.items.select(Which::All, |row| {
            row.method() == method && row.host().eq_ignore_ascii_case(&e.host)
        });
        // The one that was filled in, where it was also sent empty.
        let sent = (recorded.iter())
            .filter(|r| place_of(r) == form)
            .max_by_key(|r| r.req_raw.len());
        match sent {
            Some(sent) => out.push((**sent).clone()),
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(method: &str, path: &str, body: &str) -> HistEntry {
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: app.test\r\n\r\n{body}");
        HistEntry {
            method: method.into(),
            host: "app.test".into(),
            port: 80,
            path: path.into(),
            req_raw: raw.into_bytes().into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_forms_on_the_way_are_found_nearest_first() {
        let shared = Shared::in_memory();
        let url = |path: &str| format!("http://app.test{path}");
        let (one, two, three) = (url("/one"), url("/two"), url("/three"));
        shared.add_crawl_items([item("POST", "/one", ""), item("POST", "/one", "a=filled")]);
        shared.add_crawl_items([item("POST", "/two", "b=1"), item("GET", "/two", "")]);
        led(&shared, ("GET", &one), ("POST", &one));
        led(&shared, ("POST", &one), ("GET", &two));
        // A later way does not replace the first.
        led(&shared, ("GET", &url("/")), ("GET", &two));
        led(&shared, ("GET", &two), ("POST", &two));
        led(&shared, ("POST", &two), ("GET", &three));
        // A way back does not go round for ever.
        led(&shared, ("GET", &three), ("GET", &one));
        let of = |method: &str, path: &str| -> Vec<String> {
            (forms_before(&shared, &item(method, path, "")).iter())
                .map(|e| String::from_utf8(e.req_raw.to_vec()).unwrap())
                .map(|raw| raw.replace(" HTTP/1.1\r\nHost: app.test\r\n\r\n", " "))
                .collect()
        };
        assert_eq!(of("GET", "/three"), ["POST /two b=1", "POST /one a=filled"]);
        assert_eq!(of("POST", "/two"), ["POST /one a=filled"]);
        assert!(of("GET", "/other").is_empty());
        forget(&shared, &[url("/start")]);
        assert!(of("GET", "/three").is_empty());
    }
}
