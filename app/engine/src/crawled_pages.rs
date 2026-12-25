//! The pages a crawl loaded (#2099): address, title, how the crawl got there,
//! the requests the page made and, from a browser that renders, its DOM and a
//! picture. The site map shows them on a page's row, and the project keeps
//! them.
//!
//! A page is known by its address, not by an item of the site map: a scan
//! keeps one item for each address from the crawl without a browser and the
//! one with, so a page's item can be the other crawl's.
//!
//! The DOM and the picture are in the body store, not on the heap, and
//! limited in all ([`MAX_BODIES`]): past it the oldest pages lose theirs and
//! keep the rest.

use std::io::{Read as _, Write as _};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use webprobe_support::body::Body;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::net::Shared;

/// The most a project keeps of DOM (packed) and pictures.
pub const MAX_BODIES: usize = 64 << 20;
/// The most pages; past it the oldest go.
pub const MAX_PAGES: usize = 10_000;
/// The most of one page's DOM, in UTF-16 units as the browser counts.
pub const MAX_DOM: usize = 1 << 20;
/// The largest picture that is kept.
const MAX_PICTURE: usize = 4 << 20;
/// The most requests of one page.
pub const MAX_REQUESTS: usize = 500;

/// How a crawl came to a page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    /// The crawl began there.
    Start,
    #[default]
    Link,
    Form,
    Click,
    /// A script or an event handler of the page named it.
    Script,
    Robots,
    Sitemap,
    /// A way a later version knows.
    #[serde(other)]
    Other,
}

impl Way {
    pub fn label(self) -> &'static str {
        match self {
            Way::Start => "Start URL",
            Way::Link => "Link",
            Way::Form => "Submitted form",
            Way::Click => "Clicked control",
            Way::Script => "Script",
            Way::Robots => "robots.txt",
            Way::Sitemap => "sitemap.xml",
            Way::Other => "Other",
        }
    }
}

/// One request a page made while it loaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    pub method: String,
    pub url: String,
    /// Empty when no response came.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
}

/// Bytes in the project as Base64, and in the body store while it is open.
mod bytes {
    use super::{Body, util};
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(body: &Option<Body>, s: S) -> Result<S::Ok, S::Error> {
        match body {
            Some(body) => s.serialize_str(&util::b64_encode(body)),
            None => s.serialize_none(),
        }
    }

    /// Text that is no Base64 is no body: the page keeps the rest.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Body>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        Ok(text.and_then(|t| util::b64_decode(&t).ok()).map(Body::from))
    }
}

/// A page a crawl loaded.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CrawledPage {
    /// Where the browser was once the page had loaded, `#fragment` included.
    pub url: String,
    /// The address the crawl asked for, when that led to another one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asked: String,
    #[serde(default)]
    pub title: String,
    /// Unix seconds.
    #[serde(default)]
    pub at: u64,
    #[serde(default)]
    pub way: Way,
    /// The page it was found on; empty for a start URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<PageRequest>,
    /// Requests past [`MAX_REQUESTS`], counted only.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_requests: usize,
    /// The DOM after loading, deflated ([`Self::dom`]).
    #[serde(default, with = "bytes", skip_serializing_if = "Option::is_none")]
    packed_dom: Option<Body>,
    /// The DOM was longer than [`MAX_DOM`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dom_cut: bool,
    /// The picture (JPEG).
    #[serde(default, with = "bytes", skip_serializing_if = "Option::is_none")]
    pub picture: Option<Body>,
    /// It had a DOM or a picture, which went to keep within [`MAX_BODIES`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bodies_dropped: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl CrawledPage {
    pub fn new(url: &str, title: &str) -> Self {
        Self {
            url: url.to_string(),
            title: title.to_string(),
            at: util::now_secs(),
            ..Self::default()
        }
    }

    /// Keep `html` as the page's DOM; `cut` when it is not all of it.
    pub fn set_dom(&mut self, html: &str, cut: bool) {
        let mut packer = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
        let packed = packer
            .write_all(html.as_bytes())
            .and_then(|()| packer.finish());
        self.packed_dom = packed.ok().map(Body::from);
        self.dom_cut = cut;
    }

    pub fn set_picture(&mut self, jpeg: Vec<u8>) {
        self.picture = (jpeg.len() <= MAX_PICTURE).then(|| Body::from(jpeg));
    }

    pub fn has_dom(&self) -> bool {
        self.packed_dom.is_some()
    }

    /// The DOM after loading. `None` when there is none, or when the project
    /// file's copy is damaged.
    pub fn dom(&self) -> Option<String> {
        let packed: &[u8] = self.packed_dom.as_ref()?;
        // A file from elsewhere may unpack to any size. UTF-8 takes at most
        // three bytes for one UTF-16 unit.
        let mut html = Vec::new();
        flate2::read::DeflateDecoder::new(packed)
            .take(3 * MAX_DOM as u64)
            .read_to_end(&mut html)
            .ok()?;
        Some(String::from_utf8_lossy(&html).into_owned())
    }

    /// Keep what `requests` names, up to [`MAX_REQUESTS`].
    pub fn set_requests(&mut self, requests: impl IntoIterator<Item = PageRequest>) {
        let mut requests = requests.into_iter();
        self.requests = requests.by_ref().take(MAX_REQUESTS).collect();
        self.more_requests = requests.count();
    }

    fn body_bytes(&self) -> usize {
        self.packed_dom.as_ref().map_or(0, |b| b.len())
            + self.picture.as_ref().map_or(0, |b| b.len())
    }
}

/// `url` as the site map lists it: origin and path, without the fragment.
fn address(url: &str) -> String {
    let url = url.split('#').next().unwrap_or_default();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.find(['/', '?']).map_or("/", |i| &rest[i..]);
    let slash = if path.starts_with('/') { "" } else { "/" };
    format!("{}{slash}{path}", crate::net::origin_key(url))
}

/// Whether two addresses are one but for the fragment.
pub(crate) fn same_address(a: &str, b: &str) -> bool {
    address(a) == address(b)
}

/// The address of a site map row, as [`address`] writes a page's.
pub fn row_address(https: bool, host: &str, port: u16, path: &str) -> String {
    let scheme = if https { "https" } else { "http" };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    address(&format!("{scheme}://{host}:{port}{path}"))
}

#[derive(Default)]
struct Pages {
    /// The oldest first.
    list: std::collections::VecDeque<Arc<CrawledPage>>,
    /// DOM and pictures in `list`.
    bodies: usize,
    /// Changes with every change of `list`.
    revision: u64,
}

crate::net::tool_slot!(
    /// The project's crawled pages.
    Slot(Mutex<Pages>)
);

fn slot(shared: &Shared) -> Slot {
    shared.tool_state.get_or_insert()
}

impl Pages {
    fn push(&mut self, page: CrawledPage) {
        self.bodies += page.body_bytes();
        self.list.push_back(Arc::new(page));
        while self.list.len() > MAX_PAGES {
            if let Some(gone) = self.list.pop_front() {
                self.bodies -= gone.body_bytes();
            }
        }
        for old in &mut self.list {
            if self.bodies <= MAX_BODIES {
                break;
            }
            let size = old.body_bytes();
            if size > 0 {
                let old = Arc::make_mut(old);
                old.packed_dom = None;
                old.picture = None;
                old.bodies_dropped = true;
                self.bodies -= size;
            }
        }
        self.revision += 1;
    }
}

impl CrawledPage {
    /// Whether a site map row of the page's address with `method` is the
    /// page's: a form can lead to one with POST, and the GET of that address
    /// is another thing.
    pub fn is_of(&self, method: &str) -> bool {
        let here = address(&self.url);
        let mut own = self.requests.iter().filter(|r| address(&r.url) == here);
        // A place within a loaded page is reached without a request.
        own.clone().next().is_none() && method == "GET" || own.any(|r| r.method == method)
    }
}

/// Keep a page a crawl loaded. One of the same address, fragment included, is
/// replaced, but not by one that knows less: the crawl without a browser has
/// no DOM of the page that the browser's has.
pub fn keep(shared: &Shared, page: CrawledPage) {
    // #1482: a replaced project's crawl adds nothing to the opened one.
    if shared.scan.fenced(None) {
        return;
    }
    let slot = slot(shared);
    let mut pages = slot.lock();
    if let Some(at) = pages.list.iter().position(|old| old.url == page.url) {
        if pages.list[at].body_bytes() > 0 && page.body_bytes() == 0 {
            return;
        }
        if let Some(old) = pages.list.remove(at) {
            pages.bodies -= old.body_bytes();
        }
    }
    pages.push(page);
}

/// Every page, the oldest first.
pub fn all(shared: &Shared) -> Vec<Arc<CrawledPage>> {
    slot(shared).lock().list.iter().cloned().collect()
}

/// Changes when a page is added, replaced or loses its bodies.
pub fn revision(shared: &Shared) -> u64 {
    slot(shared).lock().revision
}

/// The pages of the site map row with `method` and `wanted`
/// ([`row_address`]): more than one when they differ in their fragment.
pub fn at(shared: &Shared, method: &str, wanted: &str) -> Vec<Arc<CrawledPage>> {
    let slot = slot(shared);
    let pages = slot.lock();
    let here = pages
        .list
        .iter()
        .filter(|page| address(&page.url) == wanted && page.is_of(method));
    here.cloned().collect()
}

/// The way from a start URL to `page`, the start first, `page` last. A page
/// that is no longer kept ends it, as does one met twice.
pub fn way_to(shared: &Shared, page: &CrawledPage) -> Vec<(Way, String)> {
    let slot = slot(shared);
    let pages = slot.lock();
    let mut steps = vec![(page.way, page.url.clone())];
    let mut from = page.from.clone();
    while !from.is_empty() && steps.iter().all(|(_, url)| *url != from) {
        let Some(before) = pages.list.iter().find(|p| p.url == from) else {
            steps.push((Way::Other, from));
            break;
        };
        steps.push((before.way, before.url.clone()));
        from = before.from.clone();
    }
    steps.reverse();
    steps
}

/// Another project's pages in place of these.
pub fn replace(shared: &Shared, list: Vec<CrawledPage>) {
    let slot = slot(shared);
    let mut pages = slot.lock();
    let revision = pages.revision + 1;
    *pages = Pages {
        revision,
        ..Pages::default()
    };
    list.into_iter().for_each(|page| pages.push(page));
}

#[cfg(test)]
#[path = "crawled_pages_crawl_tests.rs"]
mod crawl_tests;
#[cfg(test)]
#[path = "crawled_pages_measure_tests.rs"]
mod measure;

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str) -> CrawledPage {
        CrawledPage {
            url: url.into(),
            title: format!("Title of {url}"),
            ..Default::default()
        }
    }

    fn with_picture(url: &str, bytes: usize) -> CrawledPage {
        let mut page = page(url);
        page.set_picture(vec![7; bytes]);
        page
    }

    #[test]
    fn a_page_belongs_to_the_row_of_its_address() {
        let shared = Shared::in_memory();
        for url in [
            "http://Shop.test/a?x=1",
            "http://shop.test/a?x=1#two",
            "http://shop.test/a",
            "http://shop.test:8080/a?x=1",
            "https://shop.test/",
            "http://[::1]:81/v6",
        ] {
            keep(&shared, page(url));
        }
        let urls = |https, host, port, path| -> Vec<String> {
            let row = row_address(https, host, port, path);
            at(&shared, "GET", &row)
                .iter()
                .map(|p| p.url.clone())
                .collect()
        };
        assert_eq!(
            urls(false, "shop.test", 80, "/a?x=1"),
            ["http://Shop.test/a?x=1", "http://shop.test/a?x=1#two"]
        );
        assert_eq!(urls(false, "shop.test", 80, "/a"), ["http://shop.test/a"]);
        assert_eq!(
            urls(false, "shop.test", 8080, "/a?x=1"),
            ["http://shop.test:8080/a?x=1"]
        );
        assert_eq!(urls(true, "SHOP.test", 443, "/"), ["https://shop.test/"]);
        assert!(urls(false, "shop.test", 80, "/").is_empty());
        assert_eq!(urls(false, "::1", 81, "/v6"), ["http://[::1]:81/v6"]);
        // What a posted form led to is not the page of a GET.
        let mut posted = page("http://shop.test/order");
        posted.set_requests([PageRequest {
            method: "POST".into(),
            url: posted.url.clone(),
            ..Default::default()
        }]);
        keep(&shared, posted);
        let order = row_address(false, "shop.test", 80, "/order");
        assert_eq!(at(&shared, "POST", &order).len(), 1);
        assert!(at(&shared, "GET", &order).is_empty());
    }

    #[test]
    fn a_page_crawled_again_replaces_its_record_unless_it_knows_less() {
        let shared = Shared::in_memory();
        keep(&shared, page("http://h.test/"));
        let mut seen = with_picture("http://h.test/", 10);
        seen.title = "Rendered".into();
        keep(&shared, seen);
        let first = revision(&shared);
        keep(&shared, page("http://h.test/"));
        let kept = all(&shared);
        assert_eq!((kept.len(), kept[0].title.as_str()), (1, "Rendered"));
        assert_eq!(revision(&shared), first, "nothing changed");
        keep(&shared, with_picture("http://h.test/", 30));
        assert_eq!(all(&shared)[0].picture.as_ref().unwrap().len(), 30);
        assert_eq!(slot(&shared).lock().bodies, 30);
    }

    #[test]
    fn the_oldest_pages_lose_their_bodies_past_the_limit_and_keep_the_rest() {
        let shared = Shared::in_memory();
        let each = 3 << 20;
        let fits = MAX_BODIES / each;
        for n in 0..fits + 2 {
            keep(&shared, with_picture(&format!("http://h.test/{n}"), each));
        }
        let kept = all(&shared);
        assert_eq!(kept.len(), fits + 2);
        for (n, page) in kept.iter().enumerate() {
            assert_eq!(page.picture.is_none(), n < 2, "{n}");
            assert_eq!(page.bodies_dropped, n < 2, "{n}");
            assert!(page.title.starts_with("Title of"));
        }
        assert!(slot(&shared).lock().bodies <= MAX_BODIES);
        // One picture that is too large is not kept at all.
        let huge = with_picture("http://h.test/huge", MAX_PICTURE + 1);
        assert!(huge.picture.is_none());
    }

    #[test]
    fn the_way_to_a_page_is_followed_back_to_the_start() {
        let shared = Shared::in_memory();
        let step = |url: &str, way, from: &str| CrawledPage {
            way,
            from: from.into(),
            ..page(url)
        };
        keep(&shared, step("http://h.test/", Way::Start, ""));
        keep(
            &shared,
            step("http://h.test/list", Way::Link, "http://h.test/"),
        );
        let last = step("http://h.test/done", Way::Form, "http://h.test/list");
        keep(&shared, last.clone());
        assert_eq!(
            way_to(&shared, &last),
            [
                (Way::Start, "http://h.test/".to_string()),
                (Way::Link, "http://h.test/list".to_string()),
                (Way::Form, "http://h.test/done".to_string()),
            ]
        );
        // Pages that name each other, as a damaged file may have them.
        let a = step("http://h.test/a", Way::Link, "http://h.test/b");
        keep(&shared, a.clone());
        keep(
            &shared,
            step("http://h.test/b", Way::Link, "http://h.test/a"),
        );
        assert_eq!(way_to(&shared, &a).len(), 2);
        let orphan = step("http://h.test/c", Way::Click, "http://h.test/gone");
        assert_eq!(way_to(&shared, &orphan)[0].0, Way::Other);
    }

    #[test]
    fn a_page_is_saved_and_read_whole() {
        let mut page = with_picture("http://h.test/#x", 5);
        let html = "<p>caf\u{e9} \u{1f600}</p>".repeat(500);
        page.set_dom(&html, true);
        page.set_requests((0..MAX_REQUESTS + 3).map(|n| PageRequest {
            method: "GET".into(),
            url: format!("http://cdn.test/{n}"),
            status: "200".into(),
        }));
        let saved = serde_json::to_string(&page).unwrap();
        let back: CrawledPage = serde_json::from_str(&saved).unwrap();
        assert_eq!(back.dom().unwrap(), html);
        assert!(back.dom_cut);
        assert_eq!(&back.picture.as_ref().unwrap()[..], [7; 5]);
        assert_eq!((back.requests.len(), back.more_requests), (MAX_REQUESTS, 3));
        // What a page does not have is not in the file, and a page of
        // another version still opens.
        let plain = serde_json::to_string(&super::CrawledPage::default()).unwrap();
        assert!(
            !plain.contains("dom") && !plain.contains("picture"),
            "{plain}"
        );
        let later = r#"{"url":"http://h.test/","way":"teleport","picture":"***","new":1}"#;
        let later: CrawledPage = serde_json::from_str(later).unwrap();
        assert_eq!((later.way, later.picture.is_none()), (Way::Other, true));
        // A damaged DOM is none.
        let broken = r#"{"url":"u","packed_dom":"/////w=="}"#;
        let broken: CrawledPage = serde_json::from_str(broken).unwrap();
        assert!(broken.has_dom() && broken.dom().is_none());
    }
}
