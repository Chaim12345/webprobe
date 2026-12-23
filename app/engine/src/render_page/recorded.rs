//! What the project has recorded for the addresses a page loads.
//!
//! A drawn page fetches nothing, but its style sheets, pictures and fonts
//! are often in the history already, from when it was browsed. The request
//! guard asks here before it refuses a request.

use std::cmp::Reverse;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use webprobe_session::history::{Cursor, ProxyHistory};
use webprobe_support::hist::{HistEntry, Listed};

use super::{MAX_BODY, MAX_SIDE, Page};
use crate::net::{Shared, history_host};

/// Rows read under the history's lock at a time: proxy threads wait for it.
const SLICE: usize = 2000;
/// What one page may ask for, and be given.
const MAX_ASKED: usize = 500;
const MAX_GIVEN: usize = 24 * 1024 * 1024;

/// The session whose recorded responses a page may be drawn with.
#[derive(Clone)]
pub struct History(Arc<Shared>);

impl History {
    pub fn of(shared: &Arc<Shared>) -> Self {
        Self(shared.clone())
    }
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("History")
    }
}

/// Answers a page's request from what is recorded.
pub(super) trait Recorded {
    /// The whole stored response for `url`.
    fn answer(&mut self, url: &str) -> Option<Vec<u8>>;
}

/// Has nothing recorded.
#[cfg(test)]
pub(super) struct Nothing;

#[cfg(test)]
impl Recorded for Nothing {
    fn answer(&mut self, _url: &str) -> Option<Vec<u8>> {
        None
    }
}

/// Where a response is kept: what was browsed, or what the crawl requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Table {
    Proxy,
    Crawl,
}

const TABLES: [Table; 2] = [Table::Proxy, Table::Crawl];

impl Table {
    fn of(self, shared: &Shared) -> &ProxyHistory {
        match self {
            Table::Proxy => &shared.history,
            Table::Crawl => &shared.crawl.items,
        }
    }
}

/// One recorded response. Ids start anew with another project, so it names
/// the load it belongs to as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Found {
    table: Table,
    load: u64,
    id: u64,
}

/// What a page asked for, and what it got: a picture is as good as new for
/// as long as the answers would be the same.
pub(super) type Asked = Vec<(String, Option<Found>)>;

struct Entry {
    url: u64,
    at: u64,
    found: Found,
}

/// The usable responses by address, read from the history as it grows. It
/// holds a few numbers per response and is dropped with the browser.
#[derive(Default)]
pub(super) struct Index {
    entries: Vec<Entry>,
    read: [(Cursor, u64); 2],
}

fn hash(url: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    url.hash(&mut hasher);
    hasher.finish()
}

/// The address a recorded request was for, from what the row already says.
pub fn url_of(e: &(impl Listed + ?Sized)) -> String {
    let path = e.path();
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    // A browser writes hosts in lower case.
    format!("{}{}", history_host(e).to_ascii_lowercase(), path)
}

impl Page {
    /// The page a recorded exchange brought, to be drawn for a desktop
    /// screen without its scripts; None when it has no response.
    pub fn recorded(shared: &Arc<Shared>, e: &HistEntry) -> Option<Page> {
        Some(Page {
            response: e.resp_raw.as_ref()?.to_vec(),
            url: Some(url_of(e)),
            at: Some(e.ts),
            history: Some(History::of(shared)),
            scripts: false,
            width: 1280,
            max_side: MAX_SIDE,
        })
    }
}

/// Whether a page can be given this response: a plain, complete GET. The
/// Scanner's own rows are left out, since they answer altered requests.
fn usable(table: Table, e: &(impl Listed + ?Sized)) -> bool {
    e.method() == "GET"
        && e.status().starts_with("200")
        && e.has_response()
        && (table == Table::Crawl || e.source().is_proxy())
}

impl Index {
    /// Take in what was recorded since the last time.
    pub(super) fn follow(&mut self, history: &History) {
        for (table, read) in TABLES.into_iter().zip(&mut self.read) {
            let held = table.of(&history.0);
            let load = held.loads();
            if read.1 != load {
                *read = (Cursor::default(), load);
                self.entries.retain(|e| e.found.table != table);
            }
            while held.unread(&read.0) != Some(0) {
                let new = held.read_some(&mut read.0, SLICE, |e| {
                    usable(table, e).then(|| Entry {
                        url: hash(&url_of(e)),
                        at: e.ts,
                        found: Found {
                            table,
                            load,
                            id: e.id,
                        },
                    })
                });
                match new {
                    Some(new) => self.entries.extend(new),
                    // Rows were removed: read again from the start.
                    None => self.entries.retain(|e| e.found.table != table),
                }
            }
        }
    }

    /// The response for `url` recorded nearest to `near`, or the newest.
    pub(super) fn find(&self, url: &str, near: Option<u64>) -> Option<Found> {
        let url = hash(url);
        self.entries
            .iter()
            .filter(|e| e.url == url)
            .min_by_key(|e| {
                let away = near.map_or(u64::MAX - e.at, |near| near.abs_diff(e.at));
                (away, Reverse(e.found.id))
            })
            .map(|e| e.found)
    }
}

/// The recorded responses, as one page is given them.
pub(super) struct Lookup<'a> {
    index: &'a Index,
    history: Option<&'a History>,
    near: Option<u64>,
    asked: Asked,
    given: usize,
    /// It asked for more than is kept track of.
    overflowed: bool,
}

impl<'a> Lookup<'a> {
    pub(super) fn new(index: &'a Index, history: Option<&'a History>, near: Option<u64>) -> Self {
        Self {
            index,
            history,
            near,
            asked: Vec::new(),
            given: 0,
            overflowed: false,
        }
    }

    /// What was asked for, or None when that was too much to go by.
    pub(super) fn into_asked(self) -> Option<Asked> {
        (!self.overflowed).then_some(self.asked)
    }
}

impl Recorded for Lookup<'_> {
    fn answer(&mut self, url: &str) -> Option<Vec<u8>> {
        let history = self.history?;
        if self.asked.len() >= MAX_ASKED {
            self.overflowed = true;
            return None;
        }
        let found = self.index.find(url, self.near);
        self.asked.push((url.to_string(), found));
        let found = found?;
        let row = found.table.of(&history.0).row(found.id)?;
        // The index goes by a hash, and the row may have been edited since.
        if !usable(found.table, &row) || url_of(&row) != url {
            return None;
        }
        let response = row.resp_raw.as_ref()?;
        let size = response.len();
        // A little over the body's limit, for the head.
        if size > MAX_BODY + 64 * 1024 || self.given + size > MAX_GIVEN {
            return None;
        }
        self.given += size;
        Some(response.to_vec())
    }
}

/// Recorded rows for tests.
#[cfg(test)]
pub(super) mod testing {
    use super::*;

    pub(crate) fn row(id: u64, at: u64, url: &str, content_type: &str, body: &str) -> HistEntry {
        let (host, path) = url
            .strip_prefix("http://")
            .and_then(|rest| rest.split_once('/'))
            .expect("an http URL with a path");
        let (host, port) = host.split_once(':').unwrap_or((host, "80"));
        HistEntry {
            id,
            ts: at,
            method: "GET".into(),
            host: host.into(),
            port: port.parse().unwrap(),
            path: format!("/{path}"),
            status: "200".into(),
            resp_raw: Some(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
                .into(),
            ),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::row;
    use super::*;
    use webprobe_support::hist::HistSource;

    const CSS: &str = "http://a.test/x.css";

    /// What a page is given for `url`, as text.
    fn given(shared: &Arc<Shared>, url: &str, near: Option<u64>) -> Option<String> {
        let history = History::of(shared);
        let mut index = Index::default();
        index.follow(&history);
        let mut lookup = Lookup::new(&index, Some(&history), near);
        let response = lookup.answer(url)?;
        let text = String::from_utf8(response).unwrap();
        text.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
    }

    #[test]
    fn the_response_recorded_nearest_to_the_page_is_used() {
        let shared = Shared::in_memory();
        for (id, at, body) in [(1, 100, "old"), (2, 200, "then"), (3, 900, "new")] {
            shared.history.push(row(id, at, CSS, "text/css", body));
        }
        assert_eq!(given(&shared, CSS, Some(210)).as_deref(), Some("then"));
        assert_eq!(given(&shared, CSS, None).as_deref(), Some("new"));
        assert_eq!(given(&shared, "http://a.test/x.css?v=2", None), None);
        assert_eq!(given(&shared, "https://a.test/x.css", None), None);
    }

    #[test]
    fn only_plain_complete_gets_that_were_browsed_or_crawled_are_used() {
        let shared = Shared::in_memory();
        let mut post = row(1, 1, "http://a.test/post", "text/css", "x");
        post.method = "POST".into();
        let mut unchanged = row(2, 1, "http://a.test/304", "text/css", "");
        unchanged.status = "304".into();
        let mut scan = row(3, 1, "http://a.test/scan", "text/css", "x");
        scan.source = HistSource::Scanner;
        let crawled = row(1, 1, "http://a.test/crawled", "text/css", "yes");
        shared.history.extend([post, unchanged, scan]);
        shared.crawl.items.push(crawled);
        for path in ["post", "304", "scan"] {
            let url = format!("http://a.test/{path}");
            assert_eq!(given(&shared, &url, None), None, "{path}");
        }
        assert_eq!(
            given(&shared, "http://a.test/crawled", None).as_deref(),
            Some("yes")
        );
    }

    #[test]
    fn the_index_follows_new_rows_removals_and_another_project() {
        let shared = Shared::in_memory();
        let history = History::of(&shared);
        let mut index = Index::default();
        shared.history.push(row(1, 1, CSS, "text/css", "a"));
        index.follow(&history);
        let first = index.find(CSS, None).expect("recorded");
        shared.history.push(row(2, 2, CSS, "text/css", "b"));
        index.follow(&history);
        assert_eq!(index.entries.len(), 2);
        assert_ne!(index.find(CSS, None), Some(first));
        shared.history.retain(|e| e.id != 2);
        index.follow(&history);
        assert_eq!(index.find(CSS, None), Some(first));
        // The same id in another project is another response.
        shared
            .history
            .replace_all([row(1, 1, CSS, "text/css", "c")]);
        index.follow(&history);
        assert_eq!(index.entries.len(), 1);
        assert_ne!(index.find(CSS, None), Some(first));
    }

    #[test]
    fn a_page_that_asks_for_too_much_is_given_no_more() {
        let shared = Shared::in_memory();
        let history = History::of(&shared);
        let index = Index::default();
        let mut lookup = Lookup::new(&index, Some(&history), None);
        for i in 0..MAX_ASKED {
            lookup.answer(&format!("http://a.test/{i}"));
        }
        assert!(!lookup.overflowed);
        lookup.answer("http://a.test/more");
        assert!(lookup.into_asked().is_none());
    }
}
