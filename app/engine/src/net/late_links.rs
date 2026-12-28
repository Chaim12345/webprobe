//! Addresses that only an attacked page names (#2259): an error page, a
//! debug link, what a changed value unlocks. While a scan audits what its
//! crawl found, the answers are read for links the crawl never saw.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use webprobe_crawl::crawl::{crawl_links, location_key};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::{HistEntry, SendContext, Shared, origin_key};

/// The most addresses one audit gives back to its crawl.
const MOST_LINKS: usize = 100;
/// The most answers remembered as read.
const MOST_ANSWERS: usize = 100_000;
/// A larger answer is not read for links.
const LARGEST_ANSWER: usize = 512 * 1024;
/// The shortest run of letters and digits that tells an attack's text.
const SHORTEST_WORD: usize = 4;

/// An address an answer named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LateLink {
    pub origin: String,
    /// The path, with its query.
    pub link: String,
    /// The page whose answer to an attack named it, as the crawl knows that
    /// page: its method, and its address.
    pub method: String,
    pub from: String,
}

#[derive(Default)]
struct Watch {
    /// The places the crawl saw, fetched or not: a link it left out, for its
    /// depth or its number, stays out.
    known: HashSet<String>,
    /// The answers read, so that one seen many times is read once.
    answers: HashSet<u64>,
    found: Vec<LateLink>,
}

/// The watch of each scan, by its store of submitted input: the runs that
/// audit items side by side share their scan's.
#[derive(Clone, Default)]
struct Slot(Arc<Mutex<HashMap<usize, Arc<Mutex<Watch>>>>>);

fn scan_of(run: &webprobe_scan_state::scan_run::TaskRun) -> usize {
    Arc::as_ptr(&run.stored) as usize
}

fn origin(https: bool, host: &str, port: u16) -> String {
    let service = webprobe_support::ext::HttpService::new(host, port, https);
    origin_key(&service.origin())
}

/// A place: its origin, path and parameter names.
fn place(origin: &str, path: &str) -> String {
    format!("{origin}{}", location_key(path))
}

/// The answers to a scan's audit are read for links while this lives.
pub(crate) struct Watching<'a> {
    shared: &'a Shared,
    scan: usize,
}

/// Watch the audit of `items`, all that the crawl of this run brought.
pub(crate) fn watch<'a>(shared: &'a Shared, items: &[HistEntry]) -> Watching<'a> {
    let mut known = HashSet::new();
    for e in items {
        let origin = origin(e.https, &e.host, e.port);
        known.insert(place(&origin, &e.path));
        if let Some(resp) = &e.resp_raw {
            let links = crawl_links(&origin, &e.path, resp);
            known.extend(links.iter().map(|link| place(&origin, link)));
        }
    }
    let scan = scan_of(&shared.scan.run());
    let slot: Slot = shared.tool_state.get_or_insert();
    let watch = Watch {
        known,
        ..Default::default()
    };
    slot.0.lock().insert(scan, Arc::new(Mutex::new(watch)));
    Watching { shared, scan }
}

impl Watching<'_> {
    /// The links found; the watch ends.
    pub(crate) fn take(self) -> Vec<LateLink> {
        let slot: Slot = self.shared.tool_state.get_or_insert();
        let watch = slot.0.lock().remove(&self.scan);
        watch
            .map(|w| std::mem::take(&mut w.lock().found))
            .unwrap_or_default()
    }
}

impl Drop for Watching<'_> {
    fn drop(&mut self) {
        let slot: Slot = self.shared.tool_state.get_or_insert();
        slot.0.lock().remove(&self.scan);
    }
}

/// The method and the target of a request.
fn asks(request: &[u8]) -> (String, String) {
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("GET").to_string();
    (method, parts.next().unwrap_or("/").to_string())
}

/// The words of a request, as sent and decoded, in lower case.
fn words(request: &[u8]) -> HashSet<String> {
    let text = String::from_utf8_lossy(request).to_ascii_lowercase();
    let decoded = util::url_decode(&text).to_ascii_lowercase();
    [text, decoded]
        .iter()
        .flat_map(|t| t.split(|c: char| !c.is_alphanumeric()))
        .filter(|w| w.len() >= SHORTEST_WORD)
        .map(str::to_string)
        .collect()
}

/// The special characters in the target and the body of a request, decoded.
fn specials(request: &[u8]) -> HashSet<char> {
    let head = util::parse_http(request).head_len.min(request.len());
    let body = String::from_utf8_lossy(&request[head..]);
    let text = format!("{} {body}", asks(request).1);
    util::url_decode(&text)
        .chars()
        .filter(|c| !c.is_alphanumeric() && !"/.-_~?&=:".contains(*c))
        .collect()
}

/// What tells a link that repeats the attack from one that the page has.
struct Attack {
    words: Vec<String>,
    /// Special characters the attack brought in.
    marks: HashSet<char>,
}

impl Attack {
    fn of(request: &[u8], original: &[u8]) -> Self {
        let before = words(original);
        let mut marks = specials(request);
        for c in specials(original) {
            marks.remove(&c);
        }
        // A `+` in a query reads as a space.
        marks.remove(&' ');
        Attack {
            words: words(request).difference(&before).cloned().collect(),
            marks,
        }
    }

    fn is_in(&self, link: &str) -> bool {
        let link = link.to_ascii_lowercase();
        let decoded = util::url_decode(&link).to_ascii_lowercase();
        decoded.contains(|c: char| self.marks.contains(&c))
            || (self.words.iter())
                .any(|w| link.contains(w.as_str()) || decoded.contains(w.as_str()))
    }
}

/// Whether a path has characters that no page of an application is called by.
fn is_odd(link: &str) -> bool {
    let path = util::url_decode(link.split('?').next().unwrap_or_default());
    path.contains(|c: char| c.is_control() || "'\"<>`{}|\\ ".contains(c))
}

/// Read the answer to a request an audit made.
pub(super) fn read(
    shared: &Shared,
    ctx: &SendContext,
    (https, host, port): (bool, &str, u16),
    request: &[u8],
    resp: &[u8],
) {
    let Some(audited) = &ctx.audited else { return };
    if resp.is_empty() || resp.len() > LARGEST_ANSWER {
        return;
    }
    let scan = match &ctx.task_run {
        Some(run) => scan_of(&run.0),
        None => scan_of(&shared.scan.run()),
    };
    let slot: Slot = shared.tool_state.get_or_insert();
    let watch = slot.0.lock().get(&scan).cloned();
    let Some(watch) = watch.filter(|w| w.lock().found.len() < MOST_LINKS) else {
        return;
    };
    // A changed path moves what relative links lead to, and what the server
    // makes of it is mostly its page for nothing found.
    let asked = asks(request).1;
    let (method, page) = asks(audited.request());
    let path = |t: &str| t.split('?').next().unwrap_or_default().to_string();
    let at = path(&asked);
    let answered = util::parse_http(resp);
    // An error page is read: it may name what the application hides.
    if matches!(answered.status.trim(), "404" | "410") || at != path(&page) {
        return;
    }
    let origin = origin(https, host, port);
    let body = &resp[answered.head_len.min(resp.len())..];
    // An answer without a body is a redirect, told by its address.
    let answer = (!body.is_empty()).then(|| {
        let mut hasher = DefaultHasher::new();
        (&origin, &at, body).hash(&mut hasher);
        hasher.finish()
    });
    if answer.is_some_and(|a| watch.lock().answers.contains(&a)) {
        return;
    }
    let mut links: Vec<(String, String)> = crawl_links(&origin, &asked, resp)
        .into_iter()
        .filter(|link| !is_odd(link))
        .map(|link| (place(&origin, &link), link))
        .collect();
    links.retain({
        let watch = watch.lock();
        move |(place, _)| !watch.known.contains(place)
    });
    let new = links.len();
    if new > 0 {
        let attack = Attack::of(request, audited.request());
        links.retain(|(_, link)| !attack.is_in(link));
    }
    let mut watch = watch.lock();
    // The same page may show a link left out here to an attack that does not
    // have its text: it is read again then.
    if links.len() == new && watch.answers.len() < MOST_ANSWERS {
        watch.answers.extend(answer);
    }
    for (place, link) in links {
        if watch.found.len() < MOST_LINKS && watch.known.insert(place) {
            watch.found.push(LateLink {
                origin: origin.clone(),
                link,
                method: method.clone(),
                from: format!("{origin}{page}"),
            });
        }
    }
}
