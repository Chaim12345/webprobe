//! Which crawled item is audited next (#2259): one that has parameters (a
//! number in the path is one), then one that did not answer with an error, then
//! the one that adds the most parameters not tested yet (one with more than
//! [`FORM`] waits for the others, the smallest first), then one near a
//! finding, then one that changes state, then the one closest to a start. It
//! is asked again after every item, so what one item shows moves others on.

use std::cmp::Reverse;
use std::collections::HashSet;

use crate::net::HistEntry;
use webprobe_support::issues::ScanIssue;
use webprobe_support::util;

/// A parameter as the queue counts it: the last part of the path, numbers
/// blanked, and the name.
type Tested = (String, String);

/// The most parameters an ordinary form has. The audit takes as long as the
/// parameters are many, so a request with 18 of them, found by guessing the
/// filters of a list, kept every other page waiting (Juice Shop: four lists
/// took nearly half the requests of the first ten minutes).
const FORM: usize = 6;

/// Where a request that adds `new` parameters comes: up to [`FORM`] the more
/// the better, then the fewer, and one that adds none last.
fn gain(new: usize) -> (u8, Reverse<usize>) {
    match new {
        0 => (0, Reverse(0)),
        1..=FORM => (2, Reverse(FORM - new)),
        _ => (1, Reverse(new)),
    }
}

struct Waiting {
    entry: HistEntry,
    attacked: bool,
    has_parameters: bool,
    /// It has parameters, or its page is no error page: `/orders` where only
    /// `/orders/1` exists has little to attack.
    promising: bool,
    /// What auditing it tests. One name "" for an item without parameters.
    tests: Vec<Tested>,
    folder: String,
    changes_state: bool,
    depth: u32,
}

pub(super) struct AuditQueue {
    waiting: Vec<Waiting>,
    covered: HashSet<Tested>,
    /// Folders and parameter names with a finding.
    near: HashSet<String>,
    /// Requests given whole keep the order given.
    ranked: bool,
}

/// The names of what `e` gives values to. A number in the path has the part
/// before it for a name, with its slash.
fn parameter_names(e: &HistEntry) -> Vec<String> {
    let pairs = |text: &str| -> Vec<String> {
        (text.split('&'))
            .map(|p| p.split('=').next().unwrap_or_default().to_string())
            .filter(|name| !name.is_empty())
            .collect()
    };
    let mut names = e
        .path
        .split_once('?')
        .map_or_else(Vec::new, |(_, q)| pairs(q));
    let head = util::parse_http(&e.req_raw);
    let body = &e.req_raw[head.head_len.min(e.req_raw.len())..];
    let kind = util::get_header(&head.headers, "Content-Type").unwrap_or_default();
    if kind.contains("json") {
        if let Ok(serde_json::Value::Object(object)) = serde_json::from_slice(body) {
            names.extend(object.keys().cloned());
        }
        // Every request of a GraphQL API has the same three: what it tests is
        // its operation.
        names.extend(super::graphql_operation_sent(&e.path, body));
    } else if kind.contains("x-www-form-urlencoded") {
        names.extend(pairs(&String::from_utf8_lossy(body)));
    }
    let path = e.path.split('?').next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').collect();
    names.extend(
        (parts.windows(2))
            .filter(|pair| is_number(pair[1]))
            .map(|pair| format!("/{}", pair[0])),
    );
    names.sort_unstable();
    names.dedup();
    names
}

fn is_number(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
}

/// The folder of `e`'s path, and its last part with numbers blanked.
pub(super) fn folder_and_tail(e: &HistEntry) -> (String, String) {
    let path = e.path.split('?').next().unwrap_or_default();
    let path = path.strip_suffix('/').unwrap_or(path);
    let (folder, tail) = path.rsplit_once('/').unwrap_or(("", path));
    let tail = if is_number(tail) { "{n}" } else { tail };
    (format!("{}:{}{folder}/", e.host, e.port), tail.to_string())
}

impl AuditQueue {
    /// `planned` items with whether each is attacked, and the steps from a
    /// start to each.
    pub(super) fn new(
        planned: Vec<(HistEntry, bool)>,
        ranked: bool,
        depth: impl Fn(&HistEntry) -> u32,
    ) -> AuditQueue {
        let mut queue = AuditQueue {
            waiting: Vec::new(),
            covered: HashSet::new(),
            near: HashSet::new(),
            ranked,
        };
        queue.add(planned, depth);
        queue
    }

    /// More items, behind those that wait where the order given counts.
    pub(super) fn add(
        &mut self,
        planned: Vec<(HistEntry, bool)>,
        depth: impl Fn(&HistEntry) -> u32,
    ) {
        self.waiting
            .extend(planned.into_iter().map(|(entry, attacked)| {
                let (folder, tail) = folder_and_tail(&entry);
                let mut names = parameter_names(&entry);
                let has_parameters = !names.is_empty();
                if !has_parameters {
                    names.push(String::new());
                }
                Waiting {
                    attacked,
                    has_parameters,
                    promising: has_parameters || !entry.status.starts_with(['4', '5']),
                    tests: names.into_iter().map(|n| (tail.clone(), n)).collect(),
                    folder,
                    changes_state: !matches!(entry.method.as_str(), "GET" | "HEAD" | "OPTIONS"),
                    depth: depth(&entry),
                    entry,
                }
            }));
    }

    pub(super) fn len(&self) -> usize {
        self.waiting.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// The next item and whether it is attacked.
    pub(super) fn take(&mut self) -> Option<(HistEntry, bool)> {
        if self.waiting.is_empty() {
            return None;
        }
        let best = if self.ranked {
            let rank = |(at, w): &(usize, &Waiting)| {
                let new = w
                    .tests
                    .iter()
                    .filter(|t| !self.covered.contains(*t))
                    .count();
                let near = self.near.contains(&w.folder)
                    || w.tests.iter().any(|(_, name)| self.near.contains(name));
                (
                    w.attacked,
                    w.has_parameters,
                    w.promising,
                    gain(new),
                    near,
                    w.changes_state,
                    Reverse(w.depth),
                    Reverse(*at),
                )
            };
            self.waiting.iter().enumerate().max_by_key(rank)?.0
        } else {
            0
        };
        let taken = self.waiting.remove(best);
        if taken.attacked {
            self.covered.extend(taken.tests);
        }
        Some((taken.entry, taken.attacked))
    }

    /// `e`'s audit found something: what shares its folder or a parameter
    /// name moves on.
    pub(super) fn found(&mut self, e: &HistEntry) {
        self.near.insert(folder_and_tail(e).0);
        let names = parameter_names(e);
        self.near.extend(names);
    }

    /// Everything still waiting, in the order given.
    pub(super) fn drain(&mut self) -> Vec<HistEntry> {
        self.waiting.drain(..).map(|w| w.entry).collect()
    }
}

/// `issue` is a high or medium finding of `e` itself. Audits run side by
/// side, so what is new on the list may be another item's.
pub(super) fn worth_following(issue: &ScanIssue, e: &HistEntry) -> bool {
    matches!(issue.sev.as_str(), "high" | "medium")
        && issue.host == e.host
        && Some(issue.path.as_str()) == e.path.split('?').next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(method: &str, path: &str) -> (HistEntry, bool) {
        let mut e = HistEntry {
            method: method.into(),
            path: path.into(),
            ..Default::default()
        };
        e.req_raw = format!("{method} {path} HTTP/1.1\r\nHost: a\r\n\r\n")
            .into_bytes()
            .into();
        (e, true)
    }

    fn order(queue: &mut AuditQueue) -> Vec<String> {
        std::iter::from_fn(|| queue.take().map(|(e, _)| e.path)).collect()
    }

    fn queue(paths: &[&str], ranked: bool) -> AuditQueue {
        let items = paths.iter().map(|p| item("GET", p)).collect();
        AuditQueue::new(items, ranked, |e| e.path.matches('/').count() as u32)
    }

    #[test]
    fn new_parameters_come_first_and_repeats_of_tested_ones_last() {
        let paths = [
            "/about",
            "/shop/item?id=1",
            "/sale/item?id=2",
            "/a/b/search?q=1",
            "/find?term=1&sort=2",
        ];
        assert_eq!(
            order(&mut queue(&paths, true)),
            [
                "/find?term=1&sort=2",
                "/shop/item?id=1",
                "/a/b/search?q=1",
                "/sale/item?id=2",
                "/about"
            ]
        );
        assert_eq!(order(&mut queue(&paths, false)), paths);
    }

    #[test]
    fn a_request_with_very_many_parameters_waits_for_the_others() {
        let wide = |path: &str, n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("p{i}=1")).collect();
            format!("{path}?{}", names.join("&"))
        };
        let (widest, wide) = (wide("/api/tasks", 18), wide("/api/notes", 9));
        let paths = [
            &widest,
            &wide,
            "/search?q=1",
            "/login?user=a&pass=b",
            "/about",
        ];
        assert_eq!(
            order(&mut queue(&paths, true)),
            [
                "/login?user=a&pass=b",
                "/search?q=1",
                &wide,
                &widest,
                "/about"
            ]
        );
    }

    #[test]
    fn a_number_in_the_path_is_a_parameter_and_error_pages_come_last() {
        let paths = [
            "/api/orders",
            "/about",
            "/api/orders/1",
            "/api/orders/2",
            "/api/users/1/cards",
        ];
        let mut items: Vec<(HistEntry, bool)> = paths.iter().map(|p| item("GET", p)).collect();
        items[0].0.status = "500".into();
        items[1].0.status = "200".into();
        let mut queue = AuditQueue::new(items, true, |_| 0);
        assert_eq!(
            order(&mut queue),
            [
                "/api/orders/1",
                "/api/users/1/cards",
                "/api/orders/2",
                "/about",
                "/api/orders"
            ]
        );
    }

    #[test]
    fn a_finding_moves_its_neighbours_on() {
        let mut queue = queue(&["/x/a?k=1", "/y/b?m=1", "/x/c?n=1", "/z/d?k=2"], true);
        let (first, _) = queue.take().unwrap();
        assert_eq!(first.path, "/x/a?k=1");
        queue.found(&first);
        // /x/c shares the folder and /z/d the parameter name.
        assert_eq!(order(&mut queue), ["/x/c?n=1", "/z/d?k=2", "/y/b?m=1"]);
    }

    #[test]
    fn a_better_item_added_later_is_taken_first() {
        let mut queue = queue(&["/x/a?k=1", "/about", "/sale/a?k=2"], true);
        assert_eq!(queue.take().unwrap().0.path, "/x/a?k=1");
        queue.add(vec![item("GET", "/find?term=1&sort=2")], |_| 1);
        // What was tested before stays tested.
        assert_eq!(
            order(&mut queue),
            ["/find?term=1&sort=2", "/sale/a?k=2", "/about"]
        );
    }

    #[test]
    fn another_item_s_finding_does_not_count() {
        let (e, _) = item("GET", "/a/search?q=1");
        let issue = |sev: &str, host: &str, path: &str| ScanIssue {
            sev: sev.into(),
            host: host.into(),
            path: path.into(),
            ..Default::default()
        };
        assert!(worth_following(&issue("high", &e.host, "/a/search"), &e));
        assert!(!worth_following(&issue("low", &e.host, "/a/search"), &e));
        assert!(!worth_following(&issue("high", &e.host, "/b/other"), &e));
        assert!(!worth_following(
            &issue("high", "elsewhere", "/a/search"),
            &e
        ));
    }

    #[test]
    fn body_parameters_and_state_changes_count() {
        let (mut login, _) = item("POST", "/login");
        login.req_raw = b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"email\":\"a\",\"password\":\"b\"}"
            .to_vec()
            .into();
        assert_eq!(parameter_names(&login), ["email", "password"]);
        let mut queue =
            AuditQueue::new(vec![item("GET", "/a?x=1&y=2"), (login, true)], true, |_| 1);
        assert_eq!(order(&mut queue), ["/login", "/a?x=1&y=2"]);
    }
}
