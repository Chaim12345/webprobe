//! Which port and protocol an issue's request went to. The issue keeps
//! neither: the port is that of the request's Host header, and the protocol
//! that of the traffic seen there.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

use super::{Address, origin_of, request_line, status_of};
use crate::net::Shared;
use webprobe_session::history::{Cursor, ProxyHistory};
use webprobe_support::issues::ScanIssue;

/// A port, and whether it speaks TLS.
type Service = (u16, bool);

/// The services of every host in the history and in the crawler's items, and
/// what was asked of each. It reads what is new only.
#[derive(Default)]
pub struct SeenServices {
    history: Cursor,
    crawled: Cursor,
    of_host: HashMap<String, BTreeSet<Service>>,
    /// Hashes of [`Asked`]: a long history has many paths.
    asked: HashSet<u64>,
}

/// What a service was asked, and with a status what it said.
#[derive(Hash)]
struct Asked<'a> {
    host: &'a str,
    service: Service,
    path: &'a str,
    status: Option<&'a str>,
}

impl Asked<'_> {
    fn hashed(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }
}

impl SeenServices {
    /// The services in the traffic as it is now.
    pub(super) fn of(shared: &Shared) -> Self {
        let mut services = SeenServices::default();
        services.read(shared);
        services
    }

    /// Take in the traffic since the last time.
    pub fn read(&mut self, shared: &Shared) {
        let (mut history, mut crawled) = (self.history.clone(), self.crawled.clone());
        let whole =
            self.add(&shared.history, &mut history) && self.add(&shared.crawl.items, &mut crawled);
        if !whole {
            // Rows went, or another project came: all of it again.
            (history, crawled) = Default::default();
            self.of_host.clear();
            self.asked.clear();
            self.add(&shared.history, &mut history);
            self.add(&shared.crawl.items, &mut crawled);
        }
        (self.history, self.crawled) = (history, crawled);
    }

    /// Whether the rows before `at` are the ones read before.
    fn add(&mut self, rows: &ProxyHistory, at: &mut Cursor) -> bool {
        let new = rows.read_new(at, |row| {
            let host = row.host().to_ascii_lowercase();
            let service = (row.port, row.https);
            let mut asked = Asked {
                host: &host,
                service,
                path: row.path(),
                status: None,
            };
            self.asked.insert(asked.hashed());
            asked.status = Some(row.status());
            self.asked.insert(asked.hashed());
            if !self
                .of_host
                .get(&host)
                .is_some_and(|s| s.contains(&service))
            {
                self.of_host.entry(host).or_default().insert(service);
            }
            None::<()>
        });
        new.is_some()
    }

    /// Where exchange `n` of the issue's evidence went; `None` when the
    /// traffic does not tell, as with a host seen both with TLS and without.
    fn known(&self, issue: &ScanIssue, n: usize) -> Option<Service> {
        if let Some(service) = given(issue) {
            return Some(service);
        }
        let candidates = self.candidates(issue, n);
        if let [only] = candidates[..] {
            return Some(only);
        }
        // The one that was asked for this, and gave this answer.
        let host = issue.host.to_ascii_lowercase();
        let ev = issue.evidence.get(n);
        let path = ev.map_or_else(|| issue.path.clone(), |ev| request_line(&ev.request).1);
        let status = ev.and_then(|ev| ev.response.as_deref()).map(status_of);
        let asked = |status: Option<&str>| {
            let mut those = candidates.iter().filter(|service| {
                let asked = Asked {
                    host: &host,
                    service: **service,
                    path: &path,
                    status,
                };
                self.asked.contains(&asked.hashed())
            });
            those.next().filter(|_| those.next().is_none()).copied()
        };
        let answered = status.as_deref().and_then(|status| asked(Some(status)));
        answered.or_else(|| asked(None))
    }

    /// The services of the issue's host that its request may have gone to.
    fn candidates(&self, issue: &ScanIssue, n: usize) -> Vec<Service> {
        let host = issue.host.to_ascii_lowercase();
        let of_host = self.of_host.get(&host);
        let on = |wanted: &dyn Fn(&Service) -> bool| -> Vec<Service> {
            let services = of_host.into_iter().flatten().copied();
            services.filter(wanted).collect()
        };
        match named_port(issue, n) {
            Some(0) => {
                let default = on(&|(port, https)| *port == if *https { 443 } else { 80 });
                // A client may leave out the port of a site on another one.
                if default.is_empty() {
                    on(&|_| true)
                } else {
                    default
                }
            }
            Some(named) => on(&|(port, _)| *port == named),
            None => on(&|_| true),
        }
    }

    /// [`Self::known`], or else the likeliest: a request is sent somewhere.
    pub(super) fn likely(&self, issue: &ScanIssue, n: usize) -> Service {
        self.known(issue, n)
            .or_else(|| {
                let candidates = self.candidates(issue, n);
                candidates
                    .into_iter()
                    .max_by_key(|(port, https)| (*https, *port == if *https { 443 } else { 80 }))
            })
            .unwrap_or_else(|| match named_port(issue, n) {
                Some(named) if named != 0 => (named, named == 443),
                _ => (443, true),
            })
    }

    /// The origin an issue was found on, `http://host:8080`; `None` when
    /// neither it nor the traffic tells.
    pub fn origin(&self, issue: &ScanIssue) -> Option<String> {
        let (port, https) = self.known(issue, 0)?;
        Some(origin_of(https, &issue.host, port))
    }
}

/// The service an issue names itself: an extension's does.
pub(super) fn given(issue: &ScanIssue) -> Option<Service> {
    let base = issue.base_url.as_deref().and_then(Address::parse)?;
    base.service()
}

/// The port in the Host header of exchange `n`, 0 when it names none. `None`
/// without a header for the issue's host: a check may put another one there.
fn named_port(issue: &ScanIssue, n: usize) -> Option<u16> {
    let request = &issue.evidence.get(n)?.request;
    let headers = webprobe_support::util::parse_http(request).headers;
    let authority = webprobe_support::util::get_header(&headers, "Host")?;
    let (host, port) = crate::net::split_h_p(&authority, 0);
    host.eq_ignore_ascii_case(&issue.host).then_some(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;
    use webprobe_support::issues::ScanEvidence;

    fn seen(id: u64, https: bool, port: u16, path: &str, status: &str) -> HistEntry {
        HistEntry {
            id,
            host: "Shop.test".into(),
            port,
            https,
            path: path.into(),
            status: status.into(),
            ..Default::default()
        }
    }

    fn issue(path: &str, authority: &str, status: &str) -> ScanIssue {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        let response = format!("HTTP/1.1 {status} X\r\n\r\n");
        ScanIssue {
            host: "shop.test".into(),
            path: path.into(),
            evidence: vec![ScanEvidence::new(
                request.as_bytes(),
                Some(response.as_bytes()),
            )],
            ..Default::default()
        }
    }

    fn origin(shared: &Shared, issue: &ScanIssue) -> Option<String> {
        SeenServices::of(shared).origin(issue)
    }

    /// Nothing says https of a site that was not seen: no guess is shown.
    #[test]
    fn a_protocol_that_is_not_known_is_not_named() {
        let shared = Shared::in_memory();
        assert_eq!(origin(&shared, &issue("/", "shop.test", "200")), None);
        assert_eq!(origin(&shared, &issue("/", "shop.test:8080", "200")), None);
        // Its request has to go somewhere all the same.
        let services = SeenServices::default();
        let likely = |authority| services.likely(&issue("/", authority, "200"), 0);
        assert_eq!(likely("shop.test"), (443, true));
        assert_eq!(likely("shop.test:8080"), (8080, false));
    }

    #[test]
    fn a_site_seen_with_and_without_tls_is_told_apart_by_what_was_asked() {
        let shared = Shared::in_memory();
        shared.history.extend([
            seen(1, false, 80, "/old", "200"),
            seen(2, false, 80, "/", "301"),
            seen(3, true, 443, "/", "200"),
            seen(4, true, 443, "/new", "200"),
            seen(5, false, 80, "/both", "200"),
            seen(6, true, 443, "/both", "200"),
        ]);
        let of = |path, status| origin(&shared, &issue(path, "shop.test", status));
        assert_eq!(of("/old", "200").as_deref(), Some("http://shop.test"));
        assert_eq!(of("/new", "200").as_deref(), Some("https://shop.test"));
        // The page and the redirect to it.
        assert_eq!(of("/", "301").as_deref(), Some("http://shop.test"));
        assert_eq!(of("/", "200").as_deref(), Some("https://shop.test"));
        // Either: neither is named.
        assert_eq!(of("/both", "200"), None);
        assert_eq!(of("/not-asked", "200"), None);
    }

    #[test]
    fn a_host_header_without_a_port_may_be_of_a_site_on_another_port() {
        let shared = Shared::in_memory();
        shared.history.push(seen(1, false, 8080, "/", "200"));
        let found = origin(&shared, &issue("/a", "shop.test", "200"));
        assert_eq!(found.as_deref(), Some("http://shop.test:8080"));
        // A port that is named is that port.
        assert_eq!(origin(&shared, &issue("/", "shop.test:9000", "200")), None);
    }

    #[test]
    fn new_and_removed_traffic_is_followed() {
        let shared = Shared::in_memory();
        let mut services = SeenServices::default();
        let mut now = |shared: &Shared| {
            services.read(shared);
            services.origin(&issue("/a", "shop.test", "200"))
        };
        assert_eq!(now(&shared), None);
        shared.crawl.items.push(seen(1, false, 80, "/", "200"));
        assert_eq!(now(&shared).as_deref(), Some("http://shop.test"));
        shared.history.push(seen(1, true, 443, "/a", "200"));
        assert_eq!(now(&shared).as_deref(), Some("https://shop.test"));
        shared.history.clear();
        assert_eq!(now(&shared).as_deref(), Some("http://shop.test"));
    }
}
