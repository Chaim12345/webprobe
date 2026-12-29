//! Which service an issue's request went to. An issue keeps its host only:
//! the port is that of the request's Host header, and the protocol that of
//! the traffic seen there.

use std::collections::HashMap;
use std::ops::ControlFlow;

use super::{Address, host_header, origin_of};
use crate::net::{Listed, Shared};
use webprobe_session::history::Which;
use webprobe_support::issues::ScanIssue;

/// Port and TLS.
type Service = (u16, bool);

/// The services of issues. A host's traffic is looked through once.
#[derive(Default)]
pub struct IssueServices {
    /// By host, in lower case.
    hosts: HashMap<String, HostTraffic>,
}

/// Where a host was seen, the newest exchange first, the history's before
/// the crawl's.
#[derive(Default)]
struct HostTraffic {
    services: Vec<Service>,
    /// By path without its query; empty when there is one service.
    of_path: HashMap<String, Vec<Service>>,
}

impl HostTraffic {
    fn of(shared: &Shared, host: &str) -> Self {
        let mut found = HostTraffic::default();
        let add = |list: &mut Vec<Service>, service| {
            if !list.contains(&service) {
                list.push(service);
            }
        };
        for rows in [&shared.history, &shared.crawl.items] {
            rows.walk_newest(Which::All, |e| {
                if e.host().eq_ignore_ascii_case(host) {
                    let service = (e.port, e.https);
                    add(&mut found.services, service);
                    let path = without_query(e.path());
                    if let Some(list) = found.of_path.get_mut(path) {
                        add(list, service);
                    } else {
                        found.of_path.insert(path.to_string(), vec![service]);
                    }
                }
                ControlFlow::Continue(())
            });
        }
        if found.services.len() < 2 {
            found.of_path = HashMap::new();
        }
        found
    }

    /// The services `wanted` accepts: those the path was seen on, or those of
    /// the whole host when it was on none.
    fn seen(&self, path: &str, wanted: impl Fn(Service) -> bool) -> Vec<Service> {
        let of = |list: &[Service]| -> Vec<Service> {
            list.iter().copied().filter(|s| wanted(*s)).collect()
        };
        let here = self.of_path.get(without_query(path)).map(|list| of(list));
        here.filter(|list| !list.is_empty())
            .unwrap_or_else(|| of(&self.services))
    }
}

fn without_query(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or_default()
}

/// What is known of the service of a request.
struct Known {
    /// The port its Host header names.
    port: Option<u16>,
    /// Where it can have gone, the likeliest first.
    seen: Vec<Service>,
}

impl IssueServices {
    /// Port and TLS to send `request` of the issue to: a guess where
    /// [`Self::origin`] has no answer.
    pub(super) fn service(
        &mut self,
        shared: &Shared,
        issue: &ScanIssue,
        request: &[u8],
    ) -> (u16, bool) {
        if let Some(service) = given(issue) {
            return service;
        }
        let known = self.known(shared, issue, request);
        let named = || known.port.map(|port| (port, port == 443));
        (known.seen.first().copied())
            .or_else(named)
            .unwrap_or((443, true))
    }

    /// The origin the issue was found on, `http://host:8080`. Without a
    /// protocol, `host` or `host:8080`, when nothing says which it was or it
    /// can have been several. Not under the issue list's lock.
    pub fn origin(&mut self, shared: &Shared, issue: &ScanIssue) -> String {
        let request = issue.evidence.first().map(|ev| &ev.request[..]);
        let sure = given(issue).ok_or_else(|| {
            let known = self.known(shared, issue, request.unwrap_or_default());
            match (&known.seen[..], known.port) {
                ([one], _) => Ok(*one),
                ([], Some(port @ (80 | 443))) => Ok((port, port == 443)),
                (_, port) => Err(port),
            }
        });
        match sure.or_else(|not_given| not_given) {
            Ok((port, https)) => origin_of(https, &issue.host, port),
            Err(None) => issue.host.clone(),
            Err(Some(port)) => {
                let origin = origin_of(false, &issue.host, port);
                origin.trim_start_matches("http://").to_string()
            }
        }
    }

    fn known(&mut self, shared: &Shared, issue: &ScanIssue, request: &[u8]) -> Known {
        // A check may have put another host there.
        let named = host_header(request).and_then(|authority| {
            let (host, port) = crate::net::split_h_p(&authority, 0);
            host.eq_ignore_ascii_case(&issue.host).then_some(port)
        });
        let host = issue.host.to_ascii_lowercase();
        let traffic = (self.hosts.entry(host)).or_insert_with_key(|h| HostTraffic::of(shared, h));
        Known {
            port: named.filter(|port| *port != 0),
            seen: traffic.seen(&issue.path, |(port, https)| match named {
                None => true,
                // The protocol's own port is left out of the header.
                Some(0) => port == if https { 443 } else { 80 },
                Some(named) => port == named,
            }),
        }
    }
}

/// The service an extension or a file gave with the issue.
fn given(issue: &ScanIssue) -> Option<Service> {
    Address::parse(issue.base_url.as_deref()?)?.service()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;
    use webprobe_support::issues::ScanEvidence;

    fn seen(id: u64, port: u16, https: bool, path: &str) -> HistEntry {
        HistEntry {
            id,
            host: "h.test".into(),
            port,
            https,
            path: path.into(),
            ..Default::default()
        }
    }

    fn issue(path: &str, authority: Option<&str>) -> ScanIssue {
        let evidence = authority.map(|authority| {
            let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            ScanEvidence::new(request.as_bytes(), None)
        });
        ScanIssue {
            host: "h.test".into(),
            path: path.into(),
            evidence: evidence.into_iter().collect(),
            ..Default::default()
        }
    }

    /// The origin shown and the service sent to.
    fn asked(shared: &Shared, issue: &ScanIssue) -> (String, (u16, bool)) {
        let request = issue.evidence.first().map(|ev| &ev.request[..]);
        let mut services = IssueServices::default();
        let service = services.service(shared, issue, request.unwrap_or_default());
        (services.origin(shared, issue), service)
    }

    #[test]
    fn an_origin_nobody_saw_has_no_protocol() {
        let shared = Shared::in_memory();
        for (authority, shown, sent) in [
            (None, "h.test", (443, true)),
            (Some("h.test"), "h.test", (443, true)),
            (Some("other.test:81"), "h.test", (443, true)),
            (Some("h.test:9001"), "h.test:9001", (9001, false)),
            (Some("h.test:443"), "https://h.test", (443, true)),
            (Some("h.test:80"), "http://h.test", (80, false)),
        ] {
            let got = asked(&shared, &issue("/a", authority));
            assert_eq!(got, (shown.to_string(), sent), "{authority:?}");
        }
    }

    #[test]
    fn a_host_on_two_protocols_is_told_by_the_issues_path() {
        let shared = Shared::in_memory();
        shared.history.push(seen(1, 443, true, "/a?x=1"));
        shared.history.push(seen(2, 443, true, "/both"));
        shared.history.push(seen(3, 80, false, "/both"));
        shared.history.push(seen(4, 80, false, "/b"));
        let on = |path: &str| asked(&shared, &issue(path, Some("H.test")));
        assert_eq!(on("/a"), ("https://h.test".into(), (443, true)));
        assert_eq!(on("/b?y"), ("http://h.test".into(), (80, false)));
        // Either: the newest is sent to, neither is claimed.
        assert_eq!(on("/both"), ("h.test".into(), (80, false)));
        assert_eq!(on("/new"), ("h.test".into(), (80, false)));
        // Without a request every port counts.
        shared.history.push(seen(5, 9001, false, "/c"));
        let bare = |path: &str| asked(&shared, &issue(path, None));
        assert_eq!(bare("/c"), ("http://h.test:9001".into(), (9001, false)));
        assert_eq!(bare("/new"), ("h.test".into(), (9001, false)));
        // The path was seen on another port than the one the request names.
        let named = asked(&shared, &issue("/a", Some("h.test:9001")));
        assert_eq!(named, ("http://h.test:9001".into(), (9001, false)));
    }
}
