//! Where an issue was found: `https://host:8443`, not the host alone, which
//! two sites on one machine share.

use std::collections::HashMap;
use std::sync::Arc;

use crate::net::Shared;
use crate::scan::ScanIssue;
use webprobe_core::search::SeenServices;

/// The origins of the listed issues, looked up in the traffic once for each.
#[derive(Default)]
pub struct IssueOrigins {
    /// The history these are for: another project's issues use the ids again.
    loads: u64,
    known: HashMap<u64, Arc<str>>,
    /// The hosts of issues whose origin the traffic did not tell, and the
    /// newest rows of that traffic: more of it may tell.
    unknown: HashMap<u64, Arc<str>>,
    read_to: Option<(u64, u64)>,
    services: SeenServices,
}

impl IssueOrigins {
    /// The issue's origin, or its host when nothing says which it was.
    pub fn of(&mut self, shared: &Shared, issue: &ScanIssue) -> Arc<str> {
        let loads = shared.history.loads();
        if self.loads != loads {
            *self = IssueOrigins {
                loads,
                ..Default::default()
            };
        }
        if let Some(known) = self.known.get(&issue.id) {
            return Arc::clone(known);
        }
        let newest = (shared.history.max_id(), shared.crawl.items.max_id());
        if self.read_to != Some(newest) {
            self.read_to = Some(newest);
            self.unknown.clear();
            self.services.read(shared);
        }
        if let Some(host) = self.unknown.get(&issue.id) {
            return Arc::clone(host);
        }
        let (origin, list) = match self.services.origin(issue) {
            Some(origin) => (Arc::from(origin), &mut self.known),
            None => (Arc::from(&*issue.host), &mut self.unknown),
        };
        list.insert(issue.id, Arc::clone(&origin));
        origin
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;
    use crate::scan::ScanEvidence;

    #[test]
    fn an_issue_names_the_service_it_was_found_on() {
        let shared = Shared::in_memory();
        let seen = |id: u64, port: u16, https: bool| HistEntry {
            id,
            host: "h.test".into(),
            port,
            https,
            ..Default::default()
        };
        shared.history.push(seen(1, 9001, false));
        shared.history.push(seen(2, 9443, true));
        let issue = |id: u64, host: &str, authority: &str| ScanIssue {
            id,
            host: host.into(),
            path: "/a".into(),
            evidence: vec![ScanEvidence::new(
                format!("GET /a HTTP/1.1\r\nAccept: */*\r\nhost: {authority}\r\n\r\n").as_bytes(),
                None,
            )],
            ..Default::default()
        };
        let mut origins = IssueOrigins::default();
        let mut of = |issue: &ScanIssue| origins.of(&shared, issue).to_string();
        assert_eq!(of(&issue(1, "h.test", "h.test:9001")), "http://h.test:9001");
        assert_eq!(
            of(&issue(2, "h.test", "h.test:9443")),
            "https://h.test:9443"
        );
        assert_eq!(of(&issue(3, "h.test", "h.test:9001")), "http://h.test:9001");
        // An extension's issue says it itself; one that was opened from a
        // file without its traffic says nothing.
        let own = ScanIssue {
            base_url: Some("https://e.test:444/x".into()),
            ..issue(4, "e.test", "e.test")
        };
        assert_eq!(of(&own), "https://e.test:444");
        let bare = ScanIssue {
            evidence: Vec::new(),
            ..issue(5, "gone.test", "")
        };
        assert_eq!(of(&bare), "gone.test");
        // Not https for want of anything better, and no longer the host
        // alone once its site was seen.
        let early = issue(6, "late.test", "late.test:8080");
        assert_eq!(of(&early), "late.test");
        shared.history.push(HistEntry {
            host: "late.test".into(),
            ..seen(3, 8080, false)
        });
        assert_eq!(of(&early), "http://late.test:8080");
        // Known by its id from now on.
        assert_eq!(of(&issue(1, "h.test", "h.test:9443")), "http://h.test:9001");
        // Another project: the ids start again.
        shared.history.clear();
        assert_eq!(of(&bare), "gone.test");
        let first = ScanIssue { id: 1, ..own };
        assert_eq!(origins.of(&shared, &first).as_ref(), "https://e.test:444");
    }
}
