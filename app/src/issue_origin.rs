//! Where an issue was found: `https://host:8443`, not the host alone, which
//! two sites on one machine share.

use std::collections::HashMap;
use std::sync::Arc;

use crate::net::Shared;
use crate::scan::ScanIssue;

/// The origins of the listed issues, looked up in the traffic once for each.
#[derive(Default)]
pub struct IssueOrigins {
    /// The history these are for: another project's issues use the ids again.
    loads: u64,
    of_issue: HashMap<u64, Arc<str>>,
    of_service: HashMap<(String, Vec<u8>), Arc<str>>,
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
        if let Some(known) = self.of_issue.get(&issue.id) {
            return Arc::clone(known);
        }
        let find = || webprobe_core::search::issue_origin(shared, issue);
        let named = |origin: Option<String>| Arc::from(origin.as_deref().unwrap_or(&issue.host));
        let origin = match (&issue.base_url, issue.evidence.first()) {
            // The same host and Host header give the same answer.
            (None, Some(ev)) => {
                let key = (issue.host.clone(), host_line(&ev.request).to_vec());
                let known = self.of_service.entry(key);
                Arc::clone(known.or_insert_with(|| named(find())))
            }
            _ => named(find()),
        };
        self.of_issue.insert(issue.id, Arc::clone(&origin));
        origin
    }
}

/// The Host header's line of a request.
fn host_line(request: &[u8]) -> &[u8] {
    let is_host = |line: &&[u8]| {
        line.get(..5)
            .is_some_and(|name| name.eq_ignore_ascii_case(b"host:"))
    };
    let mut lines = request.split(|b| *b == b'\n');
    lines.find(is_host).unwrap_or_default()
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
        // Known by its id from now on.
        assert_eq!(of(&issue(1, "h.test", "h.test:9443")), "http://h.test:9001");
        // Another project: the ids start again.
        shared.history.clear();
        assert_eq!(of(&bare), "gone.test");
        let first = ScanIssue { id: 1, ..own };
        assert_eq!(origins.of(&shared, &first).as_ref(), "https://e.test:444");
    }
}
