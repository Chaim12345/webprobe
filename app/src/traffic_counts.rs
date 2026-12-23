//! What the Dashboard and the first-steps list count in the history, kept
//! between frames: each frame counts only the rows that came in.

use crate::net::HistEntry;
use webprobe_core::history::{Cursor, ProxyHistory};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    /// Proxied exchanges: a Scanner or crawl request listed in history
    /// (#1666) is not one of the live tasks' items.
    pub proxied: usize,
    pub audited: usize,
    pub no_response: usize,
    /// Exchanges the proxy really carried, and those of them over TLS.
    pub real: usize,
    pub real_https: usize,
}

impl Counts {
    fn add(&mut self, e: &HistEntry) {
        if e.source.is_proxy() {
            self.proxied += 1;
            self.audited += usize::from(e.audited);
            self.no_response += usize::from(e.resp_raw.is_none());
        }
        // Seeded test rows (the WEBPROBE_SEED_HISTORY hook) carry a tiny
        // counter as their timestamp and must not tick the first steps.
        if e.ts >= 1_000_000_000 {
            self.real += 1;
            self.real_https += usize::from(e.https);
        }
    }
}

#[derive(Default)]
pub struct TrafficCounts {
    at: Cursor,
    edits: u64,
    counts: Counts,
}

impl TrafficCounts {
    pub fn now(&mut self, history: &ProxyHistory) -> Counts {
        // Not a late IP address: nothing counted here depends on it, and
        // with it each new host had the whole history counted again.
        let edits = history.shown_edits();
        if edits != self.edits {
            *self = Self {
                edits,
                ..Self::default()
            };
        }
        // Rows were removed: `at` is back at the start, count again.
        while !self.count_new(history) {
            self.counts = Counts::default();
        }
        self.counts
    }

    fn count_new(&mut self, history: &ProxyHistory) -> bool {
        let counts = &mut self.counts;
        let count = |e: &std::sync::Arc<HistEntry>| -> Option<()> {
            counts.add(e);
            None
        };
        history.read_new(&mut self.at, count).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistSource;

    #[test]
    fn the_counts_follow_the_history() {
        let row = |id: u64| HistEntry {
            id,
            ts: if id == 3 { 3 } else { 1_700_000_000 },
            https: id != 2,
            audited: id != 1,
            resp_raw: (id != 4).then(|| b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            source: if id == 5 {
                HistSource::Scanner
            } else {
                Default::default()
            },
            ..Default::default()
        };
        let history = ProxyHistory::default();
        let mut counts = TrafficCounts::default();
        assert_eq!(counts.now(&history), Counts::default());
        history.extend((1..=3).map(row));
        let first = Counts {
            proxied: 3,
            audited: 2,
            no_response: 0,
            real: 2,
            real_https: 1,
        };
        assert_eq!(counts.now(&history), first);
        assert_eq!(counts.now(&history), first, "nothing is counted twice");
        history.extend((4..=5).map(row));
        let all = Counts {
            proxied: 4,
            audited: 3,
            no_response: 1,
            real: 4,
            real_https: 3,
        };
        assert_eq!(counts.now(&history), all);
        // An edit and a removal are seen too.
        history.update(1, |e| e.audited = true);
        assert_eq!(counts.now(&history), Counts { audited: 4, ..all });
        // A late IP address is not a reason to count again: a wrong count
        // put in by hand stays until something counted does change.
        counts.counts.real = 77;
        history.fill_ip("", "127.0.0.1");
        assert_eq!(history.row(1).unwrap().ip, "127.0.0.1");
        assert_eq!(counts.now(&history).real, 77);
        history.update(1, |e| e.note = Some("n".into()));
        assert_eq!(counts.now(&history).real, 4);
        history.retain(|e| e.id == 4);
        assert_eq!(counts.now(&history).proxied, 1);
        history.replace_all(vec![row(4), row(1)]);
        assert_eq!(counts.now(&history).proxied, 2);
    }
}
