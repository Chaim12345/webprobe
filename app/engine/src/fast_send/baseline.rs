//! What the usual answer looks like, learned from the first few.

use webprobe_variations::{Fingerprint, fingerprint};

/// The attributes the first answers have in common. An answer that differs in
/// one of them is worth a look; an attribute that already varied among the
/// first (a date, a reflected word) says nothing and is dropped.
pub(super) struct Baseline {
    left: usize,
    common: Option<Fingerprint>,
}

impl Baseline {
    /// Learn from `samples` answers; 0 never marks one as different.
    pub(super) fn new(samples: usize) -> Self {
        Baseline {
            left: samples,
            common: None,
        }
    }

    /// Whether the next answer is one to learn from.
    pub(super) fn is_learning(&self) -> bool {
        self.left > 0
    }

    /// Learn no more, however few answers there were.
    pub(super) fn settle(&mut self) {
        self.left = 0;
    }

    /// Whether `response` differs. The answers learned from do not.
    pub(super) fn differs(&mut self, response: &[u8]) -> bool {
        if self.left > 0 {
            self.left -= 1;
            let seen = fingerprint(response);
            match &mut self.common {
                Some(common) => common.retain(|k, v| seen.get(k) == Some(&*v)),
                None => self.common = Some(seen),
            }
            return false;
        }
        let Some(common) = &self.common else {
            return false;
        };
        let seen = fingerprint(response);
        common.iter().any(|(k, v)| seen.get(k) != Some(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn an_answer_differs_only_in_what_the_first_ones_shared() {
        let mut baseline = Baseline::new(2);
        assert!(!baseline.differs(&page("404 Not Found", "<p>no aaa here</p>")));
        assert!(!baseline.differs(&page("404 Not Found", "<p>no b here</p>")));
        assert!(!baseline.differs(&page("404 Not Found", "<p>no cccccc here</p>")));
        assert!(baseline.differs(&page("200 OK", "<p>no dd here</p>")));
        assert!(!Baseline::new(0).differs(&page("200 OK", "x")));
    }
}
