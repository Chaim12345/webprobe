//! The HTTP history's search looks inside the messages (#1877), those of an
//! opened project too, which are in its file.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use webprobe_core::body::{Body, BodyHash};
use webprobe_core::history::{Cursor, ProxyHistory, Row};

use crate::background_view::{FRAME_ROWS, Stop};
use crate::net::{HistEntry, Listed};

/// How many rows have their messages read one by one from a project file
/// before the file is read as a whole.
const READ_ONE_BY_ONE: usize = 2_048;
/// Messages of up to this many bytes are looked through within a frame.
const FRAME_BYTES: usize = 1 << 20;

/// An item of the history with its messages.
pub trait Exchange: Listed {
    fn messages(&self) -> (Body, Option<Body>);
}

impl Exchange for HistEntry {
    fn messages(&self) -> (Body, Option<Body>) {
        (self.req_raw.clone(), self.resp_raw.clone())
    }
}

impl Exchange for Row {
    fn messages(&self) -> (Body, Option<Body>) {
        (self.request(), self.response())
    }
}

/// The term as an expression over bytes, so that a message that is not text
/// is searched as it is. `.` stands for a line end too: what is looked for
/// can begin in one line and end in another. `None` when the user's own expression is invalid.
pub fn term(text: &str, regex: bool, case_sensitive: bool) -> Option<regex::bytes::Regex> {
    let pattern = if regex {
        text.to_owned()
    } else {
        regex::escape(text)
    };
    regex::bytes::RegexBuilder::new(&pattern)
        .case_insensitive(!case_sensitive)
        .dot_matches_new_line(true)
        .build()
        .ok()
}

/// Whether `message` has the term, with its body as the page it is: nothing
/// is found in a compressed one, nor across the pieces of a chunked one.
fn has(term: &regex::bytes::Regex, message: &[u8]) -> bool {
    use webprobe_core::util;
    let parts = util::parse_http(message);
    let coded = ["Content-Encoding", "Transfer-Encoding"]
        .iter()
        .any(|name| util::get_header(&parts.headers, name).is_some());
    if !coded {
        return term.is_match(message);
    }
    let head = &message[..parts.head_len.min(message.len())];
    term.is_match(head) || term.is_match(&webprobe_core::macros::plain(message))
}

/// One pass of a search through the messages of many items.
#[derive(Default)]
pub struct Pass {
    /// Set when the answer is not wanted any more.
    pub stop: Stop,
    read: Cell<usize>,
    /// The messages of the project file that have the term, once it was asked
    /// for them; `None` in it when it could not be read as a whole.
    found: RefCell<Option<Option<HashSet<BodyHash>>>>,
}

impl Pass {
    /// A pass that ends when `stop` is set.
    pub fn until(stop: &Stop) -> Self {
        Pass {
            stop: stop.clone(),
            ..Default::default()
        }
    }

    /// Whether one of the item's messages has the term.
    pub fn finds(&self, term: &regex::bytes::Regex, item: &impl Exchange) -> bool {
        let (request, response) = item.messages();
        let messages = [Some(&request), response.as_ref()];
        (messages.into_iter().flatten()).any(|body| self.may_have(term, body) && has(term, body))
    }

    /// Of a message that is still in the project file, what the file says once
    /// more than a few were read.
    fn may_have(&self, term: &regex::bytes::Regex, body: &Body) -> bool {
        let Some((named, file)) = body.filed_as() else {
            return true;
        };
        self.read.set(self.read.get() + 1);
        if self.read.get() <= READ_ONE_BY_ONE {
            return true;
        }
        let mut found = self.found.borrow_mut();
        let found = found.get_or_insert_with(|| {
            let stop = &self.stop;
            file.matching(&|message| has(term, message), &|| stop.is_set(), &|_| ())
        });
        // Read one by one when they could not be read together.
        (found.as_ref()).is_none_or(|found| found.contains(&named.hash))
    }
}

/// Whether the messages of the items after `at` are too much to look through
/// within a frame, or have to be read from a file for it.
pub fn is_long(history: &ProxyHistory, at: &Cursor) -> bool {
    let (mut bytes, mut long) = (0, false);
    let look = |row: &Row| {
        long = long || !row.is_in();
        if !long {
            let (request, response) = row.messages();
            for body in [Some(request), response].into_iter().flatten() {
                long = long || !body.is_at_hand();
                bytes += if long { 0 } else { body.len() };
            }
            long = long || bytes > FRAME_BYTES;
        }
        None::<()>
    };
    let unread = history.unread(at).unwrap_or(0);
    unread > FRAME_ROWS || {
        let _ = history.read_some(&mut at.clone(), FRAME_ROWS, look);
        long
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use webprobe_core::body::{Bodies, Named, Packed, Unreadable};

    /// A project file whose message `n` is "message n", and how often it was
    /// read as a whole and message by message.
    #[derive(Default)]
    struct File {
        whole: AtomicUsize,
        single: AtomicUsize,
        broken: bool,
    }

    const MESSAGES: usize = READ_ONE_BY_ONE + 500;

    #[test]
    fn an_expression_reaches_over_a_line_end() {
        let page = b"<form>\n<input name=token>";
        assert!(term("<FORM.*token", true, false).unwrap().is_match(page));
        assert!(!term("<FORM.*token", true, true).unwrap().is_match(page));
        assert!(!term("<form.*token", false, false).unwrap().is_match(page));
    }

    fn hash(n: usize) -> BodyHash {
        let mut hash = [0; 32];
        hash[..8].copy_from_slice(&n.to_le_bytes());
        hash
    }

    fn text(n: usize) -> Vec<u8> {
        format!("GET /message/{n}/ HTTP/1.1\r\n\r\n").into_bytes()
    }

    impl Bodies for File {
        fn read(&self, named: &Named) -> Result<Body, Unreadable> {
            self.single.fetch_add(1, Ordering::Relaxed);
            let n = (0..MESSAGES).find(|n| hash(*n) == named.hash).unwrap();
            Ok(text(n).into())
        }
        fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable> {
            self.read(named)
        }
        fn records(&self, _: usize) -> Result<&Body, Unreadable> {
            Err(Unreadable("no records".into()))
        }
        fn has_records(&self, _: usize) -> bool {
            false
        }
        fn packed(&self, _: &BodyHash, _: &Path) -> Result<Option<Packed>, Unreadable> {
            Ok(None)
        }
        fn at_hand(&self, _: &BodyHash) -> Option<Option<Body>> {
            None
        }
        fn matching(
            &self,
            test: &(dyn Fn(&[u8]) -> bool + Sync),
            _: &(dyn Fn() -> bool + Sync),
            _: &(dyn Fn(f64) + Sync),
        ) -> Option<HashSet<BodyHash>> {
            self.whole.fetch_add(1, Ordering::Relaxed);
            let all = (0..MESSAGES).filter(|n| test(&text(*n))).map(hash);
            (!self.broken).then(|| all.collect())
        }
    }

    fn search(file: &Arc<File>) -> Vec<usize> {
        let term = term("MESSAGE/2500/", false, false).unwrap();
        let pass = Pass::default();
        let item = |n: usize| HistEntry {
            req_raw: Body::filed(
                file.clone(),
                Named {
                    hash: hash(n),
                    item: n as u64,
                    part: 0,
                },
            ),
            ..Default::default()
        };
        (0..MESSAGES)
            .filter(|n| pass.finds(&term, &item(*n)))
            .collect()
    }

    #[test]
    fn a_long_project_file_is_read_once_as_a_whole() {
        let file = Arc::new(File::default());
        assert_eq!(search(&file), [2500]);
        assert_eq!(file.whole.load(Ordering::Relaxed), 1);
        // The first ones, and the one that has the term.
        assert_eq!(file.single.load(Ordering::Relaxed), READ_ONE_BY_ONE + 1);
    }

    #[test]
    fn a_file_that_cannot_be_read_as_a_whole_is_asked_for_that_once() {
        let broken = File {
            broken: true,
            ..Default::default()
        };
        let file = Arc::new(broken);
        assert_eq!(search(&file), [2500]);
        assert_eq!(file.whole.load(Ordering::Relaxed), 1);
        assert_eq!(file.single.load(Ordering::Relaxed), MESSAGES);
    }

    #[test]
    fn a_term_is_found_across_the_chunks_of_a_body() {
        let page = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\npas\r\n5\r\nsword\r\n0\r\n\r\n";
        let finds = |text| has(&term(text, false, true).unwrap(), page);
        assert!(finds("password") && finds("chunked"));
        assert!(!finds("Password") && !finds("passphrase"));
    }

    #[test]
    fn long_messages_are_not_for_a_frame() {
        let history = ProxyHistory::default();
        let row = |id, bytes: usize| HistEntry {
            id,
            req_raw: vec![b'a'; bytes].into(),
            ..Default::default()
        };
        history.push(row(1, 100));
        assert!(!is_long(&history, &Cursor::default()));
        let mut after = Cursor::default();
        history.read_new(&mut after, |_| None::<()>);
        history.push(row(2, FRAME_BYTES + 1));
        assert!(is_long(&history, &Cursor::default()));
        assert!(is_long(&history, &after));
        history.read_new(&mut after, |_| None::<()>);
        history.push(row(3, 100));
        assert!(!is_long(&history, &after));
    }
}
