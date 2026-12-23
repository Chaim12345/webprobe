//! What the index does not hold of an item: its messages, title, cookies,
//! note and so on. All of it is one piece of the on-disk store, so a row costs
//! one handle, and the disk space goes back when the last handle does.
//!
//! The items of a project that was opened from its index have their texts in
//! the store, a thousand items in one piece ([`encode_records`]), and their
//! messages in the project file until someone asks for them.

use super::index::Line;
use std::sync::Arc;
use webprobe_support::body::{Bodies, Body, BodyHash, Named, store_all};
use webprobe_support::hist::{HistEntry, MimeMemo, Timing};

/// A message this long that is in the store already is not copied into the
/// record: the record keeps its handle.
const LARGE: usize = 64 << 10;

#[derive(Clone)]
pub(super) enum Record {
    /// Recorded or changed in this session.
    Own {
        /// [`HEAD`] bytes, the texts, and the messages.
        bytes: Body,
        large: Option<Box<Large>>,
    },
    /// Read from a project: an item of a block that was stored.
    Filed { block: Arc<FiledRecords>, at: u32 },
}

/// The records of a block of a project's items.
pub(super) struct FiledRecords {
    /// What [`encode_records`] wrote.
    bytes: Body,
    /// Where the messages are.
    bodies: Arc<dyn Bodies>,
}

/// A message of an item as a project stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    Absent,
    /// There, without a byte in it.
    Empty,
    As(BodyHash),
}

/// The version of the stored form.
const VERSION: u8 = 2;

/// What the index does not hold of `items`, with the names of their messages,
/// as a project stores it: the version, the number of items, where each one
/// starts, and the items.
pub fn encode_records<'a>(
    items: impl ExactSizeIterator<Item = (&'a HistEntry, [Stored; 4])>,
) -> Vec<u8> {
    let count = items.len();
    let mut out = vec![VERSION];
    put_number(&mut out, count as u64);
    let starts = out.len();
    out.resize(starts + 8 * count, 0);
    for (n, (e, messages)) in items.enumerate() {
        let (slot, start) = (starts + 8 * n, out.len() as u64);
        out[slot..slot + 8].copy_from_slice(&start.to_le_bytes());
        put_number(&mut out, e.id);
        put_texts(&mut out, e);
        for message in messages {
            match message {
                Stored::Absent => out.push(ABSENT),
                Stored::Empty => out.push(HERE),
                Stored::As(hash) => {
                    out.push(ELSEWHERE);
                    out.extend(hash);
                }
            }
        }
    }
    out
}

/// The messages that [`encode_records`] named in `bytes`, item by item.
pub fn messages_in(bytes: &[u8]) -> Vec<Named> {
    let count = Parts(bytes, 1).number() as usize;
    let mut out = Vec::new();
    // No more items than there are bytes, whatever the count says.
    for at in 0..count.min(bytes.len()) {
        let start = Parts(bytes, 1 + 8 + 8 * at).number() as usize;
        let mut parts = Parts(bytes, start);
        let item = parts.number();
        parts.skip_texts();
        for part in 0..4 {
            if let Stored::As(hash) = parts.message() {
                out.push(Named { hash, item, part });
            }
        }
    }
    out
}

impl FiledRecords {
    /// The records in `bytes`, which must be those of the items `ids`.
    pub(super) fn new(
        bytes: Body,
        bodies: Arc<dyn Bodies>,
        ids: impl ExactSizeIterator<Item = u64>,
    ) -> Option<Self> {
        let records = FiledRecords { bytes, bodies };
        let mut parts = Parts(&records.bytes, 1);
        let fits = records.bytes.first() == Some(&VERSION)
            && parts.number() == ids.len() as u64
            && (0..)
                .zip(ids)
                .all(|(at, id)| records.item(at).number() == id);
        fits.then_some(records)
    }

    /// The parts of item `at`, from its id on.
    fn item(&self, at: u32) -> Parts<'_> {
        let start = Parts(&self.bytes, 1 + 8 + 8 * at as usize).number();
        Parts(&self.bytes, start as usize)
    }

    fn message(&self, at: u32, wanted: usize) -> Option<Body> {
        let mut parts = self.item(at);
        let item = parts.number();
        parts.skip_texts();
        for _ in 0..wanted {
            parts.message();
        }
        match parts.message() {
            Stored::Absent => None,
            Stored::Empty => Some(Body::default()),
            Stored::As(hash) => {
                let part = wanted as u8;
                let named = Named { hash, item, part };
                Some(Body::filed(self.bodies.clone(), named))
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Large(Vec<Body>);

/// The length of the texts, and a kind and a length for each message.
const HEAD: usize = 8 + 4 * 9;
const ABSENT: u8 = 0;
/// After the texts, in the order of the messages.
const HERE: u8 = 1;
/// Kept in [`Record::large`], in the order of the messages.
const ELSEWHERE: u8 = 2;

/// The messages, in the order of the head.
const REQUEST: usize = 0;
const RESPONSE: usize = 1;
const ORIGINAL_REQUEST: usize = 2;
const ORIGINAL_RESPONSE: usize = 3;

struct Rest {
    title: String,
    cookies: String,
    note: Option<String>,
    item_uuid: Option<String>,
    timing: Option<Timing>,
    resp_len: usize,
}

fn put_texts(out: &mut Vec<u8>, e: &HistEntry) {
    put_text(out, &e.title);
    put_text(out, &e.cookies);
    put_optional(out, e.note.as_deref());
    put_optional(out, e.item_uuid.as_deref());
    out.push(e.timing.is_some().into());
    let timing = e.timing.unwrap_or_default();
    put_number(out, timing.sent_ms);
    for nanos in [timing.start_nanos, timing.end_nanos] {
        out.push(nanos.is_some().into());
        put_number(out, nanos.unwrap_or_default());
    }
    put_number(out, e.resp_len as u64);
}

impl Record {
    /// Writes to the store, so it is done before a lock is taken when it can
    /// be.
    pub(super) fn of(e: &HistEntry) -> Self {
        let mut out = vec![0; HEAD];
        put_texts(&mut out, e);
        let texts = (out.len() - HEAD) as u64;
        out[..8].copy_from_slice(&texts.to_le_bytes());

        let messages = [
            Some(&e.req_raw),
            e.resp_raw.as_ref(),
            e.orig_req.as_ref(),
            e.orig_resp.as_ref(),
        ];
        let mut large = Vec::new();
        for (n, message) in messages.into_iter().enumerate() {
            let Some(message) = message else { continue };
            let slot = 8 + n * 9;
            // One in the project file stays there: a note is no reason to
            // read it.
            if message.filed_as().is_some() || message.is_stored() && message.len() >= LARGE {
                large.push(message.unread());
                out[slot] = ELSEWHERE;
                continue;
            }
            out.extend_from_slice(message);
            out[slot] = HERE;
            out[slot + 1..slot + 9].copy_from_slice(&(message.len() as u64).to_le_bytes());
        }
        Record::Own {
            bytes: store_all(&out),
            large: (!large.is_empty()).then(|| Box::new(Large(large))),
        }
    }

    /// Give `h` what tells this record from any other of the process: where
    /// it is, without reading it, or its bytes when they are in memory.
    pub(super) fn name(&self, h: &mut impl std::hash::Hasher) {
        use std::hash::Hash as _;
        match self {
            Record::Own { bytes, large } => {
                let large = large.iter().flat_map(|large| &large.0);
                std::iter::once(bytes)
                    .chain(large)
                    .for_each(|bytes| bytes.identify(h));
            }
            Record::Filed { block, at } => {
                block.bytes.identify(h);
                at.hash(h);
            }
        }
    }

    fn message(&self, wanted: usize) -> Option<Body> {
        let (bytes, large) = match self {
            Record::Own { bytes, large } => (bytes, large),
            Record::Filed { block, at } => return block.message(*at, wanted),
        };
        let slot = |n: usize| {
            let at = 8 + n * 9;
            let kind = bytes.get(at).copied().unwrap_or(ABSENT);
            (kind, Parts(bytes, at + 1).number() as usize)
        };
        let mut at = HEAD + Parts(bytes, 0).number() as usize;
        let mut elsewhere = 0;
        for n in 0..wanted {
            match slot(n) {
                (HERE, len) => at += len,
                (ELSEWHERE, _) => elsewhere += 1,
                _ => {}
            }
        }
        match slot(wanted) {
            (HERE, len) => Some(bytes.part(at, len)),
            (ELSEWHERE, _) => large.as_ref()?.0.get(elsewhere).cloned(),
            _ => None,
        }
    }

    /// The parts of the record from its texts on.
    fn texts(&self) -> Parts<'_> {
        match self {
            Record::Own { bytes, .. } => Parts(bytes, HEAD),
            Record::Filed { block, at } => {
                let mut parts = block.item(*at);
                parts.number();
                parts
            }
        }
    }

    pub(super) fn request(&self) -> Body {
        self.message(REQUEST).unwrap_or_default()
    }

    pub(super) fn response(&self) -> Option<Body> {
        self.message(RESPONSE)
    }

    pub(super) fn original_request(&self) -> Option<Body> {
        self.message(ORIGINAL_REQUEST)
    }

    pub(super) fn original_response(&self) -> Option<Body> {
        self.message(ORIGINAL_RESPONSE)
    }

    fn rest(&self) -> Rest {
        let mut parts = self.texts();
        Rest {
            title: parts.text(),
            cookies: parts.text(),
            note: parts.optional(),
            item_uuid: parts.optional(),
            timing: {
                let timed = parts.flag();
                let timing = Timing {
                    sent_ms: parts.number(),
                    start_nanos: parts.nanos(),
                    end_nanos: parts.nanos(),
                };
                timed.then_some(timing)
            },
            resp_len: parts.number() as usize,
        }
    }

    pub(super) fn title(&self) -> String {
        self.texts().text()
    }

    pub(super) fn cookies(&self) -> String {
        let mut parts = self.texts();
        parts.skip_text();
        parts.text()
    }

    pub(super) fn note(&self) -> Option<String> {
        let mut parts = self.texts();
        parts.skip_text();
        parts.skip_text();
        parts.optional()
    }

    /// The whole entry, with what `line` says of it.
    pub(super) fn entry(&self, line: Line<'_>) -> HistEntry {
        let rest = self.rest();
        let resp_raw = self.response();
        HistEntry {
            id: line.id,
            ts: line.ts,
            method: line.method().into(),
            host: line.host().into(),
            port: line.port,
            https: line.https,
            path: line.path().into(),
            status: line.status().into(),
            resp_len: rest.resp_len,
            req_raw: self.request(),
            note: rest.note,
            highlight: line.highlight,
            audited: line.audited,
            params: line.params,
            edited: line.edited,
            orig_req: self.message(ORIGINAL_REQUEST),
            orig_resp: self.message(ORIGINAL_RESPONSE),
            extension: line.extension().into(),
            title: rest.title,
            cookies: rest.cookies,
            listener_port: line.listener_port,
            ip: line.ip().into(),
            diffs: line.diffs(),
            item_uuid: rest.item_uuid,
            timing: rest.timing,
            source: line.source,
            mime_memo: resp_raw
                .as_ref()
                .map(|resp| MimeMemo::known(resp, line.mime))
                .unwrap_or_default(),
            resp_raw,
        }
    }
}

fn put_number(out: &mut Vec<u8>, n: u64) {
    out.extend(n.to_le_bytes());
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    put_number(out, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

fn put_optional(out: &mut Vec<u8>, text: Option<&str>) {
    out.push(text.is_some().into());
    put_text(out, text.unwrap_or_default());
}

/// Reads the parts of a record in turn. This process wrote it, or the file it
/// is from has a checksum of it, so what is not there reads as nothing rather
/// than as an error.
struct Parts<'a>(&'a [u8], usize);

impl Parts<'_> {
    fn number(&mut self) -> u64 {
        let bytes = self.0.get(self.1..).and_then(|rest| rest.first_chunk());
        self.skip(8);
        bytes.map_or(0, |bytes| u64::from_le_bytes(*bytes))
    }

    fn skip(&mut self, len: usize) {
        self.1 = self.1.saturating_add(len);
    }

    fn byte(&mut self) -> u8 {
        let byte = self.0.get(self.1).copied().unwrap_or_default();
        self.skip(1);
        byte
    }

    fn flag(&mut self) -> bool {
        self.byte() != 0
    }

    fn text(&mut self) -> String {
        let len = self.number() as usize;
        let from = self.1;
        self.skip(len);
        let bytes = self.0.get(from..self.1).unwrap_or_default();
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn skip_text(&mut self) {
        let len = self.number() as usize;
        self.skip(len);
    }

    /// Past what [`put_texts`] wrote.
    fn skip_texts(&mut self) {
        self.skip_text();
        self.skip_text();
        for _ in 0..2 {
            self.skip(1);
            self.skip_text();
        }
        // The timing and the response's length.
        self.skip(1 + 8 + 9 + 9 + 8);
    }

    /// A message of an item in the stored form.
    fn message(&mut self) -> Stored {
        match self.byte() {
            HERE => Stored::Empty,
            ELSEWHERE => {
                let hash = self.0.get(self.1..).and_then(|rest| rest.first_chunk());
                self.skip(32);
                hash.map_or(Stored::Absent, |hash| Stored::As(*hash))
            }
            _ => Stored::Absent,
        }
    }

    fn optional(&mut self) -> Option<String> {
        let there = self.flag();
        let text = self.text();
        there.then_some(text)
    }

    fn nanos(&mut self) -> Option<u64> {
        let there = self.flag();
        let n = self.number();
        there.then_some(n)
    }
}
