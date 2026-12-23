//! What the index does not hold of an item: its messages, title, cookies,
//! note and so on. All of it is one piece of the on-disk store, so a row costs
//! one handle, and the disk space goes back when the last handle does.

use super::index::Line;
use webprobe_support::body::{Body, store_all};
use webprobe_support::hist::{HistEntry, MimeMemo, Timing};

/// A message this long that is in the store already is not copied into the
/// record: the record keeps its handle.
const LARGE: usize = 64 << 10;

#[derive(Clone)]
pub(super) struct Record {
    /// [`HEAD`] bytes, the texts, and the messages.
    bytes: Body,
    large: Option<Box<Large>>,
}

#[derive(Clone)]
struct Large(Vec<Body>);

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

impl Record {
    /// Writes to the store, so it is done before a lock is taken when it can
    /// be.
    pub(super) fn of(e: &HistEntry) -> Self {
        let mut out = vec![0; HEAD];
        put_text(&mut out, &e.title);
        put_text(&mut out, &e.cookies);
        put_optional(&mut out, e.note.as_deref());
        put_optional(&mut out, e.item_uuid.as_deref());
        out.push(e.timing.is_some().into());
        let timing = e.timing.unwrap_or_default();
        put_number(&mut out, timing.sent_ms);
        for nanos in [timing.start_nanos, timing.end_nanos] {
            out.push(nanos.is_some().into());
            put_number(&mut out, nanos.unwrap_or_default());
        }
        put_number(&mut out, e.resp_len as u64);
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
            let kind = if message.len() >= LARGE && message.is_stored() {
                large.push(message.clone());
                ELSEWHERE
            } else {
                out.extend_from_slice(message);
                HERE
            };
            out[slot] = kind;
            out[slot + 1..slot + 9].copy_from_slice(&(message.len() as u64).to_le_bytes());
        }
        Record {
            bytes: store_all(&out),
            large: (!large.is_empty()).then(|| Box::new(Large(large))),
        }
    }

    /// Give `h` what tells this record from any other of the process: where
    /// it is, without reading it, or its bytes when they are in memory.
    pub(super) fn name(&self, h: &mut impl std::hash::Hasher) {
        use std::hash::Hash as _;
        let large = self.large.iter().flat_map(|large| &large.0);
        for bytes in std::iter::once(&self.bytes).chain(large) {
            match bytes.stored_key() {
                Some(key) => (1u8, key).hash(h),
                None => (0u8, &bytes[..]).hash(h),
            }
        }
    }

    fn slot(&self, n: usize) -> (u8, usize) {
        let at = 8 + n * 9;
        let kind = self.bytes.get(at).copied().unwrap_or(ABSENT);
        (kind, Parts(&self.bytes, at + 1).number() as usize)
    }

    fn message(&self, wanted: usize) -> Option<Body> {
        let mut at = HEAD + Parts(&self.bytes, 0).number() as usize;
        let mut elsewhere = 0;
        for n in 0..wanted {
            match self.slot(n) {
                (HERE, len) => at += len,
                (ELSEWHERE, _) => elsewhere += 1,
                _ => {}
            }
        }
        match self.slot(wanted) {
            (HERE, len) => Some(self.bytes.part(at, len)),
            (ELSEWHERE, _) => self.large.as_ref()?.0.get(elsewhere).cloned(),
            _ => None,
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
        let mut parts = Parts(&self.bytes, HEAD);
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
        Parts(&self.bytes, HEAD).text()
    }

    pub(super) fn cookies(&self) -> String {
        let mut parts = Parts(&self.bytes, HEAD);
        parts.skip_text();
        parts.text()
    }

    pub(super) fn note(&self) -> Option<String> {
        let mut parts = Parts(&self.bytes, HEAD);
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

/// Reads the parts of a record in turn. This process wrote it, so what is
/// not there reads as nothing rather than as an error.
struct Parts<'a>(&'a [u8], usize);

impl Parts<'_> {
    fn number(&mut self) -> u64 {
        let bytes = self.0.get(self.1..).and_then(|rest| rest.first_chunk());
        self.1 += 8;
        bytes.map_or(0, |bytes| u64::from_le_bytes(*bytes))
    }

    fn flag(&mut self) -> bool {
        self.1 += 1;
        self.0.get(self.1 - 1).is_some_and(|b| *b != 0)
    }

    fn text(&mut self) -> String {
        let len = self.number() as usize;
        let bytes = self.0.get(self.1..self.1 + len).unwrap_or_default();
        self.1 += len;
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn skip_text(&mut self) {
        self.1 += self.number() as usize;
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
