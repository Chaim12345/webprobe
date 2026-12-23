//! The index of a history (DL-6): for each item what tables show, sort and
//! filter by, in a fixed number of bytes and the text of its path. The
//! strings that repeat (hosts, methods, status codes, ...) are kept once in
//! [`Strings`], and a row holds their numbers.
//!
//! Rows are kept in chunks of [`ROWS`]. A chunk is also what a database
//! project stores, so that a project opens without reading its messages.
//! The texts that few readers want for every item (title, cookies, note)
//! are stored beside it ([`encode_texts`]).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use webprobe_support::hist::{HistEntry, HistSource};
use webprobe_support::sync::Mutex;

/// How many rows a chunk holds.
pub const ROWS: usize = 1024;

/// How many strings the first shelf of [`Strings`] holds; each one after it
/// holds twice as many as the one before.
const FIRST_SHELF: usize = 64;
const SHELVES: usize = 26;

/// One shelf of interned texts: each slot is filled once.
type Shelf = Box<[OnceLock<Arc<str>>]>;

/// The strings the rows of one history name by number. They are only added
/// to, so reading one takes no lock.
pub struct Strings {
    numbers: Mutex<HashMap<Arc<str>, u32>>,
    shelves: [OnceLock<Shelf>; SHELVES],
}

impl Default for Strings {
    fn default() -> Self {
        let strings = Strings {
            numbers: Default::default(),
            shelves: [const { OnceLock::new() }; SHELVES],
        };
        // The number of a string that is not there.
        strings.number("");
        strings
    }
}

/// The shelf string `number` is on, and its place there.
fn place(number: u32) -> (usize, usize) {
    let n = number as usize / FIRST_SHELF + 1;
    let shelf = n.ilog2() as usize;
    let before = ((1 << shelf) - 1) * FIRST_SHELF;
    (shelf, number as usize - before)
}

impl Strings {
    /// The number of `text`, which is added when it is new. 0 is the empty
    /// string.
    pub fn number(&self, text: &str) -> u32 {
        let mut numbers = self.numbers.lock();
        if let Some(number) = numbers.get(text) {
            return *number;
        }
        let Ok(number) = u32::try_from(numbers.len()) else {
            return 0;
        };
        let (shelf, at) = place(number);
        let Some(shelf_of) = self.shelves.get(shelf) else {
            return 0;
        };
        let slots = shelf_of.get_or_init(|| {
            let size = FIRST_SHELF << shelf;
            (0..size).map(|_| OnceLock::new()).collect()
        });
        let text: Arc<str> = text.into();
        // Only this thread, which holds the lock, fills the slot.
        let _ = slots[at].set(text.clone());
        numbers.insert(text, number);
        number
    }

    /// The string with this number; empty for one that was not given out.
    pub fn get(&self, number: u32) -> &str {
        let (shelf, at) = place(number);
        let slots = self.shelves.get(shelf).and_then(OnceLock::get);
        let text = slots.and_then(|slots| slots.get(at)?.get());
        text.map_or("", |text| &**text)
    }
}

/// What the index holds of one item, but for its strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexRow {
    pub id: u64,
    pub ts: u64,
    /// Where the path is in the chunk's text, and its length.
    path: (u32, u32),
    resp_len: u32,
    host: u32,
    ip: u32,
    extension: u32,
    method: u32,
    status: u32,
    content_type: u32,
    /// One more than the diff count, 0 for none. Not stored: like the entry's
    /// it is of one session.
    diffs: u16,
    pub port: u16,
    pub listener_port: u16,
    /// The response's MIME type as a code of `webprobe_support::mime`.
    pub mime: u16,
    pub https: bool,
    pub params: bool,
    pub edited: bool,
    /// Not stored either.
    pub audited: bool,
    pub has_response: bool,
    pub has_note: bool,
    pub has_title: bool,
    pub has_cookies: bool,
    pub highlight: Option<u8>,
    pub source: HistSource,
}

impl IndexRow {
    pub fn diffs(&self) -> Option<u32> {
        self.diffs.checked_sub(1).map(u32::from)
    }
}

/// The types of a response, for which it is read: apart, so that it is done
/// before a lock is taken.
pub struct Types {
    mime: u16,
    content_type: String,
}

impl Types {
    /// Types worked out before.
    pub fn known(mime: u16, content_type: String) -> Self {
        Types { mime, content_type }
    }

    pub(super) fn of(e: &HistEntry) -> Self {
        Types {
            mime: e.mime_code(),
            content_type: e.content_type(),
        }
    }
}

/// Some rows of a history, one after the other.
#[derive(Clone)]
pub struct Chunk {
    strings: Arc<Strings>,
    rows: Vec<IndexRow>,
    /// The paths, one after the other.
    text: String,
}

/// One row of a chunk with its strings.
#[derive(Clone, Copy)]
pub struct Line<'a> {
    chunk: &'a Chunk,
    row: &'a IndexRow,
}

impl std::ops::Deref for Line<'_> {
    type Target = IndexRow;
    fn deref(&self) -> &IndexRow {
        self.row
    }
}

impl<'a> Line<'a> {
    pub fn host(&self) -> &'a str {
        self.chunk.strings.get(self.row.host)
    }

    pub fn ip(&self) -> &'a str {
        self.chunk.strings.get(self.row.ip)
    }

    pub fn method(&self) -> &'a str {
        self.chunk.strings.get(self.row.method)
    }

    pub fn status(&self) -> &'a str {
        self.chunk.strings.get(self.row.status)
    }

    pub fn extension(&self) -> &'a str {
        self.chunk.strings.get(self.row.extension)
    }

    /// `type/subtype` of the response's Content-Type, in lower case.
    pub fn content_type(&self) -> &'a str {
        self.chunk.strings.get(self.row.content_type)
    }

    pub fn path(&self) -> &'a str {
        let (at, len) = self.row.path;
        let range = at as usize..at as usize + len as usize;
        self.chunk.text.get(range).unwrap_or_default()
    }

    pub fn resp_len(&self) -> usize {
        self.row.resp_len as usize
    }
}

impl Chunk {
    pub fn new(strings: Arc<Strings>) -> Self {
        Chunk {
            strings,
            rows: Vec::new(),
            text: String::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn line(&self, at: usize) -> Option<Line<'_>> {
        self.rows.get(at).map(|row| Line { chunk: self, row })
    }

    /// Line `at`, which must be there.
    pub(super) fn at(&self, at: usize) -> Line<'_> {
        Line {
            chunk: self,
            row: &self.rows[at],
        }
    }

    pub fn lines(&self) -> impl Iterator<Item = Line<'_>> {
        self.rows.iter().map(|row| Line { chunk: self, row })
    }

    /// Row `at`, which must be there.
    pub(super) fn row(&self, at: usize) -> &IndexRow {
        &self.rows[at]
    }

    /// Put a path into the text.
    fn add_path(&mut self, text: &str) -> (u32, u32) {
        let at = u32::try_from(self.text.len());
        // A chunk's paths together stay far below 4 GB: one is a request
        // line, whose length the proxy bounds. One that would not fit is
        // left out rather than cut at a wrong place.
        match (at, u32::try_from(text.len())) {
            (Ok(at), Ok(len)) if at.checked_add(len).is_some() => {
                self.text.push_str(text);
                (at, len)
            }
            _ => (0, 0),
        }
    }

    fn row_of(&self, e: &HistEntry, types: &Types, path: (u32, u32)) -> IndexRow {
        let number = |text: &str| self.strings.number(text);
        let diffs = |n: u32| u16::try_from(n.saturating_add(1)).unwrap_or(u16::MAX);
        IndexRow {
            id: e.id,
            ts: e.ts,
            path,
            resp_len: u32::try_from(e.resp_len).unwrap_or(u32::MAX),
            host: number(&e.host),
            ip: number(&e.ip),
            extension: number(&e.extension),
            method: number(&e.method),
            status: number(&e.status),
            content_type: number(&types.content_type),
            diffs: e.diffs.map_or(0, diffs),
            port: e.port,
            listener_port: e.listener_port,
            mime: types.mime,
            https: e.https,
            params: e.params,
            edited: e.edited,
            audited: e.audited,
            has_response: e.resp_raw.is_some(),
            has_note: e.note.is_some(),
            has_title: !e.title.is_empty(),
            has_cookies: !e.cookies.is_empty(),
            highlight: e.highlight,
            source: e.source,
        }
    }

    /// Add the row of `e`, whose derived fields (title, cookies, ...) are
    /// worked out.
    pub fn push(&mut self, e: &HistEntry) {
        self.push_with(e, &Types::of(e));
    }

    /// [`Self::push`] of an item whose response is not to be read again.
    pub fn push_with(&mut self, e: &HistEntry, types: &Types) {
        let path = self.add_path(&e.path);
        self.rows.push(self.row_of(e, types, path));
        self.fit();
    }

    /// A chunk that is full takes no more text.
    fn fit(&mut self) {
        if self.rows.len() == ROWS {
            self.text.shrink_to_fit();
        }
    }

    /// Add a row of another chunk, perhaps of another history.
    pub(super) fn push_copy(&mut self, line: Line<'_>) {
        let path = self.add_path(line.path());
        let mut row = line.row.clone();
        row.path = path;
        if !Arc::ptr_eq(&self.strings, &line.chunk.strings) {
            let number = |text: &str| self.strings.number(text);
            row.host = number(line.host());
            row.ip = number(line.ip());
            row.extension = number(line.extension());
            row.method = number(line.method());
            row.status = number(line.status());
            row.content_type = number(line.content_type());
        }
        self.rows.push(row);
        self.fit();
    }

    /// Row `at` is what `e` says from now on.
    pub(super) fn set(&mut self, at: usize, e: &HistEntry, types: &Types) {
        let same = self.line(at).is_some_and(|line| line.path() == e.path);
        let path = if same {
            self.rows[at].path
        } else {
            self.add_path(&e.path)
        };
        self.rows[at] = self.row_of(e, types, path);
    }

    /// Give the rows of host `host` without an address the address `ip`
    /// (numbers of this history's strings).
    pub(super) fn set_ip(&mut self, host: u32, ip: u32) {
        for row in &mut self.rows {
            if row.host == host && row.ip == 0 {
                row.ip = ip;
            }
        }
    }

    pub(super) fn lacks_ip(&self, host: u32) -> bool {
        self.rows.iter().any(|row| row.host == host && row.ip == 0)
    }

    /// The chunk as a project stores it. It names no string of another
    /// chunk, so each one can be replaced alone.
    pub fn encode(&self) -> Vec<u8> {
        let mut local: HashMap<u32, u32> = HashMap::new();
        let mut names: Vec<u32> = Vec::new();
        let mut rows = Vec::with_capacity(self.rows.len() * ROW_BYTES);
        for r in &self.rows {
            for n in [r.id, r.ts] {
                rows.extend(n.to_le_bytes());
            }
            for n in [r.path.0, r.path.1, r.resp_len] {
                rows.extend(n.to_le_bytes());
            }
            for n in [
                r.host,
                r.ip,
                r.extension,
                r.method,
                r.status,
                r.content_type,
            ] {
                let next = names.len() as u32;
                let n = *local.entry(n).or_insert_with(|| {
                    names.push(n);
                    next
                });
                rows.extend(n.to_le_bytes());
            }
            for n in [r.port, r.listener_port, r.mime] {
                rows.extend(n.to_le_bytes());
            }
            let flags = [
                r.https,
                r.params,
                r.edited,
                r.has_response,
                r.has_note,
                r.has_title,
                r.has_cookies,
            ];
            let bits = flags.iter().enumerate();
            rows.push(bits.fold(0, |all, (n, on)| all | (u8::from(*on) << n)));
            rows.push(
                r.highlight
                    .map_or(NO_HIGHLIGHT, |n| n.min(NO_HIGHLIGHT - 1)),
            );
            rows.push(r.source as u8);
        }
        let mut out = Vec::with_capacity(16 + rows.len() + self.text.len());
        out.push(VERSION);
        put_len(&mut out, self.rows.len());
        put_len(&mut out, names.len());
        for name in names {
            put_text(&mut out, self.strings.get(name));
        }
        out.extend(rows);
        put_text(&mut out, &self.text);
        out
    }

    /// The chunk [`Self::encode`] wrote, with its strings among `strings`.
    /// `None` for bytes that are not one, or one of a later version.
    pub fn decode(strings: &Arc<Strings>, bytes: &[u8]) -> Option<Self> {
        let mut parts = Parts(bytes);
        if parts.byte()? != VERSION {
            return None;
        }
        let count = parts.count()?;
        let mut names = Vec::new();
        for _ in 0..parts.count()? {
            names.push(strings.number(parts.text()?));
        }
        let mut fixed = Parts(parts.bytes(count.checked_mul(ROW_BYTES)?)?);
        let text = parts.text()?.to_string();
        if !parts.0.is_empty() {
            return None;
        }
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let (id, ts) = (fixed.u64()?, fixed.u64()?);
            let path = (fixed.u32()?, fixed.u32()?);
            let end = path.0.checked_add(path.1)?;
            text.get(path.0 as usize..end as usize)?;
            let resp_len = fixed.u32()?;
            let mut name = || names.get(fixed.u32()? as usize).copied();
            let (host, ip, extension) = (name()?, name()?, name()?);
            let (method, status, content_type) = (name()?, name()?, name()?);
            let (port, listener_port, mime) = (fixed.u16()?, fixed.u16()?, fixed.u16()?);
            let flags = fixed.byte()?;
            let on = |n: u8| flags & (1 << n) != 0;
            let highlight = Some(fixed.byte()?).filter(|n| *n != NO_HIGHLIGHT);
            rows.push(IndexRow {
                id,
                ts,
                path,
                resp_len,
                host,
                ip,
                extension,
                method,
                status,
                content_type,
                diffs: 0,
                port,
                listener_port,
                mime,
                https: on(0),
                params: on(1),
                edited: on(2),
                audited: false,
                has_response: on(3),
                has_note: on(4),
                has_title: on(5),
                has_cookies: on(6),
                highlight,
                source: HistSource::from_byte(fixed.byte()?),
            });
        }
        Some(Chunk {
            strings: strings.clone(),
            rows,
            text,
        })
    }
}

/// The version of the stored form.
const VERSION: u8 = 1;
/// The fixed part of a stored row.
const ROW_BYTES: usize = 2 * 8 + 3 * 4 + 6 * 4 + 3 * 2 + 3;
const NO_HIGHLIGHT: u8 = u8::MAX;

/// The texts of an item that its index row only says are there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Texts {
    pub title: String,
    pub cookies: String,
    pub note: Option<String>,
}

/// The [`Texts`] of `entries`, in order, as a project stores them.
pub fn encode_texts(entries: &[HistEntry]) -> Vec<u8> {
    let mut out = vec![VERSION];
    put_len(&mut out, entries.len());
    for e in entries {
        put_text(&mut out, &e.title);
        put_text(&mut out, &e.cookies);
        out.push(e.note.is_some().into());
        put_text(&mut out, e.note.as_deref().unwrap_or_default());
    }
    out
}

/// What [`encode_texts`] wrote; `None` for bytes that are not that.
pub fn decode_texts(bytes: &[u8]) -> Option<Vec<Texts>> {
    let mut parts = Parts(bytes);
    if parts.byte()? != VERSION {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..parts.count()? {
        let (title, cookies) = (parts.text()?.to_string(), parts.text()?.to_string());
        let noted = parts.byte()? != 0;
        let note = parts.text()?;
        out.push(Texts {
            title,
            cookies,
            note: noted.then(|| note.to_string()),
        });
    }
    parts.0.is_empty().then_some(out)
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend((len as u64).to_le_bytes());
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    put_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// Takes the parts of a stored form in turn; `None` past its end.
struct Parts<'a>(&'a [u8]);

impl<'a> Parts<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn count(&mut self) -> Option<usize> {
        usize::try_from(self.u64()?).ok()
    }

    fn text(&mut self) -> Option<&'a str> {
        let len = self.count()?;
        std::str::from_utf8(self.bytes(len)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64) -> HistEntry {
        HistEntry {
            id,
            ts: 1_700_000_000 + id,
            method: ["GET", "POST"][(id % 2) as usize].into(),
            host: format!("h{}.test", id % 3),
            port: 8000 + id as u16,
            https: id.is_multiple_of(2),
            path: format!("/caf\u{e9}/{id}?q=1"),
            status: "200".into(),
            resp_len: 40 + id as usize,
            resp_raw: Some(b"HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; a=b\r\n\r\n<p>".into()),
            note: id.is_multiple_of(3).then(|| format!("note {id}")),
            highlight: id.is_multiple_of(4).then_some(8),
            params: true,
            edited: id == 5,
            extension: "php".into(),
            title: if id == 2 { "A title".into() } else { "".into() },
            cookies: if id == 3 { "a=b".into() } else { "".into() },
            listener_port: 7000,
            ip: "127.0.0.1".into(),
            source: HistSource::ALL[(id % 3) as usize],
            ..Default::default()
        }
    }

    #[test]
    fn a_string_has_one_number_and_is_found_by_it() {
        let strings = Strings::default();
        assert_eq!((strings.number(""), strings.get(0)), (0, ""));
        let numbers: Vec<u32> = (0..1000)
            .map(|n| strings.number(&format!("s{n}")))
            .collect();
        for (n, number) in numbers.iter().enumerate() {
            assert_eq!(strings.get(*number), format!("s{n}"));
            assert_eq!(strings.number(&format!("s{n}")), *number);
        }
        assert_eq!(strings.get(5000), "", "not given out");
        assert_eq!(strings.get(u32::MAX), "");
    }

    /// A million of them are in memory (DL-6).
    #[test]
    fn an_index_row_takes_72_bytes() {
        assert_eq!(std::mem::size_of::<IndexRow>(), 72);
    }

    #[test]
    fn a_line_says_what_the_entry_does() {
        let mut chunk = Chunk::new(Default::default());
        let entries: Vec<HistEntry> = (0..20).map(entry).collect();
        entries.iter().for_each(|e| chunk.push(e));
        assert_eq!(chunk.len(), 20);
        for (line, e) in chunk.lines().zip(&entries) {
            assert_eq!((line.id, line.ts, line.port), (e.id, e.ts, e.port));
            assert_eq!(line.host(), e.host);
            assert_eq!(line.path(), e.path);
            assert_eq!(line.method(), e.method);
            assert_eq!(line.status(), e.status);
            assert_eq!(line.extension(), e.extension);
            assert_eq!(line.ip(), e.ip);
            assert_eq!(line.content_type(), "text/html");
            assert_eq!(line.mime, e.mime_code());
            assert_eq!(line.resp_len(), e.resp_len);
            assert_eq!(line.has_note, e.note.is_some());
            assert_eq!(line.has_title, !e.title.is_empty());
            assert_eq!(line.has_cookies, !e.cookies.is_empty());
            assert_eq!((line.highlight, line.source), (e.highlight, e.source));
        }
        assert!(chunk.line(20).is_none());
    }

    /// Strings get other numbers where they are read, and the rows still
    /// say the same.
    #[test]
    fn a_stored_chunk_reads_back_among_other_strings() {
        let mut chunk = Chunk::new(Default::default());
        let entries: Vec<HistEntry> = (0..20).map(entry).collect();
        entries.iter().for_each(|e| chunk.push(e));
        let bytes = chunk.encode();
        let strings = Arc::new(Strings::default());
        for other in ["x", "GET", "y"] {
            strings.number(other);
        }
        let back = Chunk::decode(&strings, &bytes).expect("a chunk");
        assert_eq!(back.encode(), bytes);
        for (line, e) in back.lines().zip(&entries) {
            assert_eq!(
                (line.host(), line.path()),
                (e.host.as_str(), e.path.as_str())
            );
            assert_eq!((line.method(), line.ip()), (e.method.as_str(), "127.0.0.1"));
            assert_eq!((line.edited, line.https), (e.edited, e.https));
        }
        let texts = decode_texts(&encode_texts(&entries)).expect("texts");
        assert_eq!(texts[2].title, "A title");
        assert_eq!(texts[3].cookies, "a=b");
        assert_eq!(texts[3].note.as_deref(), Some("note 3"));
        assert_eq!(texts[4], Texts::default());
    }

    #[test]
    fn damaged_bytes_are_no_chunk() {
        let mut chunk = Chunk::new(Default::default());
        (0..3).map(entry).for_each(|e| chunk.push(&e));
        let bytes = chunk.encode();
        let strings = Arc::new(Strings::default());
        for len in 0..bytes.len() {
            assert!(Chunk::decode(&strings, &bytes[..len]).is_none(), "{len}");
        }
        // Whatever a byte turns into, reading it does not panic.
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 0xff;
            if let Some(chunk) = Chunk::decode(&strings, &bad) {
                for line in chunk.lines() {
                    std::hint::black_box((line.path(), line.host()));
                }
            }
        }
        assert!(decode_texts(&[VERSION, 9, 9]).is_none());
    }
}
