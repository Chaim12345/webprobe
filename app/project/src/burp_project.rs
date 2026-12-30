//! Burp Suite project files (`.burp`): read one and convert it to a WebProbe
//! project. The layout this follows, with what is confirmed and what is
//! inferred, is in `docs/specs/BURP-PROJECT-FORMAT.md`.
//!
//! A project can be many gigabytes and may be damaged or hostile. The file is
//! mapped, not read; only records reachable from the project root are walked;
//! every address and length is checked against the file; and each message is
//! copied once, into the body store, so memory does not grow with the file.
//! What cannot be read is counted in [`Report::skipped`], never guessed.

use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use serde::Serialize;
use webprobe_session::history::Shot;
use webprobe_support::body::{Body, store_slice};
use webprobe_support::hist::{HistEntry, Timing};

use crate::net::Shared;
use crate::project::session_tools;
use crate::project::{
    ProjectData, ProjectEvidence, ProjectHistory, ProjectInterim, ProjectIssue,
    ProjectOrganizerItem, ProjectRepeater, ProjectRepeaterHistory, ProjectWebsocket,
    encode_message,
};

const MAGIC: [u8; 4] = [0x66, 0x85, 0x82, 0x80];
const HEADER_LEN: usize = 72;
/// Schema versions the field ids were taken from: the 2026.7.1 build and a
/// file written by 2026.11.3. 235 is that of 2026.12.4: a file of version 231
/// it had upgraded read the same as before
/// (`qa/burp-captures-2026-12-25/burp-2026.12.4`).
const KNOWN_SCHEMAS: [u16; 3] = [226, 231, 235];
const MAX_FORWARDS: usize = 64;
/// Longest name, comment or other text read from one record, in characters.
const MAX_TEXT: usize = 1 << 20;
/// Longest host name kept. A host is copied into every row of its service,
/// so a long one would be multiplied by the number of rows.
const MAX_HOST: usize = 1024;
/// The last millisecond of the year 9999: a later time is damage.
const MAX_TIME_MS: u64 = 253_402_300_799_999;
/// Most chunks of one comment followed: with the 100 characters of a chunk,
/// more than [`MAX_TEXT`]. They can form a loop.
const MAX_CHUNKS: usize = 1 << 14;
/// More target scope rules than this are not a scope anyone wrote. None is
/// taken then: leaving some out could put a host in scope.
const MAX_SCOPE_RULES: usize = 10_000;
/// Notes about single scope rules shown in a summary.
const MAX_SCOPE_NOTES: usize = 20;
/// Every item Burp stores takes at least this many bytes of the file (the
/// smallest seen, a scope rule with its text, takes 77).
const MIN_ITEM: u64 = 64;
/// The keys of an issue's own texts (field 16), as an extension's issue has.
const ISSUE_NAME: u64 = 0x0f;
const ISSUE_DETAIL: u64 = 0x26;
const ISSUE_REMEDIATION: u64 = 0x27;
/// Split projects continue in `<file>.1.cont`, `<file>.2.cont`, ...
const MAX_SEGMENTS: u64 = 4096;

#[derive(Debug, thiserror::Error)]
pub enum BurpProjectError {
    #[error("cannot read {}: {source}", .path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{} is not a Burp project file", .path.display())]
    NotBurp { path: PathBuf },
    #[error("{} is damaged: {what}", .path.display())]
    Damaged { path: PathBuf, what: &'static str },
}

/// What was read, and what was not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema_version: u16,
    pub records_read: u64,
    pub messages_read: u64,
    pub bytes_of_messages: u64,
    pub skipped: Vec<(String, u64)>,
}

impl Report {
    fn skip(&mut self, what: &str) {
        match self.skipped.iter_mut().find(|(w, _)| w == what) {
            Some((_, n)) => *n += 1,
            None => self.skipped.push((what.to_string(), 1)),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BurpService {
    pub host: String,
    pub port: u16,
    pub https: bool,
}

/// The three forms Burp keeps of one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BurpVersions {
    pub received: Option<Body>,
    pub auto_modified: Option<Body>,
    pub edited: Option<Body>,
}

impl BurpVersions {
    /// The form that went on the wire.
    pub fn sent(&self) -> Option<&Body> {
        self.edited
            .as_ref()
            .or(self.auto_modified.as_ref())
            .or(self.received.as_ref())
    }
}

#[derive(Clone, Debug, Default)]
pub struct BurpHistoryItem {
    pub number: u32,
    pub service: BurpService,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub ip: String,
    pub time_ms: u64,
    pub listener_port: u16,
    /// Index into Burp's nine highlight colours.
    pub highlight: Option<u8>,
    pub comment: Option<String>,
    pub request: BurpVersions,
    pub response: BurpVersions,
    pub response_start_ms: Option<u64>,
    pub response_end_ms: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct BurpExchange {
    pub request: Body,
    pub response: Option<Body>,
}

#[derive(Clone, Debug, Default)]
pub struct BurpSiteEntry {
    pub service: BurpService,
    pub path: String,
    pub method: String,
    pub status: u16,
    pub time_ms: u64,
    pub comment: Option<String>,
    pub request: Body,
    pub response: Option<Body>,
}

#[derive(Clone, Debug, Default)]
pub struct BurpRepeaterTab {
    pub name: String,
    pub service: BurpService,
    pub request: Body,
    pub history: Vec<BurpExchange>,
}

#[derive(Clone, Debug, Default)]
pub struct BurpIssue {
    pub service: BurpService,
    pub path: String,
    pub type_index: u32,
    /// Burp's code: -1 false positive, 1 information to 4 high.
    pub severity: i8,
    /// Burp's code: 1 tentative, 2 firm, 3 certain.
    pub confidence: u8,
    pub evidence: Vec<BurpExchange>,
    /// The issue's own name, when it is not one of Burp's types.
    pub name: Option<String>,
    /// The issue's own detail and remediation: HTML from outside.
    pub detail: Option<String>,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BurpScopeRule {
    Simple {
        include: bool,
        enabled: bool,
        prefix: String,
        subdomains: bool,
    },
    Advanced {
        include: bool,
        enabled: bool,
        protocol: u8,
        host: String,
        port: String,
        file: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct BurpOrganizerItem {
    pub service: BurpService,
    pub path: String,
    pub request: Body,
    pub response: Option<Body>,
    pub tool: String,
    pub comment: Option<String>,
    pub highlight: Option<u8>,
    pub time_ms: u64,
    pub status: u8,
}

#[derive(Clone, Debug, Default)]
pub struct BurpWebsocket {
    pub service: BurpService,
    pub time_ms: u64,
    pub to_server: bool,
    pub opcode: u8,
    pub connection: u64,
    pub payload: BurpVersions,
}

/// The file a [`BurpProject`] was read from, as it was then.
#[derive(Clone, Debug, Default)]
pub struct BurpSource {
    pub path: PathBuf,
    pub length: u64,
    pub next_free: u64,
}

#[derive(Clone, Debug, Default)]
pub struct BurpProject {
    pub source: BurpSource,
    pub history: Vec<BurpHistoryItem>,
    pub site_map: Vec<BurpSiteEntry>,
    /// Site-map paths with no message.
    pub site_links: Vec<(BurpService, String)>,
    pub repeater: Vec<BurpRepeaterTab>,
    pub issues: Vec<BurpIssue>,
    pub scope: Vec<BurpScopeRule>,
    pub organizer: Vec<BurpOrganizerItem>,
    pub websockets: Vec<BurpWebsocket>,
    pub report: Report,
}

/// True when the file starts as a Burp project does. WebProbe's own
/// single-file projects may also be named `.burp`, so the name says nothing.
pub fn is_burp_file(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && head == MAGIC
}

/// Read a Burp project. The file is opened read-only and never written.
pub fn read(path: &Path) -> Result<BurpProject, BurpProjectError> {
    let first = map_file(path)?;
    let mut maps = vec![first];
    let segment = maps[0]
        .get(48..56)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes);
    if maps[0].starts_with(&MAGIC) && segment > 0 && segment < i64::MAX as u64 {
        for i in 1..MAX_SEGMENTS {
            let mut name = path.as_os_str().to_owned();
            name.push(format!(".{i}.cont"));
            let part = PathBuf::from(name);
            if !part.is_file() {
                break;
            }
            maps.push(map_file(&part)?);
        }
    }
    let parts: Vec<&[u8]> = maps.iter().map(|m| &m[..]).collect();
    let mut burp = read_segments(&parts, path)?;
    if let Ok(canonical) = std::fs::canonicalize(path) {
        burp.source.path = canonical;
    }
    Ok(burp)
}

fn map_file(path: &Path) -> Result<memmap2::Mmap, BurpProjectError> {
    let fail = |source| BurpProjectError::Read {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::File::open(path).map_err(fail)?;
    // SAFETY: the mapping is read-only. Burp only appends to a project while
    // it runs; the import asks for a closed one, and a file truncated by
    // someone else during the read would end the process, as for any map.
    unsafe { memmap2::Mmap::map(&file) }.map_err(fail)
}

/// [`read`] over bytes already in memory (the file, or its segments).
fn read_segments(parts: &[&[u8]], path: &Path) -> Result<BurpProject, BurpProjectError> {
    let head = parts.first().copied().unwrap_or(&[]);
    if head.len() < HEADER_LEN || !head.starts_with(&MAGIC) {
        return Err(BurpProjectError::NotBurp {
            path: path.to_path_buf(),
        });
    }
    let damaged = |what| BurpProjectError::Damaged {
        path: path.to_path_buf(),
        what,
    };
    let total: u64 = parts.iter().map(|p| p.len() as u64).sum();
    // Read from the header itself: every other read goes through the
    // segment size, so that one cannot.
    let segment = head
        .get(48..56)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes);
    let mut reader = Reader {
        parts,
        segment,
        total,
        copied: 0,
        referenced: 0,
        slot_budget: Cell::new(total / 2 + 1024),
        text_budget: Cell::new(total.saturating_add(MAX_TEXT as u64)),
        scan_budget: Cell::new(total.saturating_mul(2)),
        item_budget: Cell::new(total / MIN_ITEM + 1024),
        exhausted: Cell::new(false),
        bodies: HashMap::new(),
        out: BurpProject::default(),
    };
    if reader.segment == 0 {
        return Err(damaged("the segment size is zero"));
    }
    reader.out.report.schema_version = reader.u16(14).unwrap_or(0);
    let root = reader
        .u64(64)
        .and_then(|at| reader.record(at))
        .ok_or_else(|| damaged("there is no readable project record"))?;
    if !KNOWN_SCHEMAS.contains(&reader.out.report.schema_version) {
        reader
            .out
            .report
            .skip("unknown schema version: only known field ids were read");
    }
    reader.out.source = BurpSource {
        path: path.to_path_buf(),
        length: parts[0].len() as u64,
        next_free: reader.u64(56).unwrap_or(0),
    };
    reader.project(&root);
    if reader.exhausted.get() {
        reader
            .out
            .report
            .skip("the file repeats its records too often: reading stopped early");
    }
    Ok(reader.out)
}

struct Record {
    at: u64,
    variant: u8,
    fields: Vec<(u8, u16)>,
}

impl Record {
    /// Address of a field's value.
    fn field(&self, id: u8) -> Option<u64> {
        let (_, offset) = self.fields.iter().find(|(i, _)| *i == id)?;
        self.at.checked_add(u64::from(*offset))
    }
}

struct Reader<'a> {
    parts: &'a [&'a [u8]],
    segment: u64,
    total: u64,
    /// Message bytes copied so far; bounded so that a file whose records
    /// share or overlap arrays cannot fill the disk.
    copied: u64,
    /// Bytes the items handed out refer to. Later conversion copies some of
    /// them, so many items sharing one huge message are bounded too.
    referenced: u64,
    /// List slots and characters still to be read. A sound file visits each
    /// about once; a hostile one can share one list among millions of records.
    slot_budget: Cell<u64>,
    text_budget: Cell<u64>,
    /// Bytes still to be searched for the end of a request line.
    scan_budget: Cell<u64>,
    /// Items still to be read. One takes far more memory than the 8-byte
    /// slot that names it, and the records of a hostile file can overlap.
    item_budget: Cell<u64>,
    /// A budget ran out, so something was left unread.
    exhausted: Cell<bool>,
    bodies: HashMap<u64, Body>,
    out: BurpProject,
}

impl<'a> Reader<'a> {
    fn bytes(&self, at: u64, len: u64) -> Option<&'a [u8]> {
        let part = usize::try_from(at.checked_div(self.segment)?).ok()?;
        let start = usize::try_from(at % self.segment).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.parts.get(part)?.get(start..end)
    }
    fn fixed<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        self.bytes(at, N as u64)?.try_into().ok()
    }
    fn u8(&self, at: u64) -> Option<u8> {
        self.fixed::<1>(at).map(|b| b[0])
    }
    fn u16(&self, at: u64) -> Option<u16> {
        self.fixed(at).map(u16::from_be_bytes)
    }
    fn i32(&self, at: u64) -> Option<i32> {
        self.fixed(at).map(i32::from_be_bytes)
    }
    fn u64(&self, at: u64) -> Option<u64> {
        self.fixed(at).map(u64::from_be_bytes)
    }

    /// The record at `at`, following forward pointers.
    fn record(&mut self, mut at: u64) -> Option<Record> {
        for _ in 0..=MAX_FORWARDS {
            if at == 0 {
                return None;
            }
            if self.u8(at)? & 1 == 0 {
                let [_, variant, _, count] = self.fixed::<4>(at)?;
                let table = self.bytes(at.checked_add(4)?, 3 * u64::from(count))?;
                let first = 4 + 3 * u16::from(count);
                let mut fields = Vec::with_capacity(usize::from(count));
                for [id, high, low] in table.as_chunks::<3>().0 {
                    let offset = u16::from_be_bytes([*high, *low]);
                    if offset < first {
                        return None;
                    }
                    fields.push((*id, offset));
                }
                self.out.report.records_read += 1;
                return Some(Record {
                    at,
                    variant,
                    fields,
                });
            }
            at = self.u64(at.checked_add(1)?)?;
        }
        None
    }

    fn int(&self, r: &Record, id: u8) -> Option<i32> {
        self.i32(r.field(id)?)
    }
    /// A long that is not negative: Burp writes -1 for a time not measured.
    fn long(&self, r: &Record, id: u8) -> Option<u64> {
        r.field(id)
            .and_then(|at| self.u64(at))
            .filter(|v| *v <= i64::MAX as u64)
    }
    /// A time in epoch milliseconds, 0 when there is none.
    fn time(&mut self, r: &Record, id: u8) -> u64 {
        let time = self.long(r, id).unwrap_or(0);
        if time > MAX_TIME_MS {
            self.out.report.skip("time after the year 9999");
            return 0;
        }
        time
    }
    fn short(&self, r: &Record, id: u8) -> u16 {
        r.field(id).and_then(|at| self.u16(at)).unwrap_or(0)
    }
    fn byte(&self, r: &Record, id: u8) -> u8 {
        r.field(id).and_then(|at| self.u8(at)).unwrap_or(0)
    }
    fn flag(&self, r: &Record, id: u8) -> bool {
        self.byte(r, id) != 0
    }
    fn pointer(&self, r: &Record, id: u8) -> Option<u64> {
        self.u64(r.field(id)?).filter(|p| *p != 0)
    }
    fn child(&mut self, r: &Record, id: u8) -> Option<Record> {
        let at = self.pointer(r, id)?;
        let found = self.record(at);
        if found.is_none() {
            self.out.report.skip("unreadable record");
        }
        found
    }

    /// The data address and element count of the array at `at`.
    fn array(&self, at: u64, width: u64) -> Option<(u64, u64)> {
        let total = u64::try_from(self.i32(at)?).ok()?;
        let count = u64::try_from(self.i32(at.checked_add(4)?)?).ok()?;
        let len = count.checked_mul(width)?;
        if total < 8 || len > total - 8 {
            return None;
        }
        let data = at.checked_add(8)?;
        self.bytes(data, len)?;
        Some((data, count))
    }

    /// The byte array field `id`, as a slice of the file.
    fn raw(&mut self, r: &Record, id: u8) -> Option<&'a [u8]> {
        let at = self.pointer(r, id)?;
        let found = self.array(at, 1).and_then(|(data, n)| self.bytes(data, n));
        if found.is_none() {
            self.out.report.skip("unreadable byte array");
        }
        found
    }

    /// The message field `id`, copied once into the body store.
    fn body(&mut self, r: &Record, id: u8) -> Option<Body> {
        let at = self.pointer(r, id)?;
        if let Some(body) = self.bodies.get(&at).cloned() {
            return self.refer(body.len() as u64).then_some(body);
        }
        let bytes = self.raw(r, id)?;
        let body = self.keep(bytes)?;
        self.bodies.insert(at, body.clone());
        Some(body)
    }

    /// Whether `len` more message bytes may be copied and handed out.
    fn room(&mut self, len: u64) -> bool {
        if self.copied.saturating_add(len) > self.total.saturating_mul(2) {
            self.out.report.skip("message over the copy limit");
            return false;
        }
        if self.referenced.saturating_add(len) > self.total.saturating_mul(4) {
            self.out.report.skip("message referenced too often");
            return false;
        }
        true
    }

    fn keep(&mut self, bytes: &[u8]) -> Option<Body> {
        let len = bytes.len() as u64;
        if !self.room(len) || !self.refer(len) {
            return None;
        }
        self.copied += len;
        self.out.report.messages_read += 1;
        self.out.report.bytes_of_messages += len;
        Some(store_slice(bytes))
    }

    fn refer(&mut self, len: u64) -> bool {
        let next = self.referenced.saturating_add(len);
        if next > self.total.saturating_mul(4) {
            self.out.report.skip("message referenced too often");
            return false;
        }
        self.referenced = next;
        true
    }

    /// Take `n` from a budget; false, and the budget spent, when it is short.
    fn spend(&self, budget: &Cell<u64>, n: u64) -> bool {
        let left = budget.get().checked_sub(n);
        budget.set(left.unwrap_or(0));
        if left.is_none() {
            self.exhausted.set(true);
        }
        left.is_some()
    }

    /// Whether one more item may be read.
    fn admit(&self) -> bool {
        self.spend(&self.item_budget, 1)
    }

    /// A byte array read as text, cut to [`MAX_TEXT`].
    fn lossy(&mut self, bytes: &[u8]) -> String {
        let cut = &bytes[..bytes.len().min(MAX_TEXT)];
        if cut.len() < bytes.len() {
            self.out.report.skip("text cut at 1048576 characters");
        }
        if self.spend(&self.text_budget, cut.len() as u64) {
            String::from_utf8_lossy(cut).into_owned()
        } else {
            String::new()
        }
    }

    /// The UTF-16BE characters of the array at `at`, cut to [`MAX_TEXT`].
    fn chars(&mut self, at: u64) -> Option<Vec<u16>> {
        let (data, count) = self.array(at, 2)?;
        let take = count.min(MAX_TEXT as u64);
        if take < count {
            self.out.report.skip("text cut at 1048576 characters");
        }
        if !self.spend(&self.text_budget, take) {
            return None;
        }
        Some(
            self.bytes(data, take * 2)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect(),
        )
    }

    /// A string field, empty when it is null or cannot be read.
    fn string(&mut self, r: &Record, id: u8) -> String {
        self.readable_string(r, id).unwrap_or_default()
    }

    /// A string field, empty when it is null; None (counted) when it is there
    /// and cannot be read.
    fn readable_string(&mut self, r: &Record, id: u8) -> Option<String> {
        match self.pointer(r, id) {
            Some(at) => self.string_at(at),
            None => Some(String::new()),
        }
    }

    /// The string record at `at`.
    fn string_at(&mut self, at: u64) -> Option<String> {
        let text = self.record(at).and_then(|s| match self.pointer(&s, 0) {
            Some(chars) => self.chars(chars),
            None => Some(Vec::new()),
        });
        if text.is_none() {
            self.out.report.skip("unreadable text");
        }
        text.map(|c| String::from_utf16_lossy(&c))
    }

    /// An editable string field: names, methods, comments.
    fn text(&mut self, r: &Record, id: u8) -> Option<String> {
        let s = self.child(r, id)?;
        let mut units = Vec::new();
        if self.editable(&s, &mut units).is_none() {
            // What was read before the damage is still shown.
            self.out.report.skip("unreadable text");
        }
        (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
    }

    /// The characters of an editable string; None when some are missing.
    fn editable(&mut self, s: &Record, units: &mut Vec<u16>) -> Option<()> {
        let declared = usize::try_from(self.int(s, 0)?).ok()?;
        let len = declared.min(MAX_TEXT);
        if len < declared {
            self.out.report.skip("text cut at 1048576 characters");
        }
        if len == 0 {
            return Some(());
        }
        let chunks = self.pointer(s, 3)?;
        for chunk in self.list(chunks) {
            if units.len() >= len {
                break;
            }
            units.extend(self.chars(chunk)?);
        }
        let whole = units.len() >= len;
        units.truncate(len);
        whole.then_some(())
    }

    /// The newer comment form: the chunk at field 2 and the chunks after it.
    /// Field 1 is the project's pool of unused chunks, which every comment
    /// names: nothing in it belongs to this one.
    fn notes(&mut self, r: &Record, id: u8) -> Option<String> {
        let notes = self.child(r, id)?;
        let mut units = Vec::new();
        let mut whole = true;
        let mut next = self.pointer(&notes, 2);
        let mut followed = 0;
        while let Some(at) = next {
            followed += 1;
            if followed > MAX_CHUNKS {
                whole = false;
                break;
            }
            next = self.chunk(at, &mut units);
            whole &= next.is_some();
            next = next.filter(|at| *at != 0);
        }
        if !whole {
            self.out.report.skip("unreadable text");
        }
        (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
    }

    /// Add one chunk of a comment to `units`; the address of the next chunk,
    /// 0 after the last. None when the text cannot be read or is too long.
    fn chunk(&mut self, at: u64, units: &mut Vec<u16>) -> Option<u64> {
        if units.len() >= MAX_TEXT || !self.spend(&self.slot_budget, 1) {
            return None;
        }
        let chunk = self.record(at)?;
        let len = usize::try_from(self.int(&chunk, 2)?).ok()?;
        if len > 0 {
            let chars = self.pointer(&chunk, 1)?;
            let part = self.chars(chars)?;
            units.extend(part.get(..len)?);
        }
        Some(self.pointer(&chunk, 3).unwrap_or(0))
    }

    /// Up to `size` slots of a pointer array from slot `from`; an empty
    /// slot is 0.
    fn slots(&self, at: u64, from: u64, size: u64) -> Option<Vec<u64>> {
        let (data, count) = self.array(at, 8)?;
        let from = from.min(count);
        let take = size.min(count - from);
        let data = data.checked_add(from * 8)?;
        if !self.spend(&self.slot_budget, take) {
            return None;
        }
        Some(
            self.bytes(data, take * 8)?
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_be_bytes(*c))
                .collect(),
        )
    }

    /// The declared size of a list record, refused when no file this long
    /// could hold that many items.
    fn size(&self, list: &Record, id: u8) -> Option<u64> {
        let size = u64::try_from(self.int(list, id)?).ok()?;
        (size <= self.total / 8).then_some(size)
    }

    /// The items of the plain list at `at`, without the empty slots.
    fn list(&mut self, at: u64) -> Vec<u64> {
        let mut items = self.list_slots(at);
        items.retain(|p| *p != 0);
        items
    }

    /// The slots of the plain list at `at`; an empty one is 0.
    fn list_slots(&mut self, at: u64) -> Vec<u64> {
        let items = self.record(at).and_then(|r| {
            let size = self.size(&r, 0)?;
            if size == 0 {
                return Some(Vec::new());
            }
            let array = self.pointer(&r, 1)?;
            let slots = self.slots(array, 0, size)?;
            if (slots.len() as u64) < size {
                self.out.report.skip("damaged list");
            }
            Some(slots)
        });
        items.unwrap_or_else(|| {
            self.out.report.skip("damaged list");
            Vec::new()
        })
    }

    /// The items of the paged list at `at`.
    fn paged(&mut self, at: u64) -> Vec<u64> {
        // Field 3 is the slot the list starts at: items removed from the
        // front leave their slots behind.
        let Some((size, width, pages, mut skip)) = self.record(at).and_then(|r| {
            let size = self.size(&r, 0)?;
            let width = self.int(&r, 1).and_then(|w| u64::try_from(w).ok());
            let start = self.int(&r, 3).and_then(|s| u64::try_from(s).ok());
            let width = width.filter(|w| *w > 0);
            Some((size, width, self.pointer(&r, 2), start.unwrap_or(0)))
        }) else {
            self.out.report.skip("damaged list");
            return Vec::new();
        };
        let mut out = Vec::new();
        if size == 0 {
            return out;
        }
        let pages = match pages {
            Some(pages) => self.list_slots(pages),
            None => Vec::new(),
        };
        // Slots, not items: an empty slot uses up the size, and a page that
        // is empty or unreadable still holds its place in the list.
        let mut left = size;
        for page in pages {
            let held = match page {
                0 => 0,
                page => self.array(page, 8).map_or(0, |(_, count)| count),
            };
            let width = width.unwrap_or(held);
            if skip >= width {
                skip -= width;
                continue;
            }
            let take = left.min(width - skip);
            let there = take.min(held.saturating_sub(skip));
            if there < take {
                self.out.report.skip("damaged list");
            }
            if there > 0 {
                let slots = self.slots(page, skip, there).unwrap_or_default();
                out.extend(slots.into_iter().filter(|p| *p != 0));
            }
            skip = 0;
            left -= take;
            if left == 0 {
                break;
            }
        }
        if left > 0 {
            self.out.report.skip("damaged list");
        }
        out
    }

    fn items(&mut self, r: &Record, id: u8) -> Vec<u64> {
        match self.pointer(r, id) {
            Some(at) => self.list(at),
            None => Vec::new(),
        }
    }

    fn paged_items(&mut self, r: &Record, id: u8) -> Vec<u64> {
        match self.pointer(r, id) {
            Some(at) => self.paged(at),
            None => Vec::new(),
        }
    }

    /// The `(key, value)` entries of the hash map or set field `id`.
    fn entries(&mut self, r: &Record, id: u8) -> Vec<(u64, u64)> {
        match self.pointer(r, id) {
            Some(at) => self.entries_at(at),
            None => Vec::new(),
        }
    }

    /// The `(key, value)` entries of the hash map or set at `at`.
    fn entries_at(&mut self, at: u64) -> Vec<(u64, u64)> {
        let Some(mut set) = self.record(at) else {
            self.out.report.skip("damaged map");
            return Vec::new();
        };
        // A map is a record around its set.
        if set.fields.len() == 1 {
            let Some(inner) = self.child(&set, 0) else {
                return Vec::new();
            };
            set = inner;
        }
        let mut out = Vec::new();
        for at in self.paged_items(&set, 3) {
            let entry = self.record(at).and_then(|bucket| {
                let count = u64::try_from(self.int(&bucket, 0)?).ok()?;
                if count == 0 {
                    return Some(Vec::new());
                }
                let array = self.pointer(&bucket, 1)?;
                let total = u64::try_from(self.i32(array)?).ok()?;
                let len = count.checked_mul(24)?;
                if total < 8 || len > total - 8 {
                    return None;
                }
                let data = self.bytes(array.checked_add(8)?, len)?;
                // An entry is three slots wide. Every issue has a map, and
                // they can all name one large bucket.
                if !self.spend(&self.slot_budget, len / 8) {
                    return None;
                }
                Some(
                    data.as_chunks::<24>()
                        .0
                        .iter()
                        .filter_map(|e| {
                            let word = |i: usize| e[i..i + 8].try_into().map(u64::from_be_bytes);
                            Some((word(8).ok()?, word(16).ok()?))
                        })
                        .collect(),
                )
            });
            match entry {
                Some(found) => out.extend(found),
                None => self.out.report.skip("damaged map"),
            }
            if out.len() as u64 > self.total / 24 {
                self.out.report.skip("damaged map");
                break;
            }
        }
        out
    }

    fn project(&mut self, root: &Record) {
        if let Some(proxy) = self.child(root, 1) {
            self.history(&proxy);
            self.websockets(&proxy);
        }
        if let Some(repeater) = self.child(root, 2) {
            self.repeater(&repeater);
        }
        if let Some(site) = self.child(root, 3) {
            self.site_map(&site);
        }
        if let Some(settings) = self.child(root, 4)
            && let Some(target) = self.child(&settings, 7)
        {
            self.scope(&target);
        }
        if let Some(organizer) = self.child(root, 13) {
            self.organizer(&organizer);
        }
    }

    /// The records of two views of one list, each once.
    fn union(&mut self, r: &Record, first: u8, second: u8) -> Vec<u64> {
        let mut all = self.paged_items(r, first);
        all.extend(self.paged_items(r, second));
        let mut seen = HashSet::new();
        all.retain(|at| seen.insert(*at));
        all
    }

    fn service(&mut self, service: &Record) -> BurpService {
        let mut host = self.string(service, 0);
        if host.len() > MAX_HOST {
            self.out.report.skip("host name too long");
            host = String::new();
        }
        BurpService {
            host,
            port: self
                .int(service, 1)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(0),
            https: self.flag(service, 2),
        }
    }

    /// A URL record field: its service and its path with the query.
    fn url(&mut self, r: &Record, id: u8) -> (BurpService, String) {
        let Some(url) = self.child(r, id) else {
            return Default::default();
        };
        let service = self
            .child(&url, 0)
            .map(|s| self.service(&s))
            .unwrap_or_default();
        let path = self.raw(&url, 1).map(|p| self.lossy(p)).unwrap_or_default();
        (service, path)
    }

    /// A message stored as bytes, or (HTTP/2) as a header list and a body.
    fn message(&mut self, r: &Record, body: u8, headers: u8) -> Option<Body> {
        let pairs = self.items(r, headers);
        if pairs.is_empty() {
            return self.body(r, body);
        }
        let mut fields = Vec::new();
        for at in pairs {
            let Some(pair) = self.record(at) else {
                self.out.report.skip("unreadable HTTP/2 header");
                return None;
            };
            let name = self.raw(&pair, 1)?;
            let value = self.raw(&pair, 2).unwrap_or(&[]);
            fields.push((name, value));
            // Bounded like any other copy of the file's bytes.
            if fields.len() > 10_000 {
                self.out.report.skip("HTTP/2 message with too many headers");
                return None;
            }
        }
        let bytes = self.raw(r, body).unwrap_or(&[]);
        let size: u64 = fields.iter().map(|(n, v)| (n.len() + v.len()) as u64).sum();
        // Checked before the message is built: many items can name the same
        // large arrays, and each would be put together only to be refused.
        if !self.room(size.saturating_add(bytes.len() as u64)) {
            return None;
        }
        let message = http2_message(&fields, bytes);
        self.out
            .report
            .skip("HTTP/2 head rebuilt from its header list (no wire form is stored)");
        self.keep(&message)
    }

    fn history(&mut self, proxy: &Record) {
        for at in self.union(proxy, 0, 1) {
            if !self.admit() {
                break;
            }
            let Some(r) = self.record(at) else {
                self.out.report.skip("unreadable history item");
                continue;
            };
            let request = BurpVersions {
                received: self.message(&r, 15, 21),
                auto_modified: self.message(&r, 16, 22),
                edited: self.message(&r, 17, 23),
            };
            if request.sent().is_none() {
                self.out.report.skip("history item with no request");
                continue;
            }
            let response = BurpVersions {
                received: self.body(&r, 18),
                auto_modified: self.body(&r, 19),
                edited: self.body(&r, 20),
            };
            let (service, path) = self.url(&r, 2);
            let comment = self.notes(&r, 27).or_else(|| self.text(&r, 12));
            // 0 is a measured time: a local server answers within the
            // millisecond.
            let answered = response.sent().is_some();
            let start = self.long(&r, 28).filter(|_| answered);
            let end = self.long(&r, 29).filter(|_| answered);
            let item = BurpHistoryItem {
                number: self
                    .int(&r, 0)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0),
                service,
                method: self.string(&r, 1),
                path,
                status: self.short(&r, 6),
                ip: self.string(&r, 4),
                time_ms: self.time(&r, 11),
                listener_port: self
                    .int(&r, 14)
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(0),
                highlight: highlight(self.byte(&r, 13)),
                comment,
                request,
                response,
                response_start_ms: start,
                response_end_ms: end,
            };
            self.out.history.push(item);
        }
        self.out.history.sort_by_key(|h| h.number);
    }

    fn websockets(&mut self, proxy: &Record) {
        for at in self.union(proxy, 2, 3) {
            if !self.admit() {
                break;
            }
            let Some(r) = self.record(at) else {
                self.out.report.skip("unreadable WebSocket message");
                continue;
            };
            let payload = BurpVersions {
                received: self.body(&r, 9),
                auto_modified: self.body(&r, 10),
                edited: self.body(&r, 11),
            };
            if payload.sent().is_none() {
                self.out.report.skip("WebSocket message with no payload");
                continue;
            }
            let (service, _) = self.url(&r, 1);
            let item = BurpWebsocket {
                service,
                time_ms: self.time(&r, 4),
                to_server: self.flag(&r, 8),
                opcode: self
                    .int(&r, 3)
                    .and_then(|v| u8::try_from(v).ok())
                    .unwrap_or(0),
                connection: self
                    .int(&r, 14)
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(0),
                payload,
            };
            self.out.websockets.push(item);
        }
    }

    fn repeater(&mut self, repeater: &Record) {
        for at in self.items(repeater, 1) {
            if !self.admit() {
                break;
            }
            let Some(tab) = self.record(at) else {
                self.out.report.skip("unreadable Repeater tab");
                continue;
            };
            if tab.variant != 0 {
                self.out.report.skip("WebSocket Repeater tab");
                continue;
            }
            let Some(request) = self.message(&tab, 4, 5) else {
                self.out.report.skip("Repeater tab with no request");
                continue;
            };
            let mut history = Vec::new();
            for at in self.items(&tab, 2) {
                if !self.admit() {
                    break;
                }
                let Some(entry) = self.record(at) else {
                    self.out.report.skip("unreadable Repeater history entry");
                    continue;
                };
                if let Some(request) = self.message(&entry, 2, 10) {
                    let response = self.body(&entry, 3);
                    history.push(BurpExchange { request, response });
                } else {
                    self.out
                        .report
                        .skip("Repeater history entry with no request");
                }
            }
            let service = self
                .child(&tab, 3)
                .map(|s| self.service(&s))
                .unwrap_or_default();
            let name = self.text(&tab, 0).unwrap_or_default();
            self.out.repeater.push(BurpRepeaterTab {
                name,
                service,
                request,
                history,
            });
        }
    }

    /// Both site maps and every node's children, each node once.
    fn site_map(&mut self, site: &Record) {
        let mut queue: VecDeque<u64> = VecDeque::new();
        for id in [0, 2] {
            queue.extend(self.entries(site, id).into_iter().map(|(_, v)| v));
        }
        queue.extend(self.entries(site, 3).into_iter().map(|(k, _)| k));
        // Marked when queued, so the queue never holds a node twice.
        let mut seen = HashSet::new();
        queue.retain(|at| seen.insert(*at));
        let mut issues = HashSet::new();
        while let Some(at) = queue.pop_front() {
            if !self.admit() {
                break;
            }
            let Some(node) = self.record(at) else {
                self.out.report.skip("unreadable site-map node");
                continue;
            };
            let children = self.items(&node, 3);
            let leaf = children.is_empty();
            queue.extend(children.into_iter().filter(|c| seen.insert(*c)));
            if node.variant != 3 && node.variant != 4 {
                continue;
            }
            // A path node also holds the issues raised on it.
            if node.variant == 3
                && let Some(holder) = self.child(&node, 35)
            {
                for issue in self.items(&holder, 0) {
                    if issues.insert(issue) {
                        self.issue(issue);
                    }
                }
            }
            let (service, path) = self.url(&node, 0);
            let stored = self.child(&node, 33);
            let request = stored.as_ref().and_then(|m| self.body(m, 0));
            match (stored, request) {
                (Some(m), Some(request)) => {
                    let response = self.body(&m, 1);
                    let method = self.text(&m, 4).unwrap_or_default();
                    let marks = self.child(&node, 34);
                    let comment = marks.as_ref().and_then(|m| self.notes(m, 2));
                    if marks.is_some_and(|m| self.byte(&m, 1) != 0) {
                        self.out.report.skip("highlight of a site-map item");
                    }
                    let entry = BurpSiteEntry {
                        service,
                        path,
                        method,
                        status: self.short(&m, 5),
                        time_ms: self.time(&m, 3),
                        comment,
                        request,
                        response,
                    };
                    self.out.site_map.push(entry);
                }
                _ if leaf && !path.is_empty() => self.out.site_links.push((service, path)),
                _ => {}
            }
        }
    }

    fn issue(&mut self, at: u64) {
        let Some(r) = self.record(at) else {
            self.out.report.skip("unreadable issue");
            return;
        };
        let mut evidence = Vec::new();
        for at in self.items(&r, 12) {
            if !self.admit() {
                break;
            }
            let found = evidence.len();
            if let Some(entry) = self.record(at) {
                for id in 32..=36 {
                    self.evidence(&entry, id, &mut evidence);
                }
            }
            if evidence.len() == found {
                self.out.report.skip("issue evidence not decoded");
            }
        }
        let service = self
            .child(&r, 1)
            .map(|s| self.service(&s))
            .unwrap_or_default();
        let path = self.raw(&r, 2).map(|p| self.lossy(p)).unwrap_or_default();
        let or = |over: u8, base: u8| if over != 0 { over } else { base };
        let [name, detail, remediation] = self.issue_texts(&r);
        // Field 15 held the type in every issue seen, and field 10 was 0.
        let type_index = [15, 10]
            .into_iter()
            .filter_map(|id| u32::try_from(self.int(&r, id)?).ok())
            .find(|t| *t != 0)
            .unwrap_or(0);
        if detail.is_none() {
            self.out
                .report
                .skip("issue detail text (Burp generates it from the issue type)");
        }
        let issue = BurpIssue {
            service,
            path,
            type_index,
            severity: or(self.byte(&r, 8), self.byte(&r, 6)).cast_signed(),
            confidence: or(self.byte(&r, 9), self.byte(&r, 7)),
            evidence,
            name,
            detail,
            remediation,
        };
        self.out.issues.push(issue);
    }

    /// The name, detail and remediation an issue holds itself (field 16), as
    /// one raised by an extension does.
    fn issue_texts(&mut self, r: &Record) -> [Option<String>; 3] {
        let mut texts = [None, None, None];
        for (key, at) in self.entries(r, 16) {
            let place = match key {
                ISSUE_NAME => 0,
                ISSUE_DETAIL => 1,
                ISSUE_REMEDIATION => 2,
                _ => {
                    self.out
                        .report
                        .skip("issue text other than name, detail and remediation");
                    continue;
                }
            };
            texts[place] = self.string_at(at).filter(|t| !t.is_empty());
        }
        texts
    }

    /// Messages reached from evidence field `id`: a message record, or a
    /// list of them. A field of another kind yields nothing.
    fn evidence(&mut self, entry: &Record, id: u8, out: &mut Vec<BurpExchange>) {
        let Some(at) = self.pointer(entry, id) else {
            return;
        };
        let Some(target) = self.record(at) else {
            return;
        };
        if let Some(found) = self.exchange(&target) {
            out.push(found);
            return;
        }
        let Some(size) = self.size(&target, 0) else {
            return;
        };
        let Some(array) = self.pointer(&target, 1) else {
            return;
        };
        for at in self.slots(array, 0, size).unwrap_or_default() {
            if !self.admit() {
                break;
            }
            if let Some(found) = self.record(at).and_then(|r| self.exchange(&r)) {
                out.push(found);
            }
        }
    }

    /// `r` as a message record, if field 2 holds a request.
    fn exchange(&mut self, r: &Record) -> Option<BurpExchange> {
        let at = self.pointer(r, 2)?;
        let (data, len) = self.array(at, 1)?;
        let h2 = r
            .field(10)
            .and_then(|f| self.u64(f))
            .is_some_and(|p| p != 0);
        let bytes = self.bytes(data, len)?;
        if !h2 && !self.starts_as_request(bytes) {
            return None;
        }
        let request = self.message(r, 2, 10)?;
        let response = self.body(r, 3);
        Some(BurpExchange { request, response })
    }

    /// Whether `bytes` start with a request line. The search for its end is
    /// charged: many records can name one large array that has none.
    fn starts_as_request(&mut self, bytes: &[u8]) -> bool {
        let limit = usize::try_from(self.scan_budget.get()).unwrap_or(usize::MAX);
        let seen = &bytes[..bytes.len().min(limit)];
        let end = seen.iter().position(|b| *b == b'\r' || *b == b'\n');
        if end.is_none() && seen.len() < bytes.len() {
            self.exhausted.set(true);
        }
        let line = &seen[..end.unwrap_or(seen.len())];
        self.spend(&self.scan_budget, line.len() as u64) && is_request(line)
    }

    fn scope(&mut self, target: &Record) {
        self.scope_lists(target);
        // With an exclude rule missing the scope would be wider than Burp's.
        if self.out.scope.len() > MAX_SCOPE_RULES || self.exhausted.get() {
            self.out.scope = Vec::new();
            self.out
                .report
                .skip("target scope with too many rules, or read in part: none was taken");
        }
    }

    fn scope_lists(&mut self, target: &Record) {
        for (id, include) in [(27, true), (28, false)] {
            let Some(list) = self.child(target, id) else {
                continue;
            };
            for at in self.items(&list, 1) {
                if self.out.scope.len() > MAX_SCOPE_RULES {
                    return;
                }
                let Some(r) = self.record(at) else {
                    self.out.report.skip("unreadable scope rule");
                    continue;
                };
                let texts = [2, 3, 4].map(|id| self.readable_string(&r, id));
                // An empty expression matches anything. In an exclude that
                // is the safe side; an include would take in every host.
                if include && texts.iter().any(Option::is_none) {
                    self.out.report.skip("unreadable scope rule");
                    continue;
                }
                let [host, port, file] = texts.map(Option::unwrap_or_default);
                let rule = BurpScopeRule::Advanced {
                    include,
                    enabled: self.flag(&r, 0),
                    protocol: self
                        .int(&r, 1)
                        .and_then(|v| u8::try_from(v).ok())
                        .unwrap_or(u8::MAX),
                    host,
                    port,
                    file,
                };
                self.out.scope.push(rule);
            }
            for at in self.items(&list, 2) {
                if self.out.scope.len() > MAX_SCOPE_RULES {
                    return;
                }
                let Some(r) = self.record(at) else {
                    self.out.report.skip("unreadable scope rule");
                    continue;
                };
                let rule = BurpScopeRule::Simple {
                    include,
                    enabled: self.flag(&r, 0),
                    prefix: self.string(&r, 1),
                    subdomains: self.flag(&r, 2),
                };
                self.out.scope.push(rule);
            }
        }
    }

    fn organizer(&mut self, organizer: &Record) {
        for at in self.paged_items(organizer, 2) {
            if !self.admit() {
                break;
            }
            let Some(r) = self.record(at) else {
                self.out.report.skip("unreadable Organizer item");
                continue;
            };
            let Some(request) = self.message(&r, 1, 2) else {
                self.out.report.skip("Organizer item with no request");
                continue;
            };
            let response = self.body(&r, 4);
            let (service, path) = self.url(&r, 10);
            let tool = self.text(&r, 6).unwrap_or_default();
            let comment = self.notes(&r, 7);
            let item = BurpOrganizerItem {
                service,
                path,
                request,
                response,
                tool,
                comment,
                highlight: highlight(self.byte(&r, 8)),
                time_ms: self.time(&r, 13),
                status: self.byte(&r, 14),
            };
            self.out.organizer.push(item);
        }
    }
}

/// Burp stores 0 for none and 1 to 9 for its colours.
fn highlight(stored: u8) -> Option<u8> {
    (1..=9).contains(&stored).then(|| stored - 1)
}

fn is_request(bytes: &[u8]) -> bool {
    let line = bytes.split(|b| *b == b'\r' || *b == b'\n').next();
    line.is_some_and(|l| l.windows(6).any(|w| w == b" HTTP/") && !l.starts_with(b"HTTP/"))
}

/// An HTTP/2 message as text: the pseudo-headers make the first line, the
/// other headers and the body follow unchanged.
fn http2_message(headers: &[(&[u8], &[u8])], body: &[u8]) -> Vec<u8> {
    let pseudo = |name: &[u8]| headers.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let mut out = Vec::new();
    if let Some(status) = pseudo(b":status") {
        out.extend_from_slice(b"HTTP/2 ");
        out.extend_from_slice(status);
        out.extend_from_slice(b"\r\n");
    } else {
        out.extend_from_slice(pseudo(b":method").unwrap_or(b"GET"));
        out.push(b' ');
        out.extend_from_slice(pseudo(b":path").unwrap_or(b"/"));
        out.extend_from_slice(b" HTTP/2\r\n");
        if let Some(authority) = pseudo(b":authority") {
            out.extend_from_slice(b"Host: ");
            out.extend_from_slice(authority);
            out.extend_from_slice(b"\r\n");
        }
    }
    for (name, value) in headers.iter().filter(|(n, _)| !n.starts_with(b":")) {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// What an import brought in, and what it left behind.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportSummary {
    pub report: Report,
    pub history: usize,
    pub site_map: usize,
    pub repeater_tabs: usize,
    pub issues: usize,
    pub scope_rules: usize,
    pub organizer: usize,
    pub websockets: usize,
    pub notes: Vec<String>,
}

impl ImportSummary {
    /// The summary as the lines a person reads.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "Imported: {} history, {} site map, {} Repeater tab(s), {} issue(s), {} scope rule(s), {} Organizer, {} WebSocket",
            self.history,
            self.site_map,
            self.repeater_tabs,
            self.issues,
            self.scope_rules,
            self.organizer,
            self.websockets
        )];
        out.extend(self.notes.iter().cloned());
        out.extend(
            self.report
                .skipped
                .iter()
                .map(|(what, n)| format!("Not imported or changed: {what} ({n})")),
        );
        out.push(
            "Never imported: Logger, Intruder, Sequencer, Comparer, Decoder, Collaborator, tasks, crawl data, Organizer collections, settings other than target scope.".to_string(),
        );
        out
    }
}

/// Read `path` and convert it. The Burp file is not changed.
pub fn import_burp_project(path: &Path) -> Result<(ProjectData, ImportSummary), BurpProjectError> {
    read(path).map(into_project)
}

/// Said when a row has another number than in Burp.
const RENUMBERED: &str = "Some history items have another number here than in Burp: the \"Burp #\" column of HTTP history shows Burp's";

/// Rows added to history, numbered in order.
struct Rows(Vec<ProjectHistory>);

impl Rows {
    /// Add `entry` under a number of its own, after those there are.
    fn add(&mut self, entry: HistEntry) -> u64 {
        self.add_as(entry, 0)
    }

    /// Add `entry` under Burp's `number`, by which notes and reports made in
    /// Burp name it (#2356), and return the number it got: the next free one
    /// when Burp's is taken.
    fn add_as(&mut self, mut entry: HistEntry, number: u32) -> u64 {
        let next = self.0.last().map_or(1, |last| last.id + 1);
        entry.id = next.max(number.into());
        self.0.push(ProjectHistory::from_entry(&entry));
        entry.id
    }

    /// Keep bytes that have no exact place elsewhere in a WebProbe project.
    fn keep(
        &mut self,
        service: &BurpService,
        request: &Body,
        response: Option<&Body>,
        note: String,
    ) {
        self.add(entry_of(service, request, response, Some(note)));
    }
}

fn first_line(bytes: &[u8]) -> (String, String) {
    let head = &bytes[..bytes.len().min(64 * 1024)];
    let line = head.split(|b| *b == b'\r' || *b == b'\n').next();
    let text = String::from_utf8_lossy(line.unwrap_or_default());
    let mut words = text.split(' ');
    let method = words.next().unwrap_or("").to_string();
    (method, words.next().unwrap_or("/").to_string())
}

fn entry_of(
    service: &BurpService,
    request: &Body,
    response: Option<&Body>,
    note: Option<String>,
) -> HistEntry {
    let (method, path) = first_line(request);
    HistEntry {
        method,
        path,
        host: service.host.clone(),
        port: service.port,
        https: service.https,
        status: response
            .map(|r| webprobe_support::util::parse_http(r).status.to_string())
            .unwrap_or_default(),
        resp_len: response.map_or(0, |r| r.len()),
        req_raw: request.clone(),
        resp_raw: response.cloned(),
        note,
        ..Default::default()
    }
}

/// Take the interim (1xx) heads off the front of a response. Burp keeps them
/// there unless told not to; a stored response is the final one here.
fn take_interim(response: &mut Option<Body>) -> Option<Vec<u8>> {
    let body = response.as_mut()?;
    let at = crate::net::interim::leading(body);
    if at == 0 {
        return None;
    }
    let heads = body[..at].to_vec();
    *body = body[at..].to_vec().into();
    Some(heads)
}

/// [`take_interim`] for every response of the file: the heads of each
/// history item, in order. Other places have no room for them.
fn split_interim(burp: &mut BurpProject) -> Vec<Option<Vec<u8>>> {
    let exchanges = (burp.repeater.iter_mut().flat_map(|tab| &mut tab.history))
        .chain(burp.issues.iter_mut().flat_map(|issue| &mut issue.evidence));
    let others = (exchanges.map(|e| &mut e.response))
        .chain(burp.site_map.iter_mut().map(|site| &mut site.response))
        .chain(burp.organizer.iter_mut().map(|item| &mut item.response));
    for response in others {
        take_interim(response);
    }
    burp.history
        .iter_mut()
        .map(|item| {
            let BurpVersions {
                received,
                auto_modified,
                edited,
            } = &mut item.response;
            let heads = [received, auto_modified, edited].map(take_interim);
            heads.into_iter().flatten().next()
        })
        .collect()
}

/// Burp's project as WebProbe's own. Message bytes are carried unchanged,
/// but for interim heads in front of a response, which go beside it.
pub fn into_project(mut burp: BurpProject) -> (ProjectData, ImportSummary) {
    let interim = split_interim(&mut burp);
    let mut data = ProjectData::new_project();
    let mut summary = ImportSummary {
        report: burp.report.clone(),
        ..Default::default()
    };
    let now = webprobe_support::util::now_secs();
    let secs = |ms: u64| if ms == 0 { now } else { ms / 1000 };
    let mut rows = Rows(Vec::new());
    // Forms of a message that have no place in its row: they come after
    // Burp's items, whose numbers they would take.
    let mut middle = Vec::new();
    // Every row made here came from the file: an export leaves them out.
    let mut held = ProjectBurpOrigin {
        path: burp.source.path.display().to_string(),
        length: burp.source.length,
        next_free: burp.source.next_free,
        last_number: burp.history.iter().map(|h| h.number).max().unwrap_or(0),
        ..Default::default()
    };

    for (item, interim) in burp.history.iter().zip(interim) {
        let Some(request) = item.request.sent() else {
            continue;
        };
        let response = item.response.sent();
        let original = |v: &BurpVersions| {
            v.received
                .clone()
                .filter(|o| v.sent().is_some_and(|s| s != o))
        };
        let mut e = entry_of(&item.service, request, response, item.comment.clone());
        if !item.method.is_empty() {
            e.method.clone_from(&item.method);
        }
        if !item.path.is_empty() {
            e.path.clone_from(&item.path);
        }
        if item.status != 0 && interim.is_none() {
            e.status = item.status.to_string();
        }
        e.ts = secs(item.time_ms);
        e.ip.clone_from(&item.ip);
        e.listener_port = item.listener_port;
        e.highlight = item.highlight;
        e.orig_req = original(&item.request);
        e.orig_resp = original(&item.response);
        e.edited = e.orig_req.is_some() || e.orig_resp.is_some();
        e.timing = (item.time_ms > 0).then(|| Timing {
            sent_ms: item.time_ms,
            start_nanos: item
                .response_start_ms
                .map(|ms| ms.saturating_mul(1_000_000)),
            end_nanos: item.response_end_ms.map(|ms| ms.saturating_mul(1_000_000)),
            connection: 0,
        });
        let mark = BurpMark {
            id: rows.add_as(e, item.number),
            ..BurpMark::of_parts(item.highlight, item.comment.as_deref())
        };
        if let Some(heads) = interim {
            data.interim_responses
                .push(ProjectInterim::new(mark.id, &heads));
        }
        held.add_row(mark.id, Some(item.number));
        if !mark.is_plain() {
            held.marks.push(mark);
        }
        summary.history += 1;
        // WebProbe keeps the original and the sent form; a third one (changed
        // by a rule and then edited) gets a row of its own.
        for (versions, is_request_side) in [(&item.request, true), (&item.response, false)] {
            if let (Some(auto), Some(edited)) = (&versions.auto_modified, &versions.edited)
                && auto != edited
            {
                let note = format!(
                    "Burp history item {}: the automatically modified {} (edited before it was sent)",
                    item.number,
                    if is_request_side {
                        "request"
                    } else {
                        "response"
                    }
                );
                if is_request_side {
                    middle.push(entry_of(&item.service, auto, None, Some(note)));
                } else {
                    middle.push(entry_of(&item.service, request, Some(auto), Some(note)));
                }
            }
        }
    }

    if held.is_renumbered() {
        summary.notes.push(RENUMBERED.to_string());
    }
    if !middle.is_empty() {
        summary.notes.push(format!(
            "{} automatically modified message(s) that were also edited have history rows of their own, after the others",
            middle.len()
        ));
    }
    for entry in middle {
        rows.add(entry);
    }

    let known: HashSet<(&[u8], Option<&[u8]>)> = burp
        .history
        .iter()
        .filter_map(|h| Some((&h.request.sent()?[..], h.response.sent().map(|r| &r[..]))))
        .collect();
    for site in &burp.site_map {
        summary.site_map += 1;
        // The same bytes are already a history row, and nothing else is lost.
        if site.comment.is_none()
            && known.contains(&(&site.request[..], site.response.as_ref().map(|r| &r[..])))
        {
            continue;
        }
        let mut e = entry_of(
            &site.service,
            &site.request,
            site.response.as_ref(),
            site.comment.clone(),
        );
        if !site.path.is_empty() {
            e.path.clone_from(&site.path);
        }
        e.id = data.crawl_items.len() as u64 + 1;
        e.ts = secs(site.time_ms);
        data.crawl_items.push(ProjectHistory::from_entry(&e));
    }
    data.site_links = burp
        .site_links
        .iter()
        .map(|(s, path)| (service_origin(s), path.clone()))
        .collect();

    for tab in &burp.repeater {
        let (request, request_body_b64) = editor_text(&tab.request);
        let newest = tab
            .history
            .last()
            .filter(|h| h.request == tab.request)
            .and_then(|h| h.response.as_ref());
        let (response, response_b64) = ProjectRepeater::encode_response(newest.map(|r| &r[..]));
        let history = tab
            .history
            .iter()
            .map(|h| {
                let (request, request_body_b64) = editor_text(&h.request);
                let (response, response_b64) =
                    ProjectRepeater::encode_response(h.response.as_ref().map(|r| &r[..]));
                ProjectRepeaterHistory {
                    request,
                    response,
                    response_b64,
                    status: h
                        .response
                        .as_ref()
                        .map(|r| webprobe_support::util::parse_http(r).status.to_string())
                        .unwrap_or_default(),
                    request_body_b64,
                }
            })
            .collect();
        // A tab's head is text: bytes that are not UTF-8 get a history row.
        // The name is cut: each of the tab's requests can add a row.
        let shown_name: String = tab.name.chars().take(80).collect();
        for r in std::iter::once(&tab.request).chain(tab.history.iter().map(|h| &h.request)) {
            if !head_is_text(r) {
                rows.keep(
                    &tab.service,
                    r,
                    None,
                    format!("Exact bytes of Repeater tab \"{shown_name}\""),
                );
            }
        }
        // Burp has no tags of ours: what looks like one is text.
        let text_tags = crate::conversion_tags::traffic::names(request.as_bytes());
        data.repeaters.push(ProjectRepeater {
            name: tab.name.clone(),
            host: tab.service.host.clone(),
            port: tab.service.port,
            https: tab.service.https,
            request,
            response,
            result_line: String::new(),
            response_b64,
            request_body_b64,
            history,
            sni: None,
            text_tags,
            made_by: None,
            options: None,
            ws: None,
        });
    }
    summary.repeater_tabs = data.repeaters.len();

    for issue in &burp.issues {
        let name = issue.name.clone().unwrap_or_else(|| {
            webprobe_support::issues::KB_ISSUE_TYPES
                .iter()
                .find(|(_, t)| *t == u64::from(issue.type_index))
                .map_or_else(
                    || format!("Burp issue type {:#010x}", issue.type_index),
                    |(name, _)| (*name).to_string(),
                )
        });
        let remediation = issue.remediation.as_deref().unwrap_or_default();
        let detail = match (&issue.detail, remediation) {
            (None, "") => {
                "Imported from a Burp project. Burp's detail text was not imported.".to_string()
            }
            (detail, _) => webprobe_support::issues::untrusted_detail(
                detail.as_deref().unwrap_or_default(),
                remediation,
            ),
        };
        data.issues.push(ProjectIssue {
            id: data.issues.len() as u64 + 1,
            severity: match issue.severity {
                4 => "high",
                3 => "medium",
                2 => "low",
                _ => "info",
            }
            .to_string(),
            name,
            host: issue.service.host.clone(),
            path: issue.path.split('?').next().unwrap_or("").to_string(),
            detail,
            false_positive: issue.severity == -1,
            confidence: match issue.confidence {
                3 => "Certain",
                1 => "Tentative",
                _ => "Firm",
            }
            .to_string(),
            timestamp: 0,
            type_id: u64::from(issue.type_index),
            evidence: issue
                .evidence
                .iter()
                .map(|e| ProjectEvidence::encode(&e.request, e.response.as_ref().map(|r| &r[..])))
                .collect(),
            ident: String::new(),
            insertion_point: String::new(),
        });
    }
    summary.issues = data.issues.len();

    for item in &burp.organizer {
        let (request, request_b64) = encode_message(&item.request);
        let (response, response_b64) = match &item.response {
            Some(response) => {
                let (text, b64) = encode_message(response);
                (Some(text), b64)
            }
            None => (None, None),
        };
        let (_, line_path) = first_line(&item.request);
        let path = if item.path.is_empty() {
            line_path
        } else {
            item.path.clone()
        };
        data.organizer.push(ProjectOrganizerItem {
            id: data.organizer.len() as u64 + 1,
            timestamp: secs(item.time_ms),
            title: path.clone(),
            host: item.service.host.clone(),
            path,
            request,
            response,
            request_b64,
            response_b64,
            comment: item.comment.clone().unwrap_or_default(),
            collection: 0,
            status: match item.status {
                2 => "IN_PROGRESS",
                3 => "POSTPONED",
                4 => "DONE",
                5 => "IGNORED",
                _ => "NEW",
            }
            .to_string(),
            highlight: item.highlight,
            service_host: item.service.host.clone(),
            service_port: item.service.port,
            service_https: item.service.https,
            tool: item.tool.clone(),
        });
    }
    summary.organizer = data.organizer.len();

    for message in &burp.websockets {
        let p = &message.payload;
        let sent = p.sent();
        for (payload, label) in [
            (p.received.as_ref(), "as received"),
            (p.auto_modified.as_ref(), "auto-modified"),
            (p.edited.as_ref(), "edited"),
        ] {
            let Some(payload) = payload else {
                continue;
            };
            let mut opcode = match message.opcode {
                1 => "text".to_string(),
                2 => "binary".to_string(),
                8 => "close".to_string(),
                9 => "ping".to_string(),
                10 => "pong".to_string(),
                other => format!("opcode {other}"),
            };
            // Each stored form is its own row; only the sent one is unmarked.
            if Some(payload) != sent {
                opcode = format!("{opcode} ({label})");
            }
            data.websockets.push(ProjectWebsocket::from_entry(
                &webprobe_session::ws_history::WsEntry {
                    id: data.websockets.len() as u64 + 1,
                    ts: secs(message.time_ms),
                    host: message.service.host.clone(),
                    direction: if message.to_server {
                        "client -> server"
                    } else {
                        "server -> client"
                    }
                    .to_string(),
                    opcode,
                    payload: payload.clone(),
                    socket: message.connection,
                },
            ));
        }
    }
    summary.websockets = data.websockets.len();

    scope_into(&burp.scope, &mut data, &mut summary);

    held.newest_time = rows.0.iter().map(|h| h.timestamp).max().unwrap_or(0);
    // The numbers that Burp left out in between go to no other row.
    let ends = rows.0.first().zip(rows.0.last());
    held.imported = ends.map(|(a, b)| (a.id, b.id)).into_iter().collect();
    held.tools = Some(BurpTools {
        repeater: data.repeaters.iter().map(write::tab_key).collect(),
        issues: data
            .issues
            .iter()
            .map(|i| write::issue_key(i.type_id, &i.name, &i.host, &i.path))
            .collect(),
        organizer: data.organizer.iter().map(write::organizer_key).collect(),
    });
    data.burp_origin = Some(held);
    data.history = rows.0.into();
    (data, summary)
}

fn service_origin(s: &BurpService) -> String {
    let scheme = if s.https { "https" } else { "http" };
    if s.port == if s.https { 443 } else { 80 } {
        format!("{scheme}://{}", s.host)
    } else {
        format!("{scheme}://{}:{}", s.host, s.port)
    }
}

fn head_is_text(message: &[u8]) -> bool {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(message.len(), |i| i + 4);
    std::str::from_utf8(&message[..end]).is_ok()
}

/// A Repeater editor's text, and the exact body when the text cannot hold it.
fn editor_text(request: &[u8]) -> (String, Option<String>) {
    let text = String::from_utf8_lossy(request).into_owned();
    let body = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &request[i + 4..])
        .filter(|body| std::str::from_utf8(body).is_err())
        .map(webprobe_support::util::b64_encode);
    (text, body)
}

/// Scope rules go through the same reading as Burp's options JSON, so an
/// imported prefix means what it meant in Burp.
fn scope_into(rules: &[BurpScopeRule], data: &mut ProjectData, summary: &mut ImportSummary) {
    use serde_json::{Value, json};
    if rules.is_empty() {
        return;
    }
    let advanced = rules
        .iter()
        .any(|r| matches!(r, BurpScopeRule::Advanced { .. }));
    let (mut include, mut exclude) = (Vec::new(), Vec::new());
    let mut left_out = 0usize;
    for rule in rules {
        let (is_include, value): (bool, Value) = match rule {
            BurpScopeRule::Simple {
                include,
                enabled,
                prefix,
                subdomains,
            } if !advanced => (
                *include,
                json!({"enabled": enabled, "prefix": prefix, "include_subdomains": subdomains}),
            ),
            BurpScopeRule::Advanced {
                include,
                enabled,
                protocol,
                host,
                port,
                file,
            } => {
                let protocol = match protocol {
                    0 => "any",
                    1 => "http",
                    2 => "https",
                    _ => "unknown",
                };
                (
                    *include,
                    json!({"enabled": enabled, "protocol": protocol, "host": host, "port": port, "file": file}),
                )
            }
            BurpScopeRule::Simple { .. } => {
                left_out += 1;
                continue;
            }
        };
        if is_include {
            include.push(value);
        } else {
            exclude.push(value);
        }
    }
    if left_out > 0 {
        summary.notes.push(format!(
            "{left_out} simple scope rule(s) beside advanced ones left out"
        ));
    }
    let taken = include.len() + exclude.len();
    let options = json!({"target": {"scope": {
        "advanced_mode": advanced, "include": include, "exclude": exclude,
    }}});
    // A rule can have a note of its own, and a file many such rules.
    let mut notes = Vec::new();
    let scope = crate::burp_config::scope_from_options(&options, &mut notes);
    let more = notes.len().saturating_sub(MAX_SCOPE_NOTES + 1);
    if more > 0 {
        // The last note can be about the scope as a whole: it stays.
        let last = notes.split_off(notes.len() - 1);
        notes.truncate(MAX_SCOPE_NOTES);
        notes.push(format!("{more} more note(s) about scope rules"));
        notes.extend(last);
    }
    summary.notes.extend(notes);
    let Some(scope) = scope else {
        return;
    };
    data.scope_advanced_mode = scope.advanced_mode();
    data.scope_advanced = scope
        .advanced_rules()
        .iter()
        .map(crate::project::ProjectAdvancedScope::from_rule)
        .collect();
    data.scope = scope
        .rules()
        .iter()
        .map(|r| crate::project::ProjectScope {
            enabled: r.enabled,
            include: r.include,
            pattern: r.pattern.clone(),
            is_regex: r.is_regex,
        })
        .collect();
    summary.scope_rules = taken;
}

fn top(ids: impl Iterator<Item = u64>) -> u64 {
    ids.max().unwrap_or(0)
}

/// The target scope of an imported project, as the engine holds it.
pub fn scope_rules(data: &ProjectData) -> crate::net::ScopeRules {
    crate::net::ScopeRules::with_advanced(
        data.scope
            .iter()
            .map(|s| crate::net::ScopeRule {
                enabled: s.enabled,
                include: s.include,
                pattern: s.pattern.clone(),
                is_regex: s.is_regex,
            })
            .collect(),
        data.scope_advanced
            .iter()
            .map(crate::project::ProjectAdvancedScope::to_rule)
            .collect(),
        data.scope_advanced_mode,
    )
}

/// "Add to the current project": the imported items after the current ones,
/// with ids that collide with none of them.
pub fn merge(
    mut current: ProjectData,
    imported: ProjectData,
    summary: &mut ImportSummary,
) -> ProjectData {
    let base = top(current.history.iter().map(|h| h.id));
    if let Some(mut added) = imported.burp_origin {
        for range in &mut added.imported {
            *range = (range.0 + base, range.1 + base);
        }
        for range in &mut added.numbers {
            *range = (range.0 + base, range.1 + base, range.2);
        }
        for mark in &mut added.marks {
            mark.id += base;
        }
        if base > 0 && added.is_renumbered() && !summary.notes.iter().any(|n| n == RENUMBERED) {
            summary.notes.push(RENUMBERED.to_string());
        }
        match &mut current.burp_origin {
            None => current.burp_origin = Some(added),
            // No import before, only files that exports wrote.
            Some(held) if held.path.is_empty() => {
                added.copies = std::mem::take(&mut held.copies);
                current.burp_origin = Some(added);
            }
            // The same file again: its rows are the file's too.
            Some(held) if held.path == added.path => {
                added.imported.extend(held.imported.iter().copied());
                added.numbers.extend(held.numbers.iter().copied());
                added.marks.extend(held.marks.iter().copied());
                if let (Some(tools), Some(more)) = (&mut added.tools, &held.tools) {
                    tools.repeater.extend(&more.repeater);
                    tools.issues.extend(&more.issues);
                    tools.organizer.extend(&more.organizer);
                }
                added.other_numbers = std::mem::take(&mut held.other_numbers);
                added.copies = std::mem::take(&mut held.copies);
                added.newest_time = added.newest_time.max(held.newest_time);
                current.burp_origin = Some(added);
            }
            // Another file's rows are new to the project's own base.
            Some(held) => {
                held.other_numbers.extend(added.numbers);
                summary.notes.push(format!(
                    "An export still appends to {}; the rows from this file count as new for it",
                    held.path
                ));
            }
        }
    }
    current
        .interim_responses
        .extend(imported.interim_responses.into_iter().map(|mut one| {
            one.id += base;
            one
        }));
    current
        .history
        .extend(imported.history.into_iter().map(|mut h| {
            h.id += base;
            h
        }));
    let base = top(current.crawl_items.iter().map(|h| h.id));
    current
        .crawl_items
        .extend(imported.crawl_items.into_iter().map(|mut h| {
            h.id += base;
            h
        }));
    let mut links: HashSet<(String, String)> = current.site_links.iter().cloned().collect();
    for link in imported.site_links {
        if links.insert(link.clone()) {
            current.site_links.push(link);
        }
    }
    current.repeaters.extend(imported.repeaters);
    let base = top(current.issues.iter().map(|i| i.id));
    current
        .issues
        .extend(imported.issues.into_iter().map(|mut i| {
            i.id += base;
            i
        }));
    let base = top(current.organizer.iter().map(|o| o.id));
    current
        .organizer
        .extend(imported.organizer.into_iter().map(|mut o| {
            o.id += base;
            o
        }));
    let base = top(current.websockets.iter().map(|w| w.id));
    let sockets = top(current.websockets.iter().map(|w| w.socket));
    current
        .websockets
        .extend(imported.websockets.into_iter().map(|mut w| {
            w.id += base;
            if w.socket != 0 {
                w.socket += sockets;
            }
            w
        }));
    if !imported.scope.is_empty() || !imported.scope_advanced.is_empty() {
        // Mixing two scopes could put a host in scope that neither had.
        if current.scope.is_empty() && current.scope_advanced.is_empty() {
            current.scope = imported.scope;
            current.scope_advanced = imported.scope_advanced;
            current.scope_advanced_mode = imported.scope_advanced_mode;
        } else {
            summary
                .notes
                .push("The current project has a target scope; it was not changed".to_string());
            summary.scope_rules = 0;
        }
    }
    current
}

mod write;
pub use write::{
    BurpExportError, Content, ExportReport, WRITABLE_SCHEMAS, export, export_content, is_imported,
    pending, pending_tools,
};

pub use crate::burp_origin::{
    BurpMark, BurpTools, ProjectBurpOrigin, origin, set_origin, with_origin,
};

/// Put an imported project into the session in place of its traffic and
/// issues, and take the file's target scope when it has one. Settings stay.
pub fn replace_session(shared: &Shared, data: &ProjectData) {
    if !data.scope.is_empty() || !data.scope_advanced.is_empty() {
        *shared.scope.lock() = scope_rules(data);
    }
    crate::project::apply_engine_content(shared, data);
}

/// Add an imported project to the session: its traffic and issues through
/// [`merge`], its Repeater tabs and Organizer items beside the session's own,
/// which stay as they are (a desktop session has WebSocket tabs, groups and
/// ids in use there). The target scope stays.
pub fn add_to_session(shared: &Shared, mut imported: ProjectData, summary: &mut ImportSummary) {
    if summary.scope_rules > 0 {
        summary.scope_rules = 0;
        summary
            .notes
            .push("The session's target scope was not changed".to_string());
    }
    let repeaters = std::mem::take(&mut imported.repeaters);
    let organizer = std::mem::take(&mut imported.organizer);
    let current = crate::project::capture_engine(shared);
    let data = merge(current, imported, summary);
    crate::project::apply_engine_traffic(shared, &data);
    session_tools::add(shared, &repeaters, &organizer);
}

/// The items an export would add to `base` now.
pub fn pending_count(shared: &Shared, base: Option<&Path>) -> usize {
    let held = Held::of(shared);
    let origin = origin(shared);
    let content = held.sources();
    write::pending_places(content.history, origin.as_ref(), base).len()
        + pending_tools(content, origin.as_ref(), base)
}

/// What an export takes from the session.
struct Held {
    history: Shot,
    crawl: Shot,
    repeaters: Vec<ProjectRepeater>,
    issues: std::sync::Arc<Vec<webprobe_support::issues::ScanIssue>>,
    organizer: Vec<ProjectOrganizerItem>,
}

impl Held {
    fn of(shared: &Shared) -> Self {
        Held {
            history: shared.history.shot(),
            crawl: shared.crawl.items.shot(),
            repeaters: session_tools::repeaters_of(shared, false),
            issues: shared.issues.snapshot(),
            organizer: session_tools::organizer_of(shared),
        }
    }

    fn sources(&self) -> write::Sources<'_> {
        write::Sources {
            history: write::Traffic::Rows(&self.history),
            crawl: write::Traffic::Rows(&self.crawl),
            repeaters: &self.repeaters,
            issues: &self.issues,
            organizer: &self.organizer,
        }
    }
}

/// Export what the session holds, and remember what the new file has: see
/// [`export_content`].
pub fn export_session(
    shared: &Shared,
    base: Option<&Path>,
    out: &Path,
) -> Result<ExportReport, BurpExportError> {
    export_opened(shared, None, base, out)
}

/// [`export_session`] for a headless run over an opened project. The session
/// holds what `opened` had but its WebSocket Repeater tabs, which the report
/// names as left out.
pub fn export_opened(
    shared: &Shared,
    opened: Option<&ProjectData>,
    base: Option<&Path>,
    out: &Path,
) -> Result<ExportReport, BurpExportError> {
    let mut held = Held::of(shared);
    let mut origin = origin(shared);
    if let Some(opened) = opened {
        let sockets = opened.repeaters.iter().filter(|tab| tab.ws.is_some());
        held.repeaters.extend(sockets.cloned());
        origin = origin.or_else(|| opened.burp_origin.clone());
    }
    let report = export_content(held.sources(), origin.as_ref(), base, out)?;
    set_origin(shared, Some(report.origin.clone()));
    Ok(report)
}

#[cfg(any(test, feature = "test-support"))]
pub mod image_tests;
#[cfg(test)]
mod tests;
