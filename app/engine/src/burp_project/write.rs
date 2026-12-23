//! Exporting to Burp: copy a project Burp wrote and add to the copy what
//! WebProbe has and it has not: Proxy history here, the other tools in the
//! modules below. The layout is the "Writing" section of
//! `docs/specs/BURP-PROJECT-FORMAT.md`; change the two together.
//!
//! The base file is only read. The copy is built under a temporary name and
//! linked into place when it is complete, so a failure leaves no half-written
//! file. It is read and written at offsets, never held in memory: projects
//! are large.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use webprobe_session::history::Shot;
use webprobe_support::hist::{HistEntry, HistSource, Listed};
use webprobe_support::issues::ScanIssue;

use super::{
    BurpMark, BurpService, BurpTools, HEADER_LEN, MAGIC, MAX_FORWARDS, ProjectBurpOrigin, entry_of,
    first_line,
};
use crate::burp_origin::digest;
use crate::project::{ProjectOrganizerItem, ProjectRepeater};

mod annotate;
mod fresh;
mod issue;
mod organizer;
mod repeater;
mod site;

pub(super) use issue::issue_key;
pub(super) use organizer::organizer_key;
pub(super) use repeater::tab_key;

/// Schema versions whose layout Burp has been seen to accept. A version is
/// added only after a written file of that version has been opened in Burp.
pub const WRITABLE_SCHEMAS: [u16; 1] = [231];
const CONTAINER_FORMAT: i32 = 1;
/// Field 127 of a history record: a constant of its schema class.
const ITEM_CLASS_CONSTANT: i32 = 2_048_079_167;
/// A history record as Burp writes it: field id and width, in table order.
pub(super) const ITEM_LAYOUT: [(u8, usize); 31] = [
    (127, 4),
    (0, 4),
    (1, 8),
    (2, 8),
    (3, 8),
    (4, 8),
    (5, 1),
    (6, 2),
    (7, 2),
    (8, 4),
    (9, 8),
    (10, 8),
    (11, 8),
    (13, 1),
    (14, 4),
    (15, 8),
    (16, 8),
    (17, 8),
    (18, 8),
    (19, 8),
    (20, 8),
    (21, 8),
    (22, 8),
    (23, 8),
    (24, 1),
    (25, 1),
    (26, 1),
    (27, 8),
    (28, 8),
    (29, 8),
    (30, 8),
];
/// The plain comment field, absent from a record without one.
const COMMENT: u8 = 12;
/// Larger messages do not fit a Burp array.
const MAX_MESSAGE: usize = i32::MAX as usize - 8;
/// The most Burp adds to a project file at a time.
const GROWTH_STEP: u64 = 128 << 20;
/// Burp's history pages have 200 slots; a page size over this is damage.
const MAX_PAGE: u64 = 1 << 16;
/// A registry of more services than this is damage.
const MAX_SERVICES: u64 = 1 << 20;
/// Characters in one chunk of a comment.
const NOTE_CHUNK: usize = 100;
/// The header's address of the record that holds the comment chunk pool.
const POOL_HOLDER: u64 = 40;

/// What a session has that Burp has a place for.
#[derive(Clone, Copy, Default)]
pub struct Content<'a> {
    pub history: &'a [HistEntry],
    /// The crawled site map. History makes its own entries.
    pub crawl: &'a [HistEntry],
    pub repeaters: &'a [ProjectRepeater],
    pub issues: &'a [ScanIssue],
    pub organizer: &'a [ProjectOrganizerItem],
}

/// The exchanges of one list of a session.
#[derive(Clone, Copy)]
pub enum Traffic<'a> {
    Items(&'a [HistEntry]),
    /// Read from the session's store one at a time (DL-6).
    Rows(&'a Shot),
}

impl<'a> Traffic<'a> {
    fn len(self) -> usize {
        match self {
            Traffic::Items(items) => items.len(),
            Traffic::Rows(rows) => rows.len(),
        }
    }

    fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// The whole exchange at a place.
    fn entry(self, at: usize) -> Option<Cow<'a, HistEntry>> {
        match self {
            Traffic::Items(items) => items.get(at).map(Cow::Borrowed),
            Traffic::Rows(rows) => {
                let entry = rows.at(at)?.entry();
                Some(Cow::Owned(std::sync::Arc::unwrap_or_clone(entry)))
            }
        }
    }

    fn entries(self) -> impl Iterator<Item = Cow<'a, HistEntry>> {
        (0..self.len()).filter_map(move |at| self.entry(at))
    }

    /// Give `f` what tables show of each exchange, with its place.
    fn each(self, mut f: impl FnMut(usize, &dyn Listed)) {
        match self {
            Traffic::Items(items) => {
                let items = items.iter().enumerate();
                items.for_each(|(at, e)| f(at, e));
            }
            Traffic::Rows(rows) => {
                let rows = rows.rows().enumerate();
                rows.for_each(|(at, e)| f(at, &e));
            }
        }
    }

    /// The places of the exchanges that came from the imported file.
    fn imported(self, origin: &ProjectBurpOrigin) -> Vec<usize> {
        let mut places = Vec::new();
        self.each(|at, e| {
            if is_imported(origin, e) {
                places.push(at);
            }
        });
        places
    }
}

/// [`Content`] with traffic that may still be in a session's store.
#[derive(Clone, Copy)]
pub struct Sources<'a> {
    pub history: Traffic<'a>,
    pub crawl: Traffic<'a>,
    pub repeaters: &'a [ProjectRepeater],
    pub issues: &'a [ScanIssue],
    pub organizer: &'a [ProjectOrganizerItem],
}

impl<'a> From<&Content<'a>> for Sources<'a> {
    fn from(content: &Content<'a>) -> Self {
        Sources {
            history: Traffic::Items(content.history),
            crawl: Traffic::Items(content.crawl),
            repeaters: content.repeaters,
            issues: content.issues,
            organizer: content.organizer,
        }
    }
}

impl Sources<'_> {
    /// Whether there is anything the origin record keeps by digest.
    fn has_tools(&self) -> bool {
        !(self.repeaters.is_empty() && self.issues.is_empty() && self.organizer.is_empty())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BurpExportError {
    #[error(
        "no base Burp project: this WebProbe project was imported from {}, which cannot be read ({source}), so name the .burp file to append to (a new project would lack what only that file holds)",
        .path.display()
    )]
    NoBase {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{} already exists; an export never overwrites a file", .path.display())]
    OutExists { path: PathBuf },
    #[error("{} is not a Burp project file of a known container format", .path.display())]
    NotBurp { path: PathBuf },
    #[error(
        "{}: schema version {version} has not been checked for writing with Burp",
        .path.display()
    )]
    Schema { path: PathBuf, version: u16 },
    #[error("{} is split into .cont files, which export does not write", .path.display())]
    Split { path: PathBuf },
    #[error("{} cannot be extended: {what}", .path.display())]
    Damaged { path: PathBuf, what: &'static str },
    #[error("cannot write {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ExportReport {
    /// Empty when the project was made from nothing.
    pub base: String,
    pub out: String,
    pub items: u64,
    pub bytes_added: u64,
    /// Burp's numbers of the first and last appended item; 0 with none.
    pub first_number: u32,
    pub last_number: u32,
    /// Items of the base whose note or highlight was changed.
    pub annotated: u64,
    pub repeater_tabs: u64,
    /// Exchanges added to the site map.
    pub site_map: u64,
    pub issues: u64,
    pub organizer: u64,
    pub left_out: Vec<(String, u64)>,
    pub notes: Vec<String>,
    /// The origin to keep from now on: it remembers what the written file
    /// holds, so that an export onto it adds only what is new.
    #[serde(skip)]
    pub origin: ProjectBurpOrigin,
}

impl ExportReport {
    fn leave_out(&mut self, what: &str) {
        self.leave_out_many(what, 1);
    }

    fn leave_out_many(&mut self, what: &str, count: usize) {
        let count = count as u64;
        match self.left_out.iter_mut().find(|(w, _)| w == what) {
            Some((_, n)) => *n += count,
            None => self.left_out.push((what.to_string(), count)),
        }
    }

    /// The report as the lines a person reads.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![if self.base.is_empty() {
            format!(
                "Wrote {}: {} item(s) in a new Burp project, {} bytes",
                self.out, self.items, self.bytes_added
            )
        } else {
            format!(
                "Wrote {}: {} item(s) appended to a copy of {}, {} bytes added",
                self.out, self.items, self.base, self.bytes_added
            )
        }];
        if self.items > 0 {
            out.push(format!(
                "Numbered {} to {} in Burp",
                self.first_number, self.last_number
            ));
        }
        let also: Vec<String> = [
            (self.annotated, "changed note(s) or highlight(s)"),
            (self.repeater_tabs, "Repeater tab(s)"),
            (self.site_map, "site map entry(ies)"),
            (self.issues, "issue(s)"),
            (self.organizer, "Organizer item(s)"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if !also.is_empty() {
            out.push(format!("Also written: {}", also.join(", ")));
        }
        out.extend(self.notes.iter().cloned());
        out.extend(
            self.left_out
                .iter()
                .map(|(what, n)| format!("Left out or changed: {what} ({n})")),
        );
        out
    }
}

/// True for the history rows that came from the imported Burp file. The time
/// is checked beside the id because WebProbe can hand out an id again after
/// the newest rows were deleted and the project reopened.
pub fn is_imported(origin: &ProjectBurpOrigin, entry: &(impl Listed + ?Sized)) -> bool {
    entry.ts() <= origin.newest_time
        && origin
            .imported
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&entry.id()))
}

/// What [`export`] would append to `base`, in order. With no base given, the
/// origin's file is meant.
pub fn pending<'a>(
    history: &'a [HistEntry],
    origin: Option<&ProjectBurpOrigin>,
    base: Option<&Path>,
) -> Vec<&'a HistEntry> {
    let places = pending_places(Traffic::Items(history), origin, base);
    places.into_iter().map(|at| &history[at]).collect()
}

/// [`pending`] as places in `history`.
pub fn pending_places(
    history: Traffic<'_>,
    origin: Option<&ProjectBurpOrigin>,
    base: Option<&Path>,
) -> Vec<usize> {
    let from_origin = held_by(origin, base);
    let mut items: Vec<(u64, usize)> = Vec::new();
    history.each(|at, e| {
        if from_origin.is_none_or(|o| !is_imported(o, e)) {
            items.push((e.id(), at));
        }
    });
    items.sort_by_key(|(id, _)| *id);
    items.into_iter().map(|(_, at)| at).collect()
}

/// The items whose key is not in `held`, where one key stands for one item.
fn new_items<'e, T>(items: &'e [T], held: &[u64], key: impl Fn(&T) -> u64) -> Vec<&'e T> {
    let mut left: HashMap<u64, usize> = HashMap::new();
    for key in held {
        *left.entry(*key).or_default() += 1;
    }
    items
        .iter()
        .filter(|item| match left.get_mut(&key(item)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

fn key_of_issue(issue: &ScanIssue) -> u64 {
    issue_key(issue.type_id, &issue.name, &issue.host, &issue.path)
}

/// How many items beside history an export would add to `base` now. What it
/// would leave out is not counted.
pub fn pending_tools<'a>(
    content: impl Into<Sources<'a>>,
    origin: Option<&ProjectBurpOrigin>,
    base: Option<&Path>,
) -> usize {
    let content = content.into();
    let held = held_by(origin, base);
    let none = BurpTools::default();
    let tools = match held.map(|o| &o.tools) {
        Some(None) => return 0,
        Some(Some(tools)) => tools,
        None => &none,
    };
    let tabs = new_items(content.repeaters, &tools.repeater, tab_key);
    let issues = new_items(content.issues, &tools.issues, key_of_issue);
    let items = new_items(content.organizer, &tools.organizer, organizer_key);
    let placed = if issues.is_empty() {
        0
    } else {
        let seen = issue::Seen::by(&issues, [content.history, content.crawl]);
        issues.iter().filter(|i| seen.place(i).is_ok()).count()
    };
    tabs.iter()
        .filter(|tab| repeater::is_writable_tab(tab))
        .count()
        + placed
        + items
            .iter()
            .filter(|item| organizer::is_writable_item(item))
            .count()
}

/// What the base of an export holds. No base named means the origin's file,
/// and with none imported a new project, which holds nothing.
fn held_by<'a>(
    origin: Option<&'a ProjectBurpOrigin>,
    base: Option<&Path>,
) -> Option<&'a ProjectBurpOrigin> {
    let origin = origin?;
    match base {
        Some(base) => record_of(origin, base),
        None if origin.path.is_empty() => None,
        None => is_origin_file(origin, Path::new(&origin.path)).then_some(origin),
    }
}

/// What `base` holds of this project: the imported file's record, or that of
/// a file an earlier export wrote. One with the same path is preferred, as two
/// files can agree in length and next-free address.
fn record_of<'a>(origin: &'a ProjectBurpOrigin, base: &Path) -> Option<&'a ProjectBurpOrigin> {
    let records = || origin.copies.iter().rev().chain(std::iter::once(origin));
    records()
        .find(|o| same_path(o, base) && is_origin_file(o, base))
        .or_else(|| records().find(|o| is_origin_file(o, base)))
}

fn same_path(origin: &ProjectBurpOrigin, base: &Path) -> bool {
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    let imported = Path::new(&origin.path);
    base == imported || (canonical(base).is_some() && canonical(base) == canonical(imported))
}

/// The imported file itself, or a copy of it: same path, or same length and
/// next-free address. A Burp project only grows, so a smaller next-free
/// address at the same path is another project saved over it: treating that
/// one as the origin would leave the imported rows out of the export.
fn is_origin_file(origin: &ProjectBurpOrigin, base: &Path) -> bool {
    let same_path = same_path(origin, base);
    header_of(base).map_or(same_path, |h| {
        (h.length == origin.length && h.next_free == origin.next_free)
            || (same_path && h.next_free >= origin.next_free)
    })
}

#[derive(PartialEq, Eq)]
struct Header {
    length: u64,
    next_free: u64,
    schema: u16,
    split: bool,
}

/// The header of `path`, read from raw bytes: nothing here depends on
/// anything else having been parsed.
fn header_of(path: &Path) -> Result<Header, BurpExportError> {
    let io = |source| BurpExportError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = File::open(path).map_err(io)?;
    let length = file.metadata().map_err(io)?.len();
    let not_burp = || BurpExportError::NotBurp {
        path: path.to_path_buf(),
    };
    let mut bytes = [0u8; HEADER_LEN];
    file.read_exact(&mut bytes).map_err(|_| not_burp())?;
    let word = |at: usize| u64::from_be_bytes(std::array::from_fn(|i| bytes[at + i]));
    if bytes[..4] != MAGIC
        || i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) != CONTAINER_FORMAT
    {
        return Err(not_burp());
    }
    let mut first_part = path.as_os_str().to_owned();
    first_part.push(".1.cont");
    Ok(Header {
        length,
        next_free: word(56),
        schema: u16::from_be_bytes([bytes[14], bytes[15]]),
        split: word(48) != i64::MAX as u64 || Path::new(&first_part).exists(),
    })
}

/// The header of a base this writer can extend.
fn writable_header(path: &Path) -> Result<Header, BurpExportError> {
    let header = header_of(path)?;
    let path = path.to_path_buf();
    if !WRITABLE_SCHEMAS.contains(&header.schema) {
        return Err(BurpExportError::Schema {
            path,
            version: header.schema,
        });
    }
    if header.split {
        return Err(BurpExportError::Split { path });
    }
    if header.next_free < HEADER_LEN as u64 || header.next_free > header.length {
        return Err(BurpExportError::Damaged {
            path,
            what: "the next-free address is outside the file",
        });
    }
    Ok(header)
}

/// Removes the temporary file however the export ends.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// [`export_content`] for the history alone.
pub fn export(
    history: &[HistEntry],
    origin: Option<&ProjectBurpOrigin>,
    base: Option<&Path>,
    out: &Path,
) -> Result<ExportReport, BurpExportError> {
    let content = Content {
        history,
        ..Default::default()
    };
    export_content(&content, origin, base, out)
}

/// Copy `base` (or the file the project was imported from) to `out` and add
/// what `base` does not hold. With neither, `out` is a new project with
/// everything in it. `base` is never written and `out` must not exist.
pub fn export_content<'a>(
    content: impl Into<Sources<'a>>,
    origin: Option<&ProjectBurpOrigin>,
    base: Option<&Path>,
    out: &Path,
) -> Result<ExportReport, BurpExportError> {
    let content = content.into();
    let copied = match (base, origin) {
        (Some(base), _) => Some(base.to_path_buf()),
        (None, Some(origin)) if !origin.path.is_empty() => {
            let path = PathBuf::from(&origin.path);
            if let Err(source) = File::open(&path) {
                return Err(BurpExportError::NoBase { path, source });
            }
            Some(path)
        }
        (None, _) => None,
    };
    let exists = || BurpExportError::OutExists {
        path: out.to_path_buf(),
    };
    if out.symlink_metadata().is_ok() {
        return Err(exists());
    }
    let header = match &copied {
        Some(path) => Some(writable_header(path)?),
        None => None,
    };
    // What damage is reported against.
    let base_path = copied.clone().unwrap_or_else(|| out.to_path_buf());

    let mut report = ExportReport {
        base: copied
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        out: out.display().to_string(),
        ..Default::default()
    };
    let held = held_by(origin, copied.as_deref());
    match held.or(origin).zip(header.as_ref()) {
        Some((o, _)) if held.is_none() && !o.path.is_empty() => {
            report.notes.push(
                "The base is not the imported file, or was replaced since: every history item was appended"
                    .to_string(),
            );
        }
        Some((o, header))
            if held.is_some() && (header.length != o.length || header.next_free != o.next_free) =>
        {
            report.notes.push(
                "The base file changed since the import (Burp may have added items): new items are numbered after the last one in it"
                    .to_string(),
            );
        }
        Some(_) => {}
        None if header.is_none() => report.notes.push(
            "A new project: Burp starts it with its default project options, may ask whether to trust a project from another installation, and shows no live task until one is added"
                .to_string(),
        ),
        None => {}
    }
    let items = pending_places(content.history, origin, copied.as_deref());

    let io = |source| BurpExportError::Io {
        path: out.to_path_buf(),
        source,
    };
    let mut name = std::ffi::OsString::from(".");
    name.push(out.file_name().unwrap_or_default());
    name.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        webprobe_support::util::now_secs()
    ));
    let temporary = out.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(io)?;
    // Only now is the file this export's own to remove: when it was already
    // there, another export is writing it.
    let temporary = Temporary(temporary);
    let before = header.as_ref().map_or(0, |h| h.next_free);
    let header = match header {
        Some(header) => {
            let mut source = File::open(&base_path).map_err(io)?;
            let length = std::io::copy(&mut source, &mut file).map_err(io)?;
            // Burp may have the base open. A copy made while it wrote is no
            // state the project was ever in, and an old next-free address
            // would put the new items over Burp's.
            if length != header.length
                || header_of(&temporary.0)? != header
                || header_of(&base_path)? != header
            {
                return Err(BurpExportError::Damaged {
                    path: base_path,
                    what: "it changed while it was being copied (close it in Burp first)",
                });
            }
            header
        }
        None => {
            let name = out.file_name().unwrap_or_default().to_string_lossy();
            file.write_all(&fresh::image(&name)).map_err(io)?;
            header_of(&temporary.0)?
        }
    };

    let mut target = Target {
        file,
        path: out,
        base: &base_path,
        length: header.length,
        next_free: header.next_free,
    };
    let mut context = target.context()?;
    let written = target.append(content.history, &items, &mut context, &mut report)?;
    if let Some(held) = held {
        target.annotate(content.history, held, &context, &mut report)?;
    }
    // A record without these was made by a build that did not keep them.
    let mut tools = held.map_or_else(|| Some(BurpTools::default()), |held| held.tools.clone());
    let issues = tools.as_ref().map_or_else(Vec::new, |tools| {
        new_items(content.issues, &tools.issues, key_of_issue)
    });
    let mut site = if written.is_empty() && content.crawl.is_empty() && issues.is_empty() {
        None
    } else {
        target.site(&context, &mut report)?
    };
    if let Some(site) = &mut site {
        // The Scanner's probes are no part of the site.
        let new = written
            .iter()
            .filter_map(|(at, _)| content.history.entry(*at))
            .filter(|entry| entry.source != HistSource::Scanner);
        let new = new.chain(content.crawl.entries());
        target.site_entries(site, new, &mut context, &mut report)?;
    }
    match &mut tools {
        Some(tools) => {
            let tabs = new_items(content.repeaters, &tools.repeater, tab_key);
            tools
                .repeater
                .extend(target.repeaters(&tabs, &mut context, &mut report)?);
            match &mut site {
                Some(site) => {
                    let seen = issue::Seen::by(&issues, [content.history, content.crawl]);
                    let new = target.issues(&issues, &seen, site, &mut context, &mut report)?;
                    tools.issues.extend(new);
                }
                None if !issues.is_empty() => report.leave_out_many(
                    "issue: the base has no site map to put it in",
                    issues.len(),
                ),
                None => {}
            }
            let items = new_items(content.organizer, &tools.organizer, organizer_key);
            let new = target.organizer(&items, &mut context, &mut report)?;
            tools.organizer.extend(new);
        }
        None if content.has_tools() => report.notes.push(
            "Only history is written: this project was imported by an earlier version, which did not record what else the file holds (import the file again)"
                .to_string(),
        ),
        None => {}
    }
    target.put(56, &target.next_free.to_be_bytes())?;
    report.bytes_added = target.next_free - before;
    target.file.sync_all().map_err(io)?;
    let mut record = held.cloned().unwrap_or_default();
    record.copies = Vec::new();
    (record.length, record.next_free) = (target.length, target.next_free);
    drop(target);

    place(&temporary.0, out).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            exists()
        } else {
            io(e)
        }
    })?;
    report
        .notes
        .push("Not written: WebSocket messages and Intruder tabs".to_string());
    let path = std::fs::canonicalize(out).unwrap_or_else(|_| out.to_path_buf());
    record.path = path.display().to_string();
    for (at, number) in written {
        let Some(entry) = content.history.entry(at) else {
            continue;
        };
        record.add_row(entry.id, Some(number));
        record.last_number = record.last_number.max(number);
        record.newest_time = record.newest_time.max(entry.ts);
    }
    let imported = content.history.imported(&record).into_iter();
    record.marks = imported
        .filter_map(|at| content.history.entry(at))
        .map(|e| BurpMark::of(&e))
        .filter(|m| !m.is_plain())
        .collect();
    record.tools = tools;
    report.origin = origin.cloned().unwrap_or_default();
    report.origin.add_copy(record);
    Ok(report)
}

/// Give the finished file its name without replacing a file that appeared
/// meanwhile: `AlreadyExists` then.
fn place(temporary: &Path, out: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(temporary, out) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            // A file system without links: claim the name with an empty file
            // of our own, which the rename then replaces.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out)?;
            std::fs::rename(temporary, out).inspect_err(|_| {
                let _ = std::fs::remove_file(out);
            })
        }
        done => done,
    }
}

/// The length a file of `length` bytes grows to so that `end` fits: doubled,
/// in steps of at most [`GROWTH_STEP`], as Burp does.
pub(super) fn grown(length: u64, end: u64) -> Option<u64> {
    let mut size = length.max(1);
    while size < end {
        size = size.checked_add(size.min(GROWTH_STEP))?;
    }
    (size <= i64::MAX as u64).then_some(size)
}

/// The fields of a record: id to the address of its value.
type Fields = HashMap<u8, u64>;

/// The copy being extended.
struct Target<'a> {
    file: File,
    path: &'a Path,
    /// The file it is a copy of, which damage is reported against.
    base: &'a Path,
    length: u64,
    next_free: u64,
}

/// What the writers need from the file besides the lists.
struct Context {
    /// The project record.
    root: Fields,
    services: HashMap<(String, u16, bool), u64>,
    service_list: u64,
    /// The first history record's port.
    port: Option<i32>,
    /// The project's pool of unused comment chunks, which every comment
    /// record names.
    pool: u64,
}

impl Target<'_> {
    fn damaged(&self, what: &'static str) -> BurpExportError {
        BurpExportError::Damaged {
            path: self.base.to_path_buf(),
            what,
        }
    }

    fn io(&self, source: std::io::Error) -> BurpExportError {
        BurpExportError::Io {
            path: self.path.to_path_buf(),
            source,
        }
    }

    fn inside(&self, at: u64, len: u64) -> Result<(), BurpExportError> {
        match at.checked_add(len) {
            Some(end) if end <= self.length => Ok(()),
            _ => Err(self.damaged("an address points outside the file")),
        }
    }

    /// Whether [at, at + len) can hold an object: after the header, before
    /// the next free address. What lies past that is overwritten by the next
    /// allocation, and what lies in the header must not be written as a slot.
    fn live(&self, at: u64, len: u64) -> Result<(), BurpExportError> {
        match at.checked_add(len) {
            Some(end) if at >= HEADER_LEN as u64 && end <= self.next_free => Ok(()),
            _ => Err(self.damaged("an address points outside the file's objects")),
        }
    }

    fn get(&mut self, at: u64, len: usize) -> Result<Vec<u8>, BurpExportError> {
        self.inside(at, len as u64)?;
        let mut bytes = vec![0; len];
        self.file
            .seek(SeekFrom::Start(at))
            .and_then(|_| self.file.read_exact(&mut bytes))
            .map_err(|e| self.io(e))?;
        Ok(bytes)
    }

    fn put(&mut self, at: u64, bytes: &[u8]) -> Result<(), BurpExportError> {
        self.inside(at, bytes.len() as u64)?;
        self.file
            .seek(SeekFrom::Start(at))
            .and_then(|_| self.file.write_all(bytes))
            .map_err(|e| self.io(e))
    }

    fn u8(&mut self, at: u64) -> Result<u8, BurpExportError> {
        Ok(self.get(at, 1)?[0])
    }

    fn i32(&mut self, at: u64) -> Result<i32, BurpExportError> {
        let b = self.get(at, 4)?;
        Ok(i32::from_be_bytes(std::array::from_fn(|i| b[i])))
    }

    fn u64(&mut self, at: u64) -> Result<u64, BurpExportError> {
        let b = self.get(at, 8)?;
        Ok(u64::from_be_bytes(std::array::from_fn(|i| b[i])))
    }

    /// Where the record at `at` is now, after its forward pointers.
    fn resolve(&mut self, mut at: u64) -> Result<u64, BurpExportError> {
        for _ in 0..=MAX_FORWARDS {
            if at == 0 {
                break;
            }
            self.live(at, 4)?;
            if self.u8(at)? & 1 == 0 {
                return Ok(at);
            }
            at = self.u64(at + 1)?;
        }
        Err(self.damaged("a record cannot be read"))
    }

    /// The fields of the record at `at`, in the order of its table.
    fn table(&mut self, at: u64) -> Result<Vec<(u8, u64)>, BurpExportError> {
        let at = self.resolve(at)?;
        let count = self.u8(at + 3)?;
        let first = 4 + 3 * u64::from(count);
        self.live(at, first)?;
        let table = self.get(at + 4, 3 * usize::from(count))?;
        let mut fields = Vec::with_capacity(usize::from(count));
        for [id, high, low] in table.as_chunks::<3>().0 {
            let offset = u64::from(u16::from_be_bytes([*high, *low]));
            if offset < first {
                return Err(self.damaged("a record cannot be read"));
            }
            self.live(at, offset + 1)?;
            fields.push((*id, at + offset));
        }
        Ok(fields)
    }

    fn record(&mut self, at: u64) -> Result<Fields, BurpExportError> {
        let mut fields = Fields::new();
        for (id, value) in self.table(at)? {
            // The first of two fields with one id, as the reader takes.
            fields.entry(id).or_insert(value);
        }
        Ok(fields)
    }

    /// The record of the tool at root field `id`, if the project has one.
    fn tool(&mut self, context: &Context, id: u8) -> Result<Option<Fields>, BurpExportError> {
        let Some(at) = context.root.get(&id) else {
            return Ok(None);
        };
        match self.u64(*at)? {
            0 => Ok(None),
            at => self.record(at).map(Some),
        }
    }

    fn field(&self, record: &Fields, id: u8) -> Result<u64, BurpExportError> {
        record
            .get(&id)
            .copied()
            .ok_or_else(|| self.damaged("a record lacks a field this writer needs"))
    }

    /// The pointer held by field `id`.
    fn pointer(&mut self, record: &Fields, id: u8) -> Result<u64, BurpExportError> {
        let at = self.field(record, id)?;
        self.u64(at)
    }

    fn child(&mut self, record: &Fields, id: u8) -> Result<Fields, BurpExportError> {
        let at = self.pointer(record, id)?;
        self.record(at)
    }

    /// A count that could belong to a file of this size.
    fn count(&mut self, at: u64) -> Result<u64, BurpExportError> {
        u64::try_from(self.i32(at)?)
            .ok()
            .filter(|n| *n <= self.length / 8)
            .ok_or_else(|| self.damaged("a list or array has an impossible size"))
    }

    /// The element count of the array at `array`, whose elements are `width`
    /// bytes: checked to lie among the file's objects, header and data.
    fn array_len(&mut self, array: u64, width: u64) -> Result<u64, BurpExportError> {
        self.live(array, 8)?;
        let total = u64::try_from(self.i32(array)?).unwrap_or(0);
        let count = self.count(array + 4)?;
        let whole = 8 + width * count;
        if total < whole {
            return Err(self.damaged("a list or array has an impossible size"));
        }
        self.live(array, whole)?;
        Ok(count)
    }

    /// The array a plain list holds, and its size.
    fn plain(&mut self, at: u64) -> Result<(u64, u64), BurpExportError> {
        let list = self.record(at)?;
        let size_at = self.field(&list, 0)?;
        let size = self.count(size_at)?;
        let array = self.pointer(&list, 1)?;
        Ok((array, size))
    }

    fn slot(&mut self, array: u64, index: u64) -> Result<u64, BurpExportError> {
        if array == 0 || index >= self.array_len(array, 8)? {
            return Err(self.damaged("a list is longer than its array"));
        }
        self.u64(array + 8 + 8 * index)
    }

    /// Item `index` of the paged list at `at`.
    fn paged_item(&mut self, at: u64, index: u64) -> Result<u64, BurpExportError> {
        let list = self.record(at)?;
        let width_at = self.field(&list, 1)?;
        let width = self.count(width_at)?;
        let start_at = self.field(&list, 3)?;
        let index = index + self.count(start_at)?;
        if width == 0 {
            return Err(self.damaged("a paged list has no page size"));
        }
        let pages = self.pointer(&list, 2)?;
        let (array, _) = self.plain(pages)?;
        let page = self.slot(array, index / width)?;
        self.slot(page, index % width)
    }

    fn paged_size(&mut self, at: u64) -> Result<u64, BurpExportError> {
        let list = self.record(at)?;
        let size_at = self.field(&list, 0)?;
        self.count(size_at)
    }

    /// Write `blob` at the next free address, doubling the file as Burp does.
    fn alloc(&mut self, blob: &[u8]) -> Result<u64, BurpExportError> {
        let full = |target: &Self| target.damaged("it is as large as a file can be");
        let at = self
            .next_free
            .checked_add(self.next_free % 2)
            .ok_or_else(|| full(self))?;
        let end = at
            .checked_add(blob.len() as u64)
            .ok_or_else(|| full(self))?;
        if end > self.length {
            let size = grown(self.length, end).ok_or_else(|| full(self))?;
            self.file.set_len(size).map_err(|e| self.io(e))?;
            self.length = size;
        }
        self.put(at, blob)?;
        self.next_free = end;
        Ok(at)
    }

    fn new_record(
        &mut self,
        variant: u8,
        fields: &[(u8, Vec<u8>)],
    ) -> Result<u64, BurpExportError> {
        let mut bytes = vec![0, variant, 0, fields.len() as u8];
        let mut offset = 4 + 3 * fields.len();
        for (id, value) in fields {
            bytes.push(*id);
            bytes.extend_from_slice(&(offset as u16).to_be_bytes());
            offset += value.len();
        }
        for (_, value) in fields {
            bytes.extend_from_slice(value);
        }
        self.alloc(&bytes)
    }

    fn new_array(&mut self, count: usize, data: &[u8]) -> Result<u64, BurpExportError> {
        let total = 8 + data.len().max(1);
        let (Ok(stored), Ok(count)) = (i32::try_from(total), i32::try_from(count)) else {
            return Err(self.damaged("a list or text is too large for a Burp array"));
        };
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&stored.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(total, 0);
        self.alloc(&bytes)
    }

    fn new_bytes(&mut self, data: &[u8]) -> Result<Vec<u8>, BurpExportError> {
        Ok(ptr(self.new_array(data.len(), data)?))
    }

    fn new_string(&mut self, text: &str) -> Result<Vec<u8>, BurpExportError> {
        self.new_string_at(text).map(ptr)
    }

    fn new_string_at(&mut self, text: &str) -> Result<u64, BurpExportError> {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let chars = self.new_array(units.len() / 2, &units)?;
        self.new_record(0, &[(0, ptr(chars)), (1, int(0))])
    }

    /// A null pointer for empty text, as Burp's records have.
    fn new_optional(&mut self, text: &str) -> Result<Vec<u8>, BurpExportError> {
        if text.is_empty() {
            Ok(ptr(0))
        } else {
            self.new_string(text)
        }
    }

    fn new_pointers(&mut self, items: &[u64], capacity: u64) -> Result<u64, BurpExportError> {
        let mut data: Vec<u8> = items.iter().flat_map(|p| p.to_be_bytes()).collect();
        data.resize(capacity as usize * 8, 0);
        self.new_array(capacity as usize, &data)
    }

    /// An editable string: its text in arrays of 32 characters.
    fn new_text(&mut self, text: &str) -> Result<Vec<u8>, BurpExportError> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut chunks = Vec::new();
        for part in units.chunks(32) {
            let mut data: Vec<u8> = part.iter().flat_map(|u| u.to_be_bytes()).collect();
            data.resize(64, 0);
            chunks.push(self.new_array(32, &data)?);
        }
        let array = self.new_pointers(&chunks, chunks.len().max(10) as u64)?;
        let list = self.new_record(0, &[(0, int(chunks.len() as i32)), (1, ptr(array))])?;
        // Java's String.hashCode, which Burp keeps beside the text.
        let hash = units
            .iter()
            .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(*u)));
        let text = self.new_record(
            0,
            &[
                (0, int(units.len() as i32)),
                (1, int(hash)),
                (2, int(32)),
                (3, ptr(list)),
            ],
        )?;
        Ok(ptr(text))
    }

    /// A plain list of `items`, in an array with room for `capacity`.
    fn new_list(&mut self, items: &[u64], capacity: u64) -> Result<u64, BurpExportError> {
        let array = self.new_pointers(items, capacity.max(items.len() as u64))?;
        self.new_record(0, &[(0, int(items.len() as i32)), (1, ptr(array))])
    }

    /// A comment record: the chunks of `text`, none for an empty one, and the
    /// pool Burp takes further chunks from.
    fn new_notes(&mut self, text: &str, pool: u64) -> Result<Vec<u8>, BurpExportError> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut next = 0;
        for part in units.chunks(NOTE_CHUNK).rev() {
            let mut data: Vec<u8> = part.iter().flat_map(|u| u.to_be_bytes()).collect();
            data.resize(2 * NOTE_CHUNK, 0);
            let chars = self.new_array(NOTE_CHUNK, &data)?;
            next = self.new_record(
                0,
                &[(1, ptr(chars)), (2, int(part.len() as i32)), (3, ptr(next))],
            )?;
        }
        Ok(ptr(self.new_record(0, &[(1, ptr(pool)), (2, ptr(next))])?))
    }

    /// The project's comment chunk pool, made when it has none as Burp does.
    fn pool(&mut self) -> Result<u64, BurpExportError> {
        let holder = self.u64(POOL_HOLDER)?;
        if holder != 0 {
            let holder = self.record(holder)?;
            return match self.pointer(&holder, 0)? {
                0 => Err(self.damaged("its comment pool is missing")),
                pool => Ok(pool),
            };
        }
        let pages = self.new_list(&[], 10)?;
        let chunks = self.new_record(
            0,
            &[(0, int(0)), (1, int(10)), (2, ptr(pages)), (3, int(0))],
        )?;
        let pool = self.new_record(0, &[(1, ptr(chunks))])?;
        let holder = self.new_record(0, &[(0, ptr(pool))])?;
        self.put(POOL_HOLDER, &ptr(holder))?;
        Ok(pool)
    }

    fn context(&mut self) -> Result<Context, BurpExportError> {
        let root = self.u64(64)?;
        let root = self.record(root)?;
        let mut context = Context {
            services: HashMap::new(),
            service_list: self.pointer(&root, 5)?,
            port: None,
            pool: self.pool()?,
            root,
        };
        self.services(&mut context)?;
        Ok(context)
    }

    fn plain_append(&mut self, at: u64, item: u64) -> Result<(), BurpExportError> {
        let list = self.record(at)?;
        let size_at = self.field(&list, 0)?;
        let array_at = self.field(&list, 1)?;
        let size = self.count(size_at)?;
        let mut array = self.u64(array_at)?;
        let capacity = if array == 0 {
            0
        } else {
            self.array_len(array, 8)?
        };
        if size >= capacity {
            let mut old = Vec::new();
            for index in 0..size {
                old.push(self.slot(array, index)?);
            }
            array = self.new_pointers(&old, (2 * size).max(10))?;
            self.put(array_at, &ptr(array))?;
        }
        self.put(array + 8 + 8 * size, &ptr(item))?;
        self.put_size(size_at, size + 1)
    }

    fn put_size(&mut self, at: u64, size: u64) -> Result<(), BurpExportError> {
        let size = i32::try_from(size)
            .map_err(|_| self.damaged("a list or array has an impossible size"))?;
        self.put(at, &int(size))
    }

    fn paged_append(&mut self, at: u64, item: u64) -> Result<(), BurpExportError> {
        let list = self.record(at)?;
        let size_at = self.field(&list, 0)?;
        let width_at = self.field(&list, 1)?;
        let start_at = self.field(&list, 3)?;
        let size = self.count(size_at)?;
        let width = self.count(width_at)?;
        let index = self.count(start_at)? + size;
        if width == 0 || width > MAX_PAGE {
            return Err(self.damaged("a paged list has an impossible page size"));
        }
        let pages = self.pointer(&list, 2)?;
        let held = self.plain(pages)?.1;
        // The items before this one have their pages, so at most one is
        // missing. A larger gap would be filled page by page without end.
        if held < index / width {
            return Err(self.damaged("a paged list has fewer pages than its size needs"));
        }
        if held == index / width {
            let page = self.new_pointers(&[], width)?;
            self.plain_append(pages, page)?;
        }
        let (array, _) = self.plain(pages)?;
        let page = self.slot(array, index / width)?;
        if page == 0 || self.array_len(page, 8)? < width {
            return Err(self.damaged("a history page is shorter than the page size"));
        }
        self.put(page + 8 + 8 * (index % width), &ptr(item))?;
        self.put_size(size_at, size + 1)
    }

    /// Append history items; those written, with their numbers.
    /// The items at the places `items` of `history`; those written, with their
    /// numbers.
    fn append(
        &mut self,
        history_items: Traffic<'_>,
        items: &[usize],
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<Vec<(usize, u32)>, BurpExportError> {
        let proxy = self.child(&context.root, 1)?;
        let history = self.pointer(&proxy, 0)?;
        let view = self.pointer(&proxy, 1)?;
        let counter_at = self.field(&proxy, 4)?;
        let mut number = self.i32(counter_at)?.max(0);
        let size = self.paged_size(history)?;
        if size > 0 {
            let at = self.paged_item(history, size - 1)?;
            let last = self.record(at)?;
            let last_number = self.field(&last, 0)?;
            number = number.max(self.i32(last_number)?);
            self.learn(history, context)?;
        } else if !report.base.is_empty() {
            report.notes.push(
                "The base has no Proxy history to compare with: the written records are less certain"
                    .to_string(),
            );
        }

        let mut written = Vec::new();
        for at in items {
            let Some(entry) = history_items.entry(*at) else {
                continue;
            };
            if entry.host.is_empty() || entry.req_raw.is_empty() {
                report.leave_out("history item with no host or no request");
                continue;
            }
            let messages = [
                Some(&entry.req_raw),
                entry.resp_raw.as_ref(),
                entry.orig_req.as_ref(),
                entry.orig_resp.as_ref(),
            ];
            if messages.iter().flatten().any(|m| m.len() > MAX_MESSAGE) {
                report.leave_out("history item with a message too large for Burp");
                continue;
            }
            if entry.source != HistSource::Proxy {
                report
                    .leave_out("item of another tool (Scanner, crawler) written as Proxy history");
            }
            number = number
                .checked_add(1)
                .ok_or_else(|| self.damaged("the item number is at its limit"))?;
            let item = self.item(&entry, number, context, report)?;
            // The history, then the filtered view the history table shows.
            self.paged_append(history, item)?;
            if view != history {
                self.paged_append(view, item)?;
            }
            self.put(counter_at, &int(number))?;
            if report.items == 0 {
                report.first_number = number.cast_unsigned();
            }
            report.last_number = number.cast_unsigned();
            report.items += 1;
            written.push((*at, number.cast_unsigned()));
        }
        Ok(written)
    }

    /// Take from the first history record what only an existing one can
    /// give, and refuse a record of another shape.
    fn learn(&mut self, history: u64, context: &mut Context) -> Result<(), BurpExportError> {
        let at = self.paged_item(history, 0)?;
        let first = self.record(at)?;
        let known: HashSet<u8> = ITEM_LAYOUT.iter().map(|(id, _)| *id).collect();
        let found: HashSet<u8> = first.keys().copied().filter(|id| *id != COMMENT).collect();
        if known != found {
            return Err(self.damaged("its history records have fields this writer does not know"));
        }
        let port = self.field(&first, 14)?;
        context.port = Some(self.i32(port)?);
        Ok(())
    }

    /// The project's registry of services.
    fn services(&mut self, context: &mut Context) -> Result<(), BurpExportError> {
        let (array, size) = self.plain(context.service_list)?;
        if size > MAX_SERVICES {
            return Err(self.damaged("its service registry has an impossible size"));
        }
        for index in 0..size {
            let at = self.slot(array, index)?;
            let service = self.record(at)?;
            let host = self.pointer(&service, 0)?;
            let host = self.string(host)?;
            let port_at = self.field(&service, 1)?;
            let port = u16::try_from(self.i32(port_at)?).unwrap_or(0);
            let tls_at = self.field(&service, 2)?;
            let tls = self.u8(tls_at)? != 0;
            context.services.insert((host, port, tls), at);
        }
        Ok(())
    }

    fn string(&mut self, at: u64) -> Result<String, BurpExportError> {
        let record = self.record(at)?;
        let chars = self.pointer(&record, 0)?;
        if chars == 0 {
            return Ok(String::new());
        }
        let count = self.array_len(chars, 2)?.min(4096);
        let bytes = self.get(chars + 8, count as usize * 2)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// The service record for `entry`, written and registered when new. It
    /// takes the form Burp gives a service it has not resolved.
    fn service(
        &mut self,
        entry: &HistEntry,
        context: &mut Context,
    ) -> Result<u64, BurpExportError> {
        let key = (entry.host.clone(), entry.port, entry.https);
        if let Some(at) = context.services.get(&key) {
            return Ok(*at);
        }
        let host = self.new_string(&entry.host)?;
        let at = self.new_record(
            0,
            &[
                (0, host),
                (1, int(i32::from(entry.port))),
                (2, vec![u8::from(entry.https)]),
                (3, vec![0]),
                (4, long(0)),
                (5, ptr(0)),
                (6, int(0)),
            ],
        )?;
        self.plain_append(context.service_list, at)?;
        context.services.insert(key, at);
        Ok(at)
    }

    /// The URL record for a path with its query.
    fn new_url(&mut self, service: u64, path: &[u8]) -> Result<u64, BurpExportError> {
        let query = path.iter().position(|b| *b == b'?');
        let url_path = self.new_bytes(path)?;
        self.new_record(
            0,
            &[
                (0, ptr(service)),
                (1, url_path),
                (2, int(query.map_or(-1, |q| q as i32))),
                (3, int(query.map_or(-1, |_| path.len() as i32))),
                (4, ptr(0)),
                (5, int(0)),
            ],
        )
    }

    /// One history record and everything it points at.
    fn item(
        &mut self,
        entry: &HistEntry,
        number: i32,
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<u64, BurpExportError> {
        let service = self.service(entry, context)?;
        let path: &[u8] = if entry.path.is_empty() {
            b"/"
        } else {
            entry.path.as_bytes()
        };
        let url = self.new_url(service, path)?;

        // Burp keeps the message as received in the first field of each
        // pair and the one that was sent after a change in the third.
        let request = origin_form(entry.orig_req.as_ref().unwrap_or(&entry.req_raw), entry);
        let edited_request = entry
            .orig_req
            .is_some()
            .then(|| origin_form(&entry.req_raw, entry));
        if matches!(request, Cow::Owned(_)) || matches!(edited_request, Some(Cow::Owned(_))) {
            report
                .leave_out("absolute-form request line written in origin form, as Burp stores it");
        }
        let response = entry.orig_resp.as_ref().or(entry.resp_raw.as_ref());
        let edited_response = entry
            .resp_raw
            .as_ref()
            .filter(|_| entry.orig_resp.is_some());
        if protocol(&entry.req_raw) != 1 {
            report.leave_out("HTTP/2 message written in its text form, protocol unknown to Burp");
        }
        let elapsed =
            |nanos: Option<u64>| nanos.map_or(-1, |n| i64::try_from(n / 1_000_000).unwrap_or(-1));
        let start = elapsed(entry.timing.and_then(|t| t.start_nanos));
        let end = elapsed(entry.timing.and_then(|t| t.end_nanos));
        let sent = sent_time(entry);

        let mut values: HashMap<u8, Vec<u8>> = HashMap::new();
        values.insert(127, int(ITEM_CLASS_CONSTANT));
        values.insert(0, int(number));
        values.insert(1, self.new_string(&entry.method)?);
        values.insert(2, ptr(url));
        values.insert(3, self.new_optional(&entry.extension)?);
        values.insert(4, self.new_optional(&entry.ip)?);
        values.insert(5, vec![u8::from(entry.params)]);
        let status: u16 = entry.status.trim().parse().unwrap_or(0);
        values.insert(6, status.to_be_bytes().to_vec());
        let sent_response = entry.resp_raw.as_ref();
        values.insert(
            7,
            mime_code(sent_response.map(|r| &r[..]))
                .to_be_bytes()
                .to_vec(),
        );
        values.insert(8, int(sent_response.map_or(0, |r| r.len() as i32)));
        values.insert(9, self.new_optional(&entry.title)?);
        values.insert(10, self.new_optional(&entry.cookies)?);
        values.insert(11, long(sent));
        values.insert(13, vec![entry.highlight.map_or(0, |h| h.min(8) + 1)]);
        let port = match entry.listener_port {
            0 => context.port.unwrap_or(8080),
            port => i32::from(port),
        };
        values.insert(14, int(port));
        values.insert(15, self.new_bytes(&request)?);
        if let Some(edited) = &edited_request {
            values.insert(17, self.new_bytes(edited)?);
        }
        if let Some(response) = response {
            values.insert(18, self.new_bytes(response)?);
        }
        if let Some(edited) = edited_response {
            values.insert(20, self.new_bytes(edited)?);
        }
        values.insert(24, vec![protocol(&request)]);
        values.insert(25, vec![UNKNOWN_PROTOCOL]);
        values.insert(
            26,
            vec![edited_request.as_deref().map_or(UNKNOWN_PROTOCOL, protocol)],
        );
        values.insert(28, long(start));
        values.insert(29, long(end));
        values.insert(
            30,
            long(if end < 0 {
                -1
            } else {
                sent.saturating_add(end)
            }),
        );

        let mut layout = ITEM_LAYOUT.to_vec();
        match entry.note.as_deref().filter(|n| !n.is_empty()) {
            Some(note) => {
                let before = layout.iter().position(|(id, _)| *id == 13).unwrap_or(0);
                layout.insert(before, (COMMENT, 8));
                values.insert(COMMENT, self.new_text(note)?);
            }
            None => {
                values.insert(27, self.new_notes("", context.pool)?);
            }
        }
        let fields: Vec<(u8, Vec<u8>)> = layout
            .iter()
            .map(|(id, width)| (*id, values.remove(id).unwrap_or_else(|| vec![0; *width])))
            .collect();
        self.new_record(1, &fields)
    }
}

const UNKNOWN_PROTOCOL: u8 = 0xff;

/// An exchange of a tool that keeps no history row, as one: the request in
/// origin form, and its method, path and status from the messages.
fn exchange(
    (host, port, https): (&str, u16, bool),
    request: Vec<u8>,
    response: Option<Vec<u8>>,
) -> HistEntry {
    let service = BurpService {
        host: host.to_string(),
        port,
        https,
    };
    let response = response.map(Into::into);
    let mut entry = entry_of(&service, &request.into(), response.as_ref(), None);
    let cut = match origin_form(&entry.req_raw, &entry) {
        Cow::Owned(cut) => Some(cut),
        Cow::Borrowed(_) => None,
    };
    if let Some(cut) = cut {
        entry.path = first_line(&cut).1;
        entry.req_raw = cut.into();
    }
    entry
}

/// When the request was sent, in epoch milliseconds.
fn sent_time(entry: &HistEntry) -> i64 {
    let sent = entry.timing.map(|t| t.sent_ms).filter(|ms| *ms > 0);
    i64::try_from(sent.unwrap_or_else(|| entry.ts.saturating_mul(1000))).unwrap_or(0)
}

/// A request's text without carriage returns.
fn without_returns(text: &str) -> Vec<u8> {
    text.bytes().filter(|b| *b != b'\r').collect()
}

/// `message` with an absolute-form request target (what a client sends to an
/// HTTP proxy) cut to origin form, as Burp stores requests. Only the
/// `scheme://authority` bytes go, and only when they name the item's own
/// service; every other byte stays.
pub(super) fn origin_form<'a>(message: &'a [u8], entry: &HistEntry) -> Cow<'a, [u8]> {
    let line_end = message
        .iter()
        .position(|b| *b == b'\r' || *b == b'\n')
        .unwrap_or(message.len());
    let line = &message[..line_end];
    let Some(start) = line.iter().position(|b| *b == b' ').map(|space| space + 1) else {
        return message.into();
    };
    let end = line[start..]
        .iter()
        .position(|b| *b == b' ')
        .map_or(line.len(), |n| start + n);
    let target = &line[start..end];
    let (scheme, default_port): (&[u8], u16) = if entry.https {
        (b"https://", 443)
    } else {
        (b"http://", 80)
    };
    let Some(rest) = target
        .split_at_checked(scheme.len())
        .filter(|(found, _)| found.eq_ignore_ascii_case(scheme))
        .map(|(_, rest)| rest)
    else {
        return message.into();
    };
    let authority_len = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let Ok(authority) = std::str::from_utf8(&rest[..authority_len]) else {
        return message.into();
    };
    let (host, port) = match authority
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
    {
        Some(split) => split,
        None => (authority, default_port),
    };
    let bare = |h: &str| h.trim_matches(['[', ']']).to_ascii_lowercase();
    if bare(host) != bare(&entry.host) || port != entry.port {
        return message.into();
    }
    let kept = &rest[authority_len..];
    let mut out = message[..start].to_vec();
    if !kept.starts_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(kept);
    out.extend_from_slice(&message[end..]);
    out.into()
}

/// 1 for an HTTP/1 message, else unknown.
fn protocol(message: &[u8]) -> u8 {
    let line = message
        .split(|b| *b == b'\r' || *b == b'\n')
        .next()
        .unwrap_or_default();
    if line.windows(7).any(|w| w == b"HTTP/1.") {
        1
    } else {
        UNKNOWN_PROTOCOL
    }
}

/// Burp's MIME type code (its `MimeType` switch).
fn mime_code(response: Option<&[u8]>) -> u16 {
    let Some(response) = response else {
        return 0;
    };
    let kind = webprobe_support::util::parse_http(response)
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let has = |part: &str| kind.contains(part);
    match () {
        () if has("html") => 0x0100,
        () if has("json") => 0x0104,
        () if has("css") => 0x0102,
        () if has("javascript") || has("ecmascript") => 0x0103,
        () if has("xml") => 0x0106,
        () if has("image/png") => 0x0203,
        () if has("text/") => 0x0101,
        () => 1,
    }
}

fn ptr(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn int(value: i32) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn long(value: i64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

/// A [`Target`] over the file itself, for the tests of single records.
#[cfg(test)]
pub(super) struct TestTarget(Target<'static>);

#[cfg(test)]
pub(super) fn tests_target(path: &Path) -> TestTarget {
    let header = header_of(path).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    TestTarget(Target {
        file,
        path: Path::new("test.burp"),
        base: Path::new("test.burp"),
        length: header.length,
        next_free: header.next_free,
    })
}

#[cfg(test)]
impl TestTarget {
    pub(super) fn grow_record_for_tests(
        &mut self,
        at: u64,
        added: &[(u8, Vec<u8>)],
    ) -> Result<u64, BurpExportError> {
        self.0.grow_record(at, added)?;
        self.0.resolve(at)
    }
}
