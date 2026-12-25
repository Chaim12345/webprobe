//! The optional database form of a project: one SQLite file instead of
//! one JSON document.
//!
//! The JSON form rewrites the whole project on every save and refuses a
//! file over [`super::MAX_PROJECT_FILE_BYTES`]. Here proxy history is one
//! row per item, so a save writes only the items that are new or changed
//! since this process last saved the file, and the file has no size cap.
//! The other lists that grow with a session (issues, the Audit log,
//! WebSocket messages, Logger rows, Organizer items, crawl items, site map
//! items and links, Intruder attacks, Repeater tabs: [`for_each_section`])
//! are stored one row per element too (ADR 0005, step 2.1), each under the
//! hash of its saved form, so a save writes only the elements the file does
//! not hold yet. Settings and small tool state stay one JSON document. A
//! project this process opened counts as one it saved: the first save after
//! an open writes no more than any other.
//!
//! A history row does not hold its messages (since format 3): each body is in the
//! `body` table once, under its SHA-256, deflated when that makes it smaller
//! (ADR 0005, step 2.2), so the same response served a thousand times costs
//! one copy.
//!
//! A save also writes what tables show of the items ([`write_index`], task
//! DL-6), so that a long history can be listed without reading its messages.
//! It belongs to one save: a build that does not know it leaves it behind,
//! and it is then not used. [`open`] reads the index and leaves the messages
//! in the file ([`filed`]). Of a file without a usable index, from an older
//! build, the index is worked out ([`unindexed`]), and its first save writes it.
//!
//! A path ending in `.wpdb` is saved in this form; a file is loaded in
//! this form when it starts with SQLite's header, whatever its name.
//! The rollback journal is used (not WAL), so a closed project is a
//! single file that can be copied.

use super::kept::Kept;
use super::{HistoryItems, ProjectData, ProjectError, ProjectHistory};
use base64::Engine as _;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::ops::{ControlFlow, Range};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use webprobe_session::history::index::{self, Chunk, Strings, Types};
use webprobe_session::history::{Prepared, Shot, Stored};
use webprobe_support::body::{Body, Packed};
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::Mutex;

mod dict;
mod filed;
mod unindexed;

/// The extension that selects the database form on save.
pub const EXTENSION: &str = "wpdb";
/// Format 1: history in rows, everything else in `document`. Format 2 adds
/// the section tables; a build that knows only format 1 refuses a format 2
/// file instead of opening it with those lists empty.
const FORMAT_1: &str = "webprobe-project-db 1";
const FORMAT_2: &str = "webprobe-project-db 2";
/// Format 3 moves history's messages into the `body` table. A format 2
/// build refuses it instead of opening every item without its messages.
/// It is still read, and saved in place as it is.
const FORMAT_3: &str = "webprobe-project-db 3";
/// Format 4 keeps the messages in an ordinary table, with their hashes in an
/// index beside it. In format 3 the hash is the table's key, so that looking
/// one message up goes through whole other messages: SQLite reads a key that
/// is in a long row with the row. It too is saved in place as it is.
const FORMAT_4: &str = "webprobe-project-db 4";
/// Format 5 packs short messages and the history rows with dictionaries made
/// from the project ([`dict`]).
const FORMAT: &str = "webprobe-project-db 5";
const FORMAT_NAME: &str = "webprobe-project-db ";
/// The newest format this build knows.
const NEWEST_FORMAT: u32 = 5;

/// The `body` table since format 4 and of format 3. The statements that use it
/// are the same for both, but for a pass over all of it ([`filed::Pass`]).
const BODY_TABLE: &str = "CREATE TABLE IF NOT EXISTS body(id INTEGER PRIMARY KEY,
     hash BLOB NOT NULL UNIQUE, codec INTEGER NOT NULL, raw_len INTEGER NOT NULL,
     data BLOB NOT NULL);";
const BODY_TABLE_3: &str = "CREATE TABLE IF NOT EXISTS body(hash BLOB PRIMARY KEY,
     codec INTEGER NOT NULL, raw_len INTEGER NOT NULL, data BLOB NOT NULL) WITHOUT ROWID;";

/// The error for a file of a format that came after this build.
fn refuse_newer(path: &Path, format: Option<&[u8]>) -> Result<(), ProjectError> {
    let number = format
        .and_then(|name| name.strip_prefix(FORMAT_NAME.as_bytes()))
        .and_then(|number| std::str::from_utf8(number).ok()?.parse::<u32>().ok());
    match number {
        Some(format) if format > NEWEST_FORMAT => Err(ProjectError::NewerDatabase {
            path: path.to_path_buf(),
            format,
            newest: NEWEST_FORMAT,
        }),
        _ => Ok(()),
    }
}

/// A body stored as it is.
const CODEC_STORED: i64 = 0;
/// A body stored as raw deflate.
const CODEC_DEFLATE: i64 = 1;
/// A body packed with a dictionary of the file: its name, and a zstd frame.
/// Codec numbers above this one are free.
const CODEC_DICTIONARY: i64 = 2;
/// Shorter bodies are not worth compressing without a dictionary.
const MIN_COMPRESS: usize = 256;
/// How much body data one step of a save or a load holds while it is
/// compressed or checked, so a project of any size costs a bounded amount of
/// memory beyond what it loads.
const BATCH_BYTES: usize = 64 << 20;

/// `f` over `items` on all cores, results in the order of `items`. Each
/// worker has its own `state` (a compressor is worth keeping between
/// bodies). A few items are done here: threads cost more than they save.
fn par_map<T: Send, S, R: Send>(
    items: Vec<T>,
    state: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, T) -> R + Sync,
) -> Vec<R> {
    if items.len() < 32 {
        let mut state = state();
        return items.into_iter().map(|item| f(&mut state, item)).collect();
    }
    par_map_large(items, state, f)
}

/// [`par_map`] of items that are worth a thread however few they are.
fn par_map_all<T: Send, R: Send>(items: Vec<T>, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    par_map_large(items, || (), |(), item| f(item))
}

fn par_map_large<T: Send, S, R: Send>(
    mut items: Vec<T>,
    state: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, T) -> R + Sync,
) -> Vec<R> {
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8);
    if workers < 2 || items.len() < 2 {
        let mut state = state();
        return items.into_iter().map(|item| f(&mut state, item)).collect();
    }
    let size = items.len().div_ceil(workers);
    // Cut from the end, so each cut moves only its own part.
    let mut parts = Vec::with_capacity(workers);
    while items.len() > size {
        parts.push(items.split_off(items.len() - size));
    }
    parts.push(items);
    parts.reverse();
    let (state, f) = (&state, &f);
    std::thread::scope(|scope| {
        let running: Vec<_> = parts
            .into_iter()
            .map(|part| {
                scope.spawn(move || {
                    let mut state = state();
                    part.into_iter()
                        .map(|item| f(&mut state, item))
                        .collect::<Vec<R>>()
                })
            })
            .collect();
        running
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// The lists of [`ProjectData`] stored one row per element. `$m` is called
/// with every field name.
macro_rules! for_each_section {
    ($m:ident) => {
        $m!(issues);
        $m!(audit_log);
        $m!(websockets);
        $m!(logger);
        $m!(organizer);
        $m!(crawl_items);
        $m!(target);
        $m!(site_links);
        $m!(intruder_attacks);
        $m!(repeaters);
    };
}

/// The first 16 bytes of the SHA-256 of a row's saved form: its key.
type RowHash = [u8; 16];

fn row_hash(bytes: &[u8]) -> RowHash {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Whether a save to `path` writes the database form.
pub fn is_db_path(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION))
}

/// Whether the file at `path` is a SQLite database.
pub fn is_db_file(path: &Path) -> bool {
    let mut head = [0u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == SQLITE_MAGIC
}

/// The full SHA-256 of a body: its key in the `body` table, written in a
/// history row as base64.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct BodyHash([u8; 32]);

impl BodyHash {
    fn of(bytes: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(bytes).into())
    }
}

impl serde::Serialize for BodyHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.0))
    }
}

impl<'de> serde::Deserialize<'de> for BodyHash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let text = <String as serde::Deserialize>::deserialize(d)?;
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(text)
            .map_err(D::Error::custom)?;
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| D::Error::custom("a body hash is 32 bytes"))
    }
}

/// A history row as format 3 writes it: the item with its messages emptied
/// (so every other field keeps the form the file form gives it) and the
/// hashes that name them.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredRow {
    item: ProjectHistory,
    request: BodyHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response: Option<BodyHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_request: Option<BodyHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_response: Option<BodyHash>,
}

impl StoredRow {
    /// The row of `entry`, whose messages go into the `body` table.
    fn of(entry: &ProjectHistory) -> Self {
        let [request, response, original_request, original_response] =
            parts_of(entry).map(|body| body.map(hash_of));
        let mut item = entry.clone();
        item.request = Body::default();
        item.response = None;
        item.original_request = None;
        item.original_response = None;
        StoredRow {
            item,
            request: request.unwrap_or_else(|| BodyHash::of(&[])),
            response,
            original_request,
            original_response,
        }
    }

    fn hashes(&self) -> [Option<BodyHash>; 4] {
        [
            Some(self.request),
            self.response,
            self.original_request,
            self.original_response,
        ]
    }
}

/// The hash of a message, which one in a project file has already.
fn hash_of(body: &Body) -> BodyHash {
    match body.filed_as() {
        Some((named, _)) => BodyHash(named.hash),
        None => BodyHash::of(body),
    }
}

/// Packs bodies one after the other.
struct Packer {
    deflate: libdeflater::Compressor,
    dictionary: Option<dict::Packer>,
}

fn packer(with: Option<&Arc<dict::Dictionary>>) -> Packer {
    Packer {
        deflate: libdeflater::Compressor::new(libdeflater::CompressionLvl::default()),
        dictionary: dict::Packer::new(with),
    }
}

/// The bytes a body row holds, and how: compressed only when that saves at
/// least a tenth, so images and compressed downloads are not made slower to
/// load for nothing.
fn encode_body<'a>(packer: &mut Packer, bytes: &'a [u8]) -> (i64, Cow<'a, [u8]>) {
    if let Some(dictionary) = packer.dictionary.as_mut()
        && (dict::LEAST..=dict::MOST).contains(&bytes.len())
    {
        // What it does not make shorter, deflate does not either.
        return match dictionary.message(bytes) {
            Some(packed) => (CODEC_DICTIONARY, Cow::Owned(packed)),
            None => (CODEC_STORED, Cow::Borrowed(bytes)),
        };
    }
    if bytes.len() >= MIN_COMPRESS {
        // Room for nine tenths and no more: a body that needs more is
        // stored as it is, and the compressor stops as soon as that shows.
        let mut packed = vec![0; bytes.len() - bytes.len().div_ceil(10)];
        if let Ok(len) = packer.deflate.deflate_compress(bytes, &mut packed) {
            packed.truncate(len);
            packed.shrink_to_fit();
            return (CODEC_DEFLATE, Cow::Owned(packed));
        }
    }
    (CODEC_STORED, Cow::Borrowed(bytes))
}

/// What an error calls the messages of an item, in the order of
/// [`StoredRow::hashes`].
const PARTS: [&str; 4] = [
    "request",
    "response",
    "original request",
    "original response",
];

/// A body that a row of a save names: which message of which item.
struct WantedBody {
    hash: BodyHash,
    at: u32,
    part: u8,
}

/// The messages of an item, in the order of [`StoredRow::hashes`].
fn parts_of(entry: &ProjectHistory) -> [Option<&Body>; 4] {
    [
        Some(&entry.request),
        entry.response.as_ref(),
        entry.original_request.as_ref(),
        entry.original_response.as_ref(),
    ]
}

/// The statements that add a body the file does not hold yet.
struct BodyWriter<'c> {
    has: rusqlite::Statement<'c>,
    put: rusqlite::Statement<'c>,
    /// The file held no body when this save began (a first save): nothing
    /// needs looking up before it is written.
    starts_empty: bool,
    dictionary: Option<Arc<dict::Dictionary>>,
}

impl<'c> BodyWriter<'c> {
    fn new(
        conn: &'c rusqlite::Connection,
        dictionary: Option<Arc<dict::Dictionary>>,
    ) -> Result<Self, rusqlite::Error> {
        Ok(Self {
            dictionary,
            has: conn.prepare("SELECT 1 FROM body WHERE hash = ?1")?,
            put: conn.prepare(
                "INSERT OR IGNORE INTO body(hash, codec, raw_len, data) VALUES (?1, ?2, ?3, ?4)",
            )?,
            starts_empty: !conn.prepare("SELECT 1 FROM body LIMIT 1")?.exists([])?,
        })
    }

    /// Write the rows of the bodies the file does not hold yet, compressed on
    /// all cores, [`BATCH_BYTES`] at a time.
    /// One that is still in another project file is copied as it is there, but
    /// for a short one: that may have been unpacked for this
    /// ([`filed::look_up`]), or be shorter with this file's dictionary.
    fn add_all(
        &mut self,
        path: &Path,
        source: Source<'_>,
        mut wanted: Vec<WantedBody>,
    ) -> Result<(), ProjectError> {
        enum Found {
            Here(Body),
            Packed(Packed),
        }
        let err = db_error(path);
        let this_file = filed::full(path);
        // In key order, so the table grows at its end instead of all over.
        wanted.sort_unstable_by_key(|body| body.hash.0);
        wanted.dedup_by_key(|body| body.hash);
        let mut wanted = wanted.into_iter();
        loop {
            let mut batch: Vec<(BodyHash, Found)> = Vec::new();
            let mut bytes = 0;
            while bytes < BATCH_BYTES
                && let Some(WantedBody { hash, at, part }) = wanted.next()
            {
                // Looked up first: a body already held is not compressed again.
                let held = !self.starts_empty
                    && (self.has.exists(rusqlite::params![hash.0])).map_err(&err)?;
                if held {
                    continue;
                }
                let Some(body) = source.body(at as usize, part) else {
                    continue;
                };
                let Some((_, bodies)) = body.filed_as() else {
                    bytes += body.len();
                    batch.push((hash, Found::Here(body)));
                    continue;
                };
                // One that no file has any more is not in this one either: it
                // is reported when it is asked for.
                let packed = bodies.packed(&hash.0, &this_file);
                let packed = packed.map_err(|e| ProjectError::Unreadable { reason: e.0 })?;
                if let Some(packed) = packed {
                    bytes += packed.data.len();
                    batch.push((hash, Found::Packed(packed)));
                }
            }
            if batch.is_empty() {
                return Ok(());
            }
            let dictionary = self.dictionary.as_ref();
            let state = || (packer(dictionary), Inflater::new());
            let packed = par_map(batch, state, |(packer, inflater), (hash, body)| {
                let body = match body {
                    Found::Packed(packed) => {
                        let again = (packed.codec == CODEC_STORED || dictionary.is_some())
                            && packed.raw_len <= dict::MOST as i64;
                        // A damaged one stays as it is, for who asks for it.
                        match again
                            .then(|| inflater.unpack(packed.codec, packed.raw_len, &packed.data))
                        {
                            Some(Ok(bytes)) => Body::from(bytes.into_owned()),
                            _ => return (hash, packed),
                        }
                    }
                    Found::Here(body) => body,
                };
                let (codec, data) = encode_body(packer, &body);
                let packed = Packed {
                    codec,
                    raw_len: body.len() as i64,
                    data: data.into_owned(),
                };
                (hash, packed)
            });
            for (hash, p) in packed {
                self.put
                    .execute(rusqlite::params![hash.0, p.codec, p.raw_len, p.data])
                    .map_err(&err)?;
            }
        }
    }
}

/// The bodies a stored history row names, without reading the rest of it.
#[derive(serde::Deserialize)]
struct NamedBodies {
    request: BodyHash,
    #[serde(default)]
    response: Option<BodyHash>,
    #[serde(default)]
    original_request: Option<BodyHash>,
    #[serde(default)]
    original_response: Option<BodyHash>,
}

/// The hashes of an item's messages, in the order of [`StoredRow::hashes`].
type Names = [Option<BodyHash>; 4];

/// What a stored history row says, packed or not.
fn from_row<T: serde::de::DeserializeOwned>(row: &[u8]) -> Result<T, serde_json::Error> {
    let row = dict::unpack_row(row).map_err(serde::de::Error::custom)?;
    serde_json::from_slice(&row)
}

fn names_in(row: &[u8]) -> Result<Names, serde_json::Error> {
    let named: NamedBodies = from_row(row)?;
    Ok([
        Some(named.request),
        named.response,
        named.original_request,
        named.original_response,
    ])
}

fn bodies_named(row: &[u8]) -> Result<Vec<BodyHash>, serde_json::Error> {
    Ok(names_in(row)?.into_iter().flatten().collect())
}

/// How many stored rows are looked through at a time for the bodies they
/// name.
const NAMING_ROWS: usize = 16_384;

/// Give `f` the bodies the file's history rows name, some rows at a time,
/// until it says that it has seen enough. The rows are read on all cores,
/// and what they name is not kept: a long history names millions.
fn for_bodies_named(
    conn: &rusqlite::Connection,
    path: &Path,
    mut f: impl FnMut(Vec<BodyHash>) -> Result<ControlFlow<()>, rusqlite::Error>,
) -> Result<(), ProjectError> {
    let err = db_error(path);
    let mut all = conn.prepare("SELECT row FROM history").map_err(&err)?;
    let mut rows = all
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(&err)?;
    loop {
        let batch: Vec<Vec<u8>> = (rows.by_ref().take(NAMING_ROWS))
            .collect::<Result<_, _>>()
            .map_err(&err)?;
        if batch.is_empty() {
            return Ok(());
        }
        let mut named = Vec::with_capacity(batch.len() * 2);
        for row in par_map(batch, || (), |(), row| bodies_named(&row)) {
            named.extend(row.map_err(|source| ProjectError::Parse {
                label: path.display().to_string(),
                source,
            })?);
        }
        if f(named).map_err(&err)?.is_break() {
            return Ok(());
        }
    }
}

/// Remove every body that no history row names.
fn sweep_bodies(
    conn: &rusqlite::Connection,
    path: &Path,
    readers: &[Arc<filed::ProjectFile>],
) -> Result<(), ProjectError> {
    let err = db_error(path);
    conn.execute_batch("CREATE TEMP TABLE live_body(hash BLOB PRIMARY KEY) WITHOUT ROWID;")
        .map_err(&err)?;
    {
        let mut put = conn
            .prepare("INSERT OR IGNORE INTO temp.live_body(hash) VALUES (?1)")
            .map_err(&err)?;
        for_bodies_named(conn, path, |named| {
            for hash in named {
                put.execute(rusqlite::params![hash.0])?;
            }
            Ok(ControlFlow::Continue(()))
        })?;
    }
    if !readers.is_empty() {
        let mut unused = conn
            .prepare("SELECT hash FROM body WHERE hash NOT IN (SELECT hash FROM temp.live_body)")
            .map_err(&err)?;
        let mut found = unused.query([]).map_err(&err)?;
        while let Some(row) = found.next().map_err(&err)? {
            let hash = row.get(0).map_err(&err)?;
            filed::hand_over(readers, conn, &hash).map_err(&err)?;
        }
    }
    conn.execute_batch(
        "DELETE FROM body WHERE hash NOT IN (SELECT hash FROM temp.live_body);
         DROP TABLE temp.live_body;",
    )
    .map_err(&err)
}

/// The first bytes of a message's name, as `history_names` has them.
fn short_name(hash: &[u8; 32]) -> [u8; 4] {
    [hash[0], hash[1], hash[2], hash[3]]
}

/// The short names of the messages that the records `texts` name, one after the
/// other: a tenth of the records or less.
fn short_names(texts: &[u8]) -> Vec<u8> {
    (webprobe_session::history::messages_in(texts).iter())
        .flat_map(|named| short_name(&named.hash))
        .collect()
}

const PUT_NAMES: &str = "INSERT OR REPLACE INTO history_names(key, items, texts, crc, data) VALUES (?1, ?2, ?3, ?4, ?5)";

/// Take out of `dropped` the bodies that items of the index name. `blocks` are
/// all of it, as this save left them. False when a block is missing, damaged or
/// lists another number of items: it then says nothing about what is unused.
///
/// A block is read when its short names have one of `dropped`, or when it has no
/// short names that were made from it: an older build does not write them. They
/// are written then.
fn keep_indexed(
    conn: &rusqlite::Connection,
    blocks: &[IndexBlock],
    dropped: &mut HashSet<BodyHash>,
) -> Result<bool, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    // To be read, with the short names that it has; none are to be written.
    let mut to_read: VecDeque<(IndexBlock, Option<Vec<u8>>)> = VecDeque::new();
    let may_name = |names: &[u8], short: &HashSet<[u8; 4]>| {
        names.as_chunks().0.iter().any(|name| short.contains(name))
    };
    let mut short: HashSet<[u8; 4]> = dropped.iter().map(|hash| short_name(&hash.0)).collect();
    {
        let mut read = conn.prepare(
            "SELECT n.crc, n.data FROM history_names n JOIN history_texts t ON t.key = n.key
             WHERE n.key = ?1 AND n.items = ?2 AND n.texts = t.crc",
        )?;
        for block in blocks {
            let names: Option<(u32, Vec<u8>)> = read
                .query_row(rusqlite::params![block.0, block.1 as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let names = names.and_then(|(sum, names)| (crc(&names) == sum).then_some(names));
            if (names.as_ref()).is_none_or(|names| may_name(names, &short)) {
                to_read.push_back((*block, names));
            }
        }
    }
    let mut read = conn.prepare("SELECT crc, data FROM history_texts WHERE key = ?1")?;
    let mut put_names = conn.prepare(PUT_NAMES)?;
    // A message that many items have is found in the first blocks, and the
    // others are not read for it: so there are few of them at first.
    let mut at_once = 4;
    while !to_read.is_empty() {
        let mut stored: Vec<(IndexBlock, bool, u32, Vec<u8>)> = Vec::with_capacity(at_once);
        while stored.len() < at_once
            && let Some((block, names)) = to_read.pop_front()
        {
            if names.as_ref().is_some_and(|names| !may_name(names, &short)) {
                continue;
            }
            let row = read
                .query_row([block.0], |r| {
                    Ok((block, names.is_none(), r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some(row) = row else { return Ok(false) };
            stored.push(row);
        }
        let looking_for = &*dropped;
        let used = par_map_all(stored, |(block, unnamed, sum, records)| {
            let records = sound_texts(records, sum, block.1)?;
            let named = webprobe_session::history::messages_in(&records).into_iter();
            let used = (named.map(|named| BodyHash(named.hash)))
                .filter(|hash| looking_for.contains(hash))
                .collect::<Vec<_>>();
            Some((used, unnamed.then(|| (block, sum, short_names(&records)))))
        });
        for used in used {
            let Some((used, names)) = used else {
                return Ok(false);
            };
            for hash in used {
                dropped.remove(&hash);
            }
            if let Some((block, texts, names)) = names {
                let row = rusqlite::params![block.0, block.1 as i64, texts, crc(&names), names];
                put_names.execute(row)?;
            }
        }
        short = dropped.iter().map(|hash| short_name(&hash.0)).collect();
        at_once = (at_once * 2).min(INDEX_BLOCKS);
    }
    Ok(true)
}

/// Remove those of the bodies `dropped` that no history item names any more.
/// The items are gone through only when there are any, so a save that adds
/// items or notes does not pay for it. `blocks` are the index of all items when
/// this save has one: it has the names in a tenth of the bytes of the rows.
fn drop_bodies(
    conn: &rusqlite::Connection,
    path: &Path,
    mut dropped: HashSet<BodyHash>,
    blocks: Option<&[IndexBlock]>,
    readers: &[Arc<filed::ProjectFile>],
) -> Result<(), ProjectError> {
    // An empty body has no row.
    dropped.remove(&BodyHash::of(&[]));
    if dropped.is_empty() {
        return Ok(());
    }
    let err = db_error(path);
    let indexed = match blocks {
        Some(blocks) => keep_indexed(conn, blocks, &mut dropped).map_err(&err)?,
        None => false,
    };
    if !indexed {
        let looked = for_bodies_named(conn, path, |named| {
            for hash in named {
                dropped.remove(&hash);
            }
            Ok(if dropped.is_empty() {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        });
        match looked {
            // A damaged row may name any of them. They stay: a body too many is
            // better than a save that fails.
            Err(ProjectError::Parse { .. }) => return Ok(()),
            looked => looked?,
        }
    }
    let mut delete = conn
        .prepare("DELETE FROM body WHERE hash = ?1")
        .map_err(&err)?;
    for hash in dropped {
        filed::hand_over(readers, conn, &hash.0).map_err(&err)?;
        delete.execute(rusqlite::params![hash.0]).map_err(&err)?;
    }
    Ok(())
}

const WRONG_LENGTH: &str = "its length does not match";
/// The room [`Inflater::view`] keeps between messages; more is given back.
const ROOM: usize = 4 << 20;

/// Unpacks bodies one after the other. Setting a decompressor up costs more
/// than the few kilobytes of most messages, so whoever unpacks many keeps one.
struct Inflater {
    inflate: libdeflater::Decompressor,
    dictionary: dict::Unpacker,
    /// What [`Self::view`] unpacks into, message after message.
    room: Vec<u8>,
}

impl Inflater {
    fn new() -> Self {
        Inflater {
            inflate: libdeflater::Decompressor::new(),
            dictionary: dict::Unpacker::default(),
            room: Vec::new(),
        }
    }

    /// The bytes of a body row, checked against the length the row states; the
    /// error says what is wrong with it.
    fn unpack<'a>(
        &mut self,
        codec: i64,
        raw_len: i64,
        data: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, &'static str> {
        let raw_len = usize::try_from(raw_len).map_err(|_| "its length is negative")?;
        match codec {
            CODEC_STORED if data.len() == raw_len => Ok(Cow::Borrowed(data)),
            CODEC_STORED => Err(WRONG_LENGTH),
            CODEC_DEFLATE | CODEC_DICTIONARY => {
                let mut out = Vec::new();
                self.unpack_into(codec, raw_len, data, &mut out)?;
                Ok(Cow::Owned(out))
            }
            _ => Err("it is compressed in a way this build does not know"),
        }
    }

    /// [`Self::unpack`] for a look at many messages, one after the other: the
    /// bytes are there until the next one.
    fn view<'a>(
        &'a mut self,
        codec: i64,
        raw_len: i64,
        data: &'a [u8],
    ) -> Result<&'a [u8], &'static str> {
        match usize::try_from(raw_len) {
            Ok(len) if codec == CODEC_DEFLATE || codec == CODEC_DICTIONARY => {
                let mut room = std::mem::take(&mut self.room);
                let done = self.unpack_into(codec, len, data, &mut room);
                self.room = room;
                done?;
                Ok(&self.room)
            }
            _ => match self.unpack(codec, raw_len, data)? {
                Cow::Borrowed(bytes) => Ok(bytes),
                Cow::Owned(bytes) => {
                    self.room = bytes;
                    Ok(&self.room)
                }
            },
        }
    }

    /// Unpack a compressed body of `raw_len` bytes into `out`, whose old content
    /// is written over.
    fn unpack_into(
        &mut self,
        codec: i64,
        raw_len: usize,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        // The stated length is not trusted with the allocation: deflate makes
        // no more than 1,032 bytes of one, and what is packed with a dictionary
        // is short.
        let most = if codec == CODEC_DICTIONARY {
            dict::MOST
        } else {
            data.len().saturating_mul(1032)
        };
        if raw_len > most {
            return Err(WRONG_LENGTH);
        }
        if out.capacity() > ROOM && raw_len <= ROOM {
            *out = Vec::new();
        }
        if out.len() < raw_len {
            out.try_reserve_exact(raw_len - out.len())
                .map_err(|_| WRONG_LENGTH)?;
            out.resize(raw_len, 0);
        }
        out.truncate(raw_len);
        if codec == CODEC_DICTIONARY {
            return self.dictionary.unpack(data, out);
        }
        match self.inflate.deflate_decompress(data, out) {
            Ok(len) if len == raw_len => Ok(()),
            Ok(_) | Err(libdeflater::DecompressionError::InsufficientSpace) => Err(WRONG_LENGTH),
            Err(libdeflater::DecompressionError::BadData) => Err("it does not decompress"),
        }
    }

    /// [`Self::unpack`], and checked against the hash that is the row's key.
    fn decode(&mut self, packed: Packed, hash: BodyHash) -> Result<Vec<u8>, &'static str> {
        let bytes = self.unpack_all(packed)?;
        if BodyHash::of(&bytes) != hash {
            return Err("its content does not match its hash");
        }
        Ok(bytes)
    }

    fn unpack_all(&mut self, packed: Packed) -> Result<Vec<u8>, &'static str> {
        let Packed {
            codec,
            raw_len,
            data,
        } = packed;
        if codec == CODEC_STORED && usize::try_from(raw_len) == Ok(data.len()) {
            return Ok(data);
        }
        self.unpack(codec, raw_len, &data).map(Cow::into_owned)
    }
}

/// The history items of rows since format 3, with their messages. Each body is
/// read once, and rows that name the same hash share one [`Body`]. The
/// bodies are decompressed and checked on all cores, [`BATCH_BYTES`] at a
/// time.
///
/// A message that is missing or damaged is an error; with `lost`, it is empty
/// and what the file has of it goes there.
fn items_with_bodies(
    conn: &rusqlite::Connection,
    path: &Path,
    rows: Vec<StoredRow>,
    lost: Option<&mut Vec<Kept>>,
) -> Result<Vec<ProjectHistory>, ProjectError> {
    let err = db_error(path);
    let empty = BodyHash::of(&[]);
    // Each body with the first message that names it, which an error names.
    let mut wanted: HashMap<BodyHash, (u64, &'static str)> = HashMap::new();
    for row in &rows {
        for (hash, part) in row.hashes().into_iter().zip(PARTS) {
            if let Some(hash) = hash
                && hash != empty
            {
                wanted.entry(hash).or_insert((row.item.id, part));
            }
        }
    }
    let mut loaded: HashMap<BodyHash, Body> = HashMap::with_capacity(wanted.len());
    let mut damaged: HashMap<BodyHash, &'static str> = HashMap::new();
    let mut decode = |batch: Vec<(BodyHash, Packed)>| -> Result<(), ProjectError> {
        let decoded = par_map(batch, Inflater::new, |inflater, (hash, packed)| {
            let body = inflater
                .decode(packed, hash)
                .map(|bytes| webprobe_support::body::spill(&bytes.into()));
            (hash, body)
        });
        for (hash, body) in decoded {
            match body {
                Ok(body) => {
                    loaded.insert(hash, body);
                }
                Err(reason) if lost.is_some() => {
                    damaged.insert(hash, reason);
                }
                Err(reason) => {
                    let (item, part) = wanted[&hash];
                    return Err(ProjectError::DamagedBody {
                        path: path.to_path_buf(),
                        item,
                        part,
                        reason,
                    });
                }
            }
        }
        Ok(())
    };
    // The table is read once from end to end, which is far cheaper than a
    // lookup for each body; a row that no item names is passed over.
    let mut all = conn
        .prepare("SELECT hash, codec, raw_len, data FROM body")
        .map_err(&err)?;
    let mut found = all.query([]).map_err(&err)?;
    let mut batch = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = found.next().map_err(&err)? {
        let Ok(hash) = row.get::<_, [u8; 32]>(0).map(BodyHash) else {
            continue;
        };
        if !wanted.contains_key(&hash) {
            continue;
        }
        let codec: i64 = row.get(1).map_err(&err)?;
        let raw_len: i64 = row.get(2).map_err(&err)?;
        let data: Vec<u8> = row.get(3).map_err(&err)?;
        // What the batch holds once decoded, as far as the row is honest.
        bytes = bytes.saturating_add(data.len().max(usize::try_from(raw_len).unwrap_or(0)));
        let packed = Packed {
            codec,
            raw_len,
            data,
        };
        batch.push((hash, packed));
        if bytes >= BATCH_BYTES {
            decode(std::mem::take(&mut batch))?;
            bytes = 0;
        }
    }
    decode(batch)?;
    // The messages that are not there, with the items that have them.
    let mut missing: HashMap<BodyHash, (u64, Vec<String>)> = HashMap::new();
    // In the order of the rows, so the first message without its body is
    // the one named.
    for row in &rows {
        for (hash, part) in row.hashes().into_iter().zip(PARTS) {
            if let Some(hash) = hash
                && hash != empty
                && !loaded.contains_key(&hash)
            {
                if lost.is_some() {
                    let (_, uses) = (missing.entry(hash)).or_insert((row.item.id, Vec::new()));
                    uses.push(format!("{part} of item {}", row.item.id));
                    continue;
                }
                return Err(ProjectError::MissingBody {
                    path: path.to_path_buf(),
                    item: row.item.id,
                    part,
                });
            }
        }
    }
    if let Some(lost) = lost {
        for (hash, (item, uses)) in missing {
            let reason = damaged.get(&hash).copied();
            let reason = reason.unwrap_or("the file does not have it");
            let reason = format!("{reason} ({})", uses.join(", "));
            let found = filed::look_up(conn, &hash.0).map_err(&err)?;
            lost.push(Kept::message(&hash.0, Some(item), found, reason));
        }
    }
    let body = |hash: BodyHash| loaded.get(&hash).cloned().unwrap_or_default();
    Ok(rows
        .into_iter()
        .map(|row| {
            let mut item = row.item;
            item.request = body(row.request);
            item.response = row.response.map(body);
            item.original_request = row.original_request.map(body);
            item.original_response = row.original_response.map(body);
            item
        })
        .collect())
}

/// What this process last wrote to a database, or read from it: the file's
/// generation then, and 16 bytes for each history row. It is held as long as
/// the process runs, so what a row's bodies are is not in it (DL-6: that was
/// 136 bytes more a row); a save that needs to know asks the file.
#[derive(Clone)]
struct Written {
    generation: String,
    /// Each history row's [`signature`], in `order`. None when the history
    /// was keyed by position (duplicate ids): such a history is rewritten
    /// whole.
    rows: Option<Vec<u64>>,
    /// The history row keys, in order.
    order: Vec<i64>,
    /// The blocks of the file's index, in order; none when it has no index
    /// that fits the rows.
    blocks: Vec<IndexBlock>,
    /// Each section's row hashes, in order.
    sections: HashMap<&'static str, Vec<RowHash>>,
    /// The file is of format 3 or 4.
    older_layout: bool,
}

/// Whether the project at `path`, which this process opened or saved, is in a
/// layout before this build's: it is kept as it is, and Save as writes the
/// newer one. The file is not read for it.
pub fn has_older_layout(path: &Path) -> bool {
    written().lock().get(path).is_some_and(|w| w.older_layout)
}

/// A block of the stored index: its key, and how many items it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexBlock(i64, usize);

/// The stored index as `meta` names it: the save it was written by and its
/// blocks, in the order of the items.
#[derive(serde::Serialize, serde::Deserialize)]
struct IndexList {
    generation: String,
    blocks: Vec<IndexBlock>,
    /// The form of the index ([`RECORDS`]). One of another form, from an
    /// earlier build, is not used and made anew.
    #[serde(default)]
    records: u8,
}

/// The form of the index this build writes. `history_index` has the lines of
/// each block, deflated, one block after the other in the file: they are all
/// that is read before the table is shown. `history_texts` has what
/// [`webprobe_session::history::encode_records`] makes of each block, and
/// `history_names` the first bytes of each message name in it, with the
/// checksum of the records they are from.
const RECORDS: u8 = 3;

fn pack_lines(lines: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let level = flate2::Compression::new(4);
    let mut out = flate2::write::DeflateEncoder::new(Vec::new(), level);
    // Writing to memory does not fail.
    let _ = out.write_all(lines);
    out.finish().unwrap_or_default()
}

/// What [`pack_lines`] was given; `None` for other bytes.
fn unpack_lines(packed: &[u8]) -> Option<Vec<u8>> {
    // A thousand lines are a hundred kilobytes; this is for a damaged one.
    const MOST: u64 = 1 << 30;
    let mut out = Vec::with_capacity(packed.len() * 4);
    let read = flate2::read::DeflateDecoder::new(packed);
    read.take(MOST).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The records of a block as the file has them: a zstd frame, or as they are
/// in a file that an older build is to read. They begin with their version, a
/// frame with another byte. No dictionary: a block is long enough without one.
fn pack_texts(records: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(zstd_safe::compress_bound(records.len()));
    zstd_safe::compress(&mut out, records, 1).ok()?;
    out.shrink_to_fit();
    Some(out)
}

/// The records of `rows` items from what the file has; `None` when they are
/// damaged. `sum` is the checksum of the records before they were packed.
fn sound_texts(stored: Vec<u8>, sum: u32, rows: usize) -> Option<Vec<u8>> {
    // A thousand items are some hundred kilobytes, and their notes.
    const MOST: u64 = 1 << 30;
    let records = if stored.starts_with(&zstd_safe::MAGICNUMBER.to_le_bytes()) {
        let len = zstd_safe::get_frame_content_size(&stored).ok()??;
        let len = usize::try_from(len).ok().filter(|_| len <= MOST)?;
        let mut out = Vec::with_capacity(len);
        zstd_safe::decompress(&mut out, &stored).ok()?;
        out
    } else {
        stored
    };
    (crc(&records) == sum && webprobe_session::history::are_records(&records, rows))
        .then_some(records)
}

/// How many blocks are put together at a time, all cores working on them.
const INDEX_BLOCKS: usize = 64;

/// The names of the messages of item `at`, whose row is in the file by now:
/// from `written`, which has those of the rows this save wrote, in order; or
/// from the item, or its row, for one it did not. A message that is there and
/// is not named is empty.
fn names_of(
    stored_row: &mut rusqlite::Statement<'_>,
    history: Source<'_>,
    at: usize,
    key: i64,
    written: Option<&[WantedBody]>,
) -> Result<Names, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    if let Some(written) = written {
        let from = written.partition_point(|body| (body.at as usize) < at);
        let mut names = [None; 4];
        for body in written[from..].iter().take_while(|b| b.at as usize == at) {
            if let Some(name) = names.get_mut(usize::from(body.part)) {
                *name = Some(body.hash);
            }
        }
        return Ok(names);
    }
    if let Some(names) = history.names(at) {
        return Ok(names);
    }
    let row: Option<Vec<u8>> = stored_row.query_row([key], |r| r.get(0)).optional()?;
    // A damaged row was not written by this save: the messages say it.
    let hashed = || [0, 1, 2, 3].map(|part| history.body(at, part).as_ref().map(hash_of));
    Ok(row
        .and_then(|row| names_in(&row).ok())
        .unwrap_or_else(hashed))
}

/// What a file has when its index is written.
#[derive(Default)]
struct OldIndex<'a> {
    order: &'a [i64],
    blocks: &'a [IndexBlock],
    /// An older build is to read the file.
    older_layout: bool,
}

/// Write the index of `history`: the blocks whose items changed, came or
/// went, and nothing else. `old` is what this process knows the file to have;
/// `written` are the messages of the changed items.
/// Returns the blocks there are now.
fn write_index(
    tx: &rusqlite::Transaction<'_>,
    path: &Path,
    history: Source<'_>,
    keys: &[i64],
    changed: &[bool],
    written: &[WantedBody],
    old: OldIndex<'_>,
) -> Result<Vec<IndexBlock>, ProjectError> {
    let err = db_error(path);
    let OldIndex {
        order: old_order,
        blocks: old_blocks,
        older_layout,
    } = old;
    if old_blocks.is_empty() {
        tx.execute_batch(
            "DELETE FROM history_index; DELETE FROM history_texts; DELETE FROM history_names;",
        )
        .map_err(&err)?;
    }
    // The blocks there are, by the key of their first item.
    let mut at = 0;
    let mut starts: HashMap<i64, (IndexBlock, &[i64])> = HashMap::with_capacity(old_blocks.len());
    for block in old_blocks {
        if let Some(items) = old_order.get(at..at + block.1)
            && let Some(first) = items.first()
        {
            starts.insert(*first, (*block, items));
        }
        at += block.1;
    }
    let last_old = old_blocks.last().copied();
    // The block that lists the items from `at` on as they are.
    let kept = |at: usize| -> Option<IndexBlock> {
        let (block, items) = starts.get(keys.get(at)?)?;
        let end = at + items.len();
        // The last one is filled up before another is begun.
        let to_fill = Some(*block) == last_old && block.1 < index::ROWS && end < keys.len();
        let same = keys[at..].starts_with(items) && !changed[at..end].contains(&true);
        (same && !to_fill).then_some(*block)
    };
    let mut next_key = old_blocks.iter().map(|b| b.0).max().unwrap_or(0) + 1;
    let mut blocks = Vec::new();
    let mut to_write: Vec<(i64, Range<usize>)> = Vec::new();
    let mut at = 0;
    while at < keys.len() {
        if let Some(block) = kept(at) {
            blocks.push(block);
            at += block.1;
            continue;
        }
        let limit = (at + index::ROWS).min(keys.len());
        let end = (at + 1..limit)
            .find(|at| kept(*at).is_some())
            .unwrap_or(limit);
        blocks.push(IndexBlock(next_key, end - at));
        to_write.push((next_key, at..end));
        next_key += 1;
        at = end;
    }
    let live: HashSet<i64> = blocks.iter().map(|b| b.0).collect();
    for table in ["history_index", "history_texts", "history_names"] {
        let mut delete = tx
            .prepare(&format!("DELETE FROM {table} WHERE key = ?1"))
            .map_err(&err)?;
        for block in old_blocks.iter().filter(|b| !live.contains(&b.0)) {
            delete.execute([block.0]).map_err(&err)?;
        }
    }
    let insert = |table: &str| {
        tx.prepare(&format!(
            "INSERT INTO {table}(key, crc, data) VALUES (?1, ?2, ?3)"
        ))
        .map_err(&err)
    };
    let (mut put_lines, mut put_texts) = (insert("history_index")?, insert("history_texts")?);
    let mut put_names = tx.prepare(PUT_NAMES).map_err(&err)?;
    let mut stored_row = tx
        .prepare("SELECT row FROM history WHERE key = ?1")
        .map_err(&err)?;
    let empty = BodyHash::of(&[]);
    // Written after the records, so that they are next to each other in the
    // file: about 25 bytes an item meanwhile.
    let mut all_lines: Vec<(i64, Vec<u8>)> = Vec::with_capacity(to_write.len());
    for some in to_write.chunks(INDEX_BLOCKS) {
        let mut blocks = Vec::with_capacity(some.len());
        for (key, range) in some {
            let names: Vec<Names> = range
                .clone()
                .map(|at| {
                    let written = changed[at].then_some(written);
                    names_of(&mut stored_row, history, at, keys[at], written)
                })
                .collect::<Result<_, _>>()
                .map_err(&err)?;
            blocks.push((*key, range.clone(), names));
        }
        let made = par_map(
            blocks,
            || (),
            |(), (key, range, names)| {
                let count = range.len();
                let items = history.items(range);
                let entries: Vec<HistEntry> = items.iter().map(|item| item.to_entry()).collect();
                let stored = items.iter().zip(names).map(|(item, names)| {
                    let mut names = names.into_iter();
                    parts_of(item).map(|body| match (body, names.next().flatten()) {
                        (None, _) => Stored::Absent,
                        (Some(_), Some(hash)) if hash != empty => Stored::As(hash.0),
                        _ => Stored::Empty,
                    })
                });
                let records = webprobe_session::history::encode_records(entries.iter().zip(stored));
                let mut chunk = Chunk::new(Default::default());
                for (item, e) in items.iter().zip(&entries) {
                    match &item.derived {
                        Some(known) => {
                            let types = Types::known(known.mime, known.content_type.clone());
                            chunk.push_with(e, &types);
                        }
                        None => chunk.push(e),
                    }
                }
                let short = short_names(&records);
                let sum = crc(&records);
                let packed = (!older_layout).then(|| pack_texts(&records)).flatten();
                let texts = packed.unwrap_or(records);
                (key, count, pack_lines(&chunk.encode()), (sum, texts), short)
            },
        );
        for (key, count, lines, (sum, texts), short) in made {
            all_lines.push((key, lines));
            put_texts
                .execute(rusqlite::params![key, sum, texts])
                .map_err(&err)?;
            let row = rusqlite::params![key, count as i64, sum, crc(&short), short];
            put_names.execute(row).map_err(&err)?;
        }
    }
    for (key, lines) in all_lines {
        put_lines
            .execute(rusqlite::params![key, crc(&lines), lines])
            .map_err(&err)?;
    }
    Ok(blocks)
}

fn crc(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// The blocks of the index in the file, when it was written by the save the
/// file is from.
fn index_blocks(meta: impl Fn(&str) -> Option<Vec<u8>>) -> Option<Vec<IndexBlock>> {
    let list: IndexList = serde_json::from_slice(&meta("history_index")?).ok()?;
    let current = Some(list.generation.as_bytes()) == meta("generation").as_deref();
    (current && list.records == RECORDS).then_some(list.blocks)
}

/// The index of the project at `path`, in the order of its items. `None`
/// when it has none that belongs to its last save, or a damaged one: the
/// items are then to be read themselves.
pub fn read_index(path: &Path) -> Result<Option<Vec<Chunk>>, ProjectError> {
    let err = db_error(path);
    roll_back(path)?;
    let conn = open_to_read(path)?;
    // One state of the file for all that follows.
    let tx = conn.unchecked_transaction().map_err(&err)?;
    let listed = listed_in(&tx).map_err(&err)?;
    Ok(listed.map(|(chunks, _)| chunks))
}

/// The index of a file: each block's lines, and the blocks.
type Listed = (Vec<Chunk>, Vec<IndexBlock>);

/// [`read_index`] on a connection that sees one state of the file. The order of
/// the items is not looked at: it was written by the save the index belongs to.
fn listed_in(conn: &rusqlite::Connection) -> Result<Option<Listed>, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    let meta = |key: &str| meta_value(conn, key).ok().flatten();
    let format = meta("format");
    let known_form = [FORMAT, FORMAT_4, FORMAT_3].map(|f| Some(f.as_bytes()));
    let known_form = known_form.contains(&format.as_deref());
    let Some(blocks) = index_blocks(meta).filter(|_| known_form) else {
        return Ok(None);
    };
    let strings = Arc::new(Strings::default());
    let mut read = conn.prepare("SELECT crc, data FROM history_index WHERE key = ?1")?;
    let mut chunks = Vec::with_capacity(blocks.len());
    for some in blocks.chunks(INDEX_BLOCKS) {
        let mut stored: Vec<(usize, u32, Vec<u8>)> = Vec::with_capacity(some.len());
        for block in some {
            let row = read
                .query_row([block.0], |r| Ok((block.1, r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some(row) = row else { return Ok(None) };
            stored.push(row);
        }
        let read = par_map_all(stored, |(rows, sum, data)| {
            let lines = (crc(&data) == sum).then(|| unpack_lines(&data))??;
            let chunk = Chunk::decode(&strings, &lines)?;
            (chunk.len() == rows).then_some(chunk)
        });
        for chunk in read {
            let Some(chunk) = chunk else { return Ok(None) };
            chunks.push(chunk);
        }
    }
    Ok(Some((chunks, blocks)))
}

/// How often each thread read a project file.
#[cfg(debug_assertions)]
static READS: Mutex<Vec<(std::thread::ThreadId, u64)>> = Mutex::new(Vec::new());

/// How often this thread read a project file, counted in debug builds only:
/// the frame guard shows that the UI thread never does (DL-6).
#[cfg(debug_assertions)]
pub fn reads_here() -> u64 {
    let here = std::thread::current().id();
    let reads = READS.lock();
    let mine = reads.iter().find(|(thread, _)| *thread == here);
    mine.map_or(0, |(_, n)| *n)
}

fn count_read() {
    #[cfg(debug_assertions)]
    {
        let here = std::thread::current().id();
        let mut reads = READS.lock();
        match reads.iter_mut().find(|(thread, _)| *thread == here) {
            Some((_, n)) => *n += 1,
            None => reads.push((here, 1)),
        }
    }
}

/// A connection that only reads the project at `path`.
fn open_to_read(path: &Path) -> Result<rusqlite::Connection, ProjectError> {
    count_read();
    let err = db_error(path);
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(&err)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(&err)?;
    // A file that cannot be read says so to who reads what they came for.
    let _ = dict::load(&conn);
    Ok(conn)
}

/// The value of `key` in the `meta` table; None when it has none, or when
/// the file has no such table and so is no project.
fn meta_value(conn: &rusqlite::Connection, key: &str) -> Result<Option<Vec<u8>>, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    if !conn.table_exists(None, "meta")? {
        return Ok(None);
    }
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
}

/// Write one section: the rows the file does not hold yet, the order when
/// it changed, and nothing else. `known` is what this process last left in
/// the file for the section, when nobody has written the file since.
fn save_section<T: serde::Serialize>(
    tx: &rusqlite::Transaction<'_>,
    path: &Path,
    name: &'static str,
    items: &[T],
    known: Option<&Vec<RowHash>>,
) -> Result<Vec<RowHash>, ProjectError> {
    let err = db_error(path);
    let mut held: std::collections::HashSet<RowHash> = match known {
        Some(order) => order.iter().copied().collect(),
        None => {
            let mut q = tx
                .prepare("SELECT hash FROM section_rows WHERE section = ?1")
                .map_err(&err)?;
            let mut held = std::collections::HashSet::new();
            let mut found = q.query([name]).map_err(&err)?;
            while let Some(row) = found.next().map_err(&err)? {
                held.insert(row.get::<_, RowHash>(0).map_err(&err)?);
            }
            held
        }
    };
    let before = held.len();
    let mut order: Vec<RowHash> = Vec::with_capacity(items.len());
    {
        let mut put = tx
            .prepare("INSERT OR IGNORE INTO section_rows(section, hash, row) VALUES (?1, ?2, ?3)")
            .map_err(&err)?;
        for item in items {
            let row =
                serde_json::to_vec(item).map_err(|source| ProjectError::Serialize { source })?;
            let hash = row_hash(&row);
            if held.insert(hash) {
                put.execute(rusqlite::params![name, hash, row])
                    .map_err(&err)?;
            }
            order.push(hash);
        }
    }
    let added = held.len() - before;
    // The order: appended to when the old one is a prefix of the new one
    // (the usual case: rows are added at the end), else rewritten.
    let from = match known {
        Some(old) if order.len() >= old.len() && order[..old.len()] == old[..] => old.len(),
        _ => {
            tx.execute("DELETE FROM section_order WHERE section = ?1", [name])
                .map_err(&err)?;
            0
        }
    };
    if from < order.len() {
        let mut put = tx
            .prepare("INSERT INTO section_order(section, seq, hash) VALUES (?1, ?2, ?3)")
            .map_err(&err)?;
        for (seq, hash) in order.iter().enumerate().skip(from) {
            put.execute(rusqlite::params![name, seq as i64, hash])
                .map_err(&err)?;
        }
    }
    // Rows no element names any more. Nothing can have gone when every row
    // held before is still in the order and only new ones were added.
    let live: std::collections::HashSet<&RowHash> = order.iter().collect();
    if live.len() < before + added {
        tx.execute(
            "DELETE FROM section_rows WHERE section = ?1 AND hash NOT IN
             (SELECT hash FROM section_order WHERE section = ?1)",
            [name],
        )
        .map_err(&err)?;
    }
    Ok(order)
}

/// Read one section, in order, with the hash of each row.
fn load_section<T: serde::de::DeserializeOwned>(
    conn: &rusqlite::Connection,
    path: &Path,
    label: &str,
    name: &str,
) -> Result<(Vec<T>, Vec<RowHash>), ProjectError> {
    let err = db_error(path);
    let mut q = conn
        .prepare(
            "SELECT r.row, o.hash FROM section_order o
             JOIN section_rows r ON r.section = o.section AND r.hash = o.hash
             WHERE o.section = ?1 ORDER BY o.seq",
        )
        .map_err(&err)?;
    let mut found = q.query([name]).map_err(&err)?;
    let (mut out, mut order) = (Vec::new(), Vec::new());
    while let Some(row) = found.next().map_err(&err)? {
        order.push(row.get::<_, RowHash>(1).map_err(&err)?);
        let bytes = row.get_ref(0).map_err(&err)?.as_blob().map_err(|e| {
            err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(e),
            ))
        })?;
        out.push(
            serde_json::from_slice(bytes).map_err(|source| ProjectError::Parse {
                label: label.to_string(),
                source,
            })?,
        );
    }
    Ok((out, order))
}

fn written() -> &'static Mutex<HashMap<PathBuf, Written>> {
    static WRITTEN: OnceLock<Mutex<HashMap<PathBuf, Written>>> = OnceLock::new();
    WRITTEN.get_or_init(|| Mutex::new(HashMap::new()))
}

fn db_error(path: &Path) -> impl Fn(rusqlite::Error) -> ProjectError + '_ {
    move |source| ProjectError::Database {
        path: path.to_path_buf(),
        source,
    }
}

/// A value that changes when the row's saved form would.
fn signature(e: &ProjectHistory) -> u64 {
    if let Some(known) = &e.derived {
        return row_signature(e.id, known.mark);
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (e.id, e.timestamp, &e.method, &e.host, e.port, e.https).hash(&mut h);
    (&e.path, &e.status, &e.note, e.highlight, &e.item_uuid).hash(&mut h);
    (e.edited, &e.ip, e.listener_port, e.source).hash(&mut h);
    e.timing.hash(&mut h);
    e.request.identify(&mut h);
    for body in [&e.response, &e.original_request, &e.original_response] {
        match body {
            Some(b) => {
                1u8.hash(&mut h);
                b.identify(&mut h);
            }
            None => 0u8.hash(&mut h),
        }
    }
    h.finish()
}

/// The [`signature`] of a session's row, for which its messages are not read.
fn row_signature(id: u64, mark: u64) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ("row", id, mark).hash(&mut h);
    h.finish()
}

/// Where a save takes the history items from.
#[derive(Clone, Copy)]
enum Source<'a> {
    Items(&'a [ProjectHistory]),
    Session(&'a Shot),
}

/// How many rows of a save are held at a time.
const WRITTEN_ROWS: usize = 4096;
/// How many items are looked at together on one core.
const SIGNED_ROWS: usize = 4096;

impl<'a> Source<'a> {
    fn of(history: &'a HistoryItems) -> Self {
        match &history.session {
            Some(rows) => Source::Session(rows),
            None => Source::Items(history),
        }
    }

    fn len(self) -> usize {
        match self {
            Source::Items(items) => items.len(),
            Source::Session(rows) => rows.len(),
        }
    }

    /// The items of a range of places. A session's are read from its store.
    fn items(self, range: Range<usize>) -> Vec<Cow<'a, ProjectHistory>> {
        match self {
            Source::Items(items) => items[range].iter().map(Cow::Borrowed).collect(),
            Source::Session(rows) => (rows.rows_in(range).iter())
                .map(|row| Cow::Owned(ProjectHistory::from_row(row)))
                .collect(),
        }
    }

    /// One message of an item, by its place in [`parts_of`].
    fn body(self, at: usize, part: u8) -> Option<Body> {
        match self {
            Source::Items(items) => parts_of(items.get(at)?)
                .get(usize::from(part))
                .copied()
                .flatten()
                .cloned(),
            Source::Session(rows) => {
                let row = rows.at(at)?;
                match part {
                    0 => Some(row.request()),
                    1 => row.response(),
                    2 => row.original_request(),
                    _ => row.original_response(),
                }
            }
        }
    }

    /// The names of an item's messages, when they are in a project file.
    fn names(self, at: usize) -> Option<Names> {
        let name = |body: Option<Body>| match body {
            None => Some(None),
            Some(body) => match body.filed_as() {
                Some((named, _)) => Some(Some(BodyHash(named.hash))),
                // An empty one is in no file.
                None if body.is_empty() => Some(None),
                None => None,
            },
        };
        Some([
            name(self.body(at, 0))?,
            name(self.body(at, 1))?,
            name(self.body(at, 2))?,
            name(self.body(at, 3))?,
        ])
    }

    /// The [`signature`] of each item, worked out on all cores, in no more
    /// memory than they take: they are kept.
    fn signatures(self) -> Vec<u64> {
        let len = self.len();
        let ranges: Vec<_> = (0..len)
            .step_by(SIGNED_ROWS)
            .map(|at| at..(at + SIGNED_ROWS).min(len))
            .collect();
        let signed = par_map(
            ranges,
            || (),
            |(), range| -> Vec<u64> {
                match self {
                    Source::Items(items) => items[range].iter().map(signature).collect(),
                    Source::Session(rows) => (rows.rows_in(range).iter())
                        .map(|row| row_signature(row.id, row.mark()))
                        .collect(),
                }
            },
        );
        let mut all = Vec::with_capacity(len);
        signed.into_iter().for_each(|some| all.extend(some));
        all
    }
}

/// The session took the items of `history` over as `rows`: what is known of
/// the file they were read from is told of the rows from now on, so that the
/// first save after an open finds them in the file.
pub(super) fn adopt(history: &HistoryItems, rows: &Shot) {
    let Some(file) = history.file.as_deref() else {
        return;
    };
    let mut written = written().lock();
    let Some(known) = written.get_mut(file) else {
        return;
    };
    let Some(signatures) = known.rows.as_mut() else {
        return;
    };
    let mut places: HashMap<i64, usize> = HashMap::new();
    let taken = history.iter().zip(rows.rows());
    for (at, (item, row)) in taken.enumerate() {
        let key = item.id.cast_signed();
        // In its place, unless the recovery log took one out before it.
        let place = if known.order.get(at) == Some(&key) {
            Some(at)
        } else {
            if places.is_empty() {
                let keys = known.order.iter().enumerate();
                places = keys.map(|(at, key)| (*key, at)).collect();
            }
            places.get(&key).copied()
        };
        // An item the log changed stays unknown, and is written.
        if let Some(held) = place.and_then(|place| signatures.get_mut(place))
            && *held == signature(item)
        {
            *held = row_signature(row.id, row.mark());
        }
    }
}

/// The places in `old` of the items that `new` does not have, when `new` is the
/// rest of `old` in the same order and then items that were not in it. `None`
/// when an item has another place among the others. Both have an item once.
fn removed(old: &[i64], new: &[i64]) -> Option<Vec<usize>> {
    let mut rest = new.iter().peekable();
    let gone: Vec<usize> = (old.iter().enumerate())
        .filter(|(_, key)| rest.next_if_eq(key).is_none())
        .map(|(at, _)| at)
        .collect();
    let keys: HashSet<i64> = gone.iter().map(|at| old[*at]).collect();
    (!rest.any(|key| keys.contains(key))).then_some(gone)
}

/// `all` without those at the places `gone`, which are in order.
fn without<'a, T>(all: &'a [T], gone: &'a [usize]) -> impl Iterator<Item = &'a T> {
    let mut gone = gone.iter().peekable();
    (all.iter().enumerate())
        .filter(move |(at, _)| gone.next_if_eq(&at).is_none())
        .map(|(_, one)| one)
}

/// Row keys: the item ids when they are unique, else positions.
fn keys(ids: &[u64]) -> Vec<i64> {
    let unique = || {
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        ids.iter().all(|id| seen.insert(*id))
    };
    // Recorded items are in the order of their ids, which a glance shows.
    if ids.is_sorted_by(|a, b| a < b) || unique() {
        ids.iter().map(|id| id.cast_signed()).collect()
    } else {
        (0..ids.len() as i64).collect()
    }
}

/// Where the time of a save went, for the benchmark and the log.
#[derive(Clone, Copy, Debug, Default)]
pub struct SaveTimes {
    /// Working out what changed, and writing the history rows.
    pub rows: Duration,
    pub bodies: Duration,
    pub index: Duration,
    /// Finding and removing bodies that are not used any more.
    pub unused: Duration,
    /// The order, the other lists and the settings.
    pub rest: Duration,
    /// SQLite's commit: it waits until the disk has everything.
    pub commit: Duration,
    /// How long the rollback journal was before the commit: a copy of every
    /// page of the file that the save changes.
    pub journal_bytes: u64,
    /// For a backup, before the rest: copying the project's file, and waiting
    /// until the disk has the copy.
    pub copied: Option<(Duration, Duration)>,
}

static LAST_SAVE: Mutex<Option<SaveTimes>> = Mutex::new(None);

/// The [`SaveTimes`] of the last save to a database that ended.
pub fn last_save() -> Option<SaveTimes> {
    *LAST_SAVE.lock()
}

/// The time since the last call, or since `since` at first.
fn lap(since: &mut Instant) -> Duration {
    let now = Instant::now();
    now - std::mem::replace(since, now)
}

/// The rollback journal SQLite keeps beside the database at `path` while it
/// writes.
fn journal_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push("-journal");
    name.into()
}

/// Have SQLite undo a save that was cut short: the file as it is may hold half
/// of it, and the journal beside it what was there before. A connection that
/// only reads refuses such a file. Nothing happens while the save still runs.
fn roll_back(path: &Path) -> Result<(), ProjectError> {
    // SQLite keeps the journal beside the file itself, not beside a link to it.
    let file = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if std::fs::metadata(journal_of(&file)).map_or(0, |m| m.len()) == 0 {
        return Ok(());
    }
    let err = db_error(path);
    let conn = rusqlite::Connection::open_with_flags(
        &file,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(&err)?;
    conn.busy_timeout(Duration::from_secs(10)).map_err(&err)?;
    first_read(&conn).map_err(|source| match source.sqlite_error_code() {
        // SQLite opened it to read only, as the file or its folder is.
        Some(rusqlite::ErrorCode::ReadOnly | rusqlite::ErrorCode::CannotOpen) => {
            ProjectError::InterruptedSave {
                path: path.to_path_buf(),
                source,
            }
        }
        _ => err(source),
    })
}

/// The first look at a file, which is where SQLite says that it cannot be read.
fn first_read(conn: &rusqlite::Connection) -> Result<(), rusqlite::Error> {
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
}

/// Give the project at `from` the name `to`. The journal of a save that was cut
/// short is needed to read the file, and would be taken for that of the next
/// file called `from`: it is used up first, or goes along.
pub fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    let _ = roll_back(from);
    webprobe_support::files::replace(from, to)?;
    let journal = journal_of(from);
    match webprobe_support::files::replace(&journal, &journal_of(to)) {
        Err(e) if journal.exists() => {
            let _ = webprobe_support::files::replace(to, from);
            Err(e)
        }
        _ => Ok(()),
    }
}

/// Save `data` to the database at `path`. With `new_only`, an existing
/// path is an error.
pub fn save(path: &Path, data: &ProjectData, new_only: bool) -> Result<(), ProjectError> {
    if new_only && path.symlink_metadata().is_ok() {
        return Err(ProjectError::Replace {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        });
    }
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty())
        && !dir.exists()
    {
        let _ = std::fs::create_dir_all(dir);
    }
    // A file that exists but is not a database (a JSON project given a new
    // name, a stray file) is not opened as one.
    let exists = path.exists();
    if exists && std::fs::metadata(path).is_ok_and(|m| m.len() > 0) && !is_db_file(path) {
        return Err(ProjectError::NotADatabase {
            path: path.to_path_buf(),
        });
    }
    let normalized = super::normalized_for_write(data);
    let normalized = normalized.as_ref().unwrap_or(data);
    // The document without its history; the history handles are shared,
    // so this copy is cheap next to the write.
    let mut shell = normalized.clone();
    let history = std::mem::take(&mut shell.history);
    // The lists kept in their own rows leave the document too (moved, not
    // copied: `shell` is already this function's own copy).
    let mut sections = ProjectData::default();
    macro_rules! leave_document {
        ($f:ident) => {
            sections.$f = std::mem::take(&mut shell.$f);
        };
    }
    for_each_section!(leave_document);
    let kept = std::mem::take(&mut shell.kept);
    let mut document = super::header_line(shell.version).into_bytes();
    serde_json::to_writer(&mut document, &shell)
        .map_err(|source| ProjectError::Serialize { source })?;
    drop(shell);

    let err = db_error(path);
    let _saving = filed::Saving::begin();
    // Who reads messages from this very file. What they have not read of its
    // index yet may be gone after this save.
    let readers = filed::readers_of(path);
    readers.iter().try_for_each(|file| file.load())?;
    let rebuilt = readers.iter().filter(|file| file.take_rebuilt()).count() > 0;
    let mut times = SaveTimes::default();
    let mut clock = Instant::now();
    let mut conn = rusqlite::Connection::open(path).map_err(&err)?;
    if !exists {
        // A new project is private from its first save: it holds captured
        // traffic, cookies and findings.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(&err)?;
    if !readers.is_empty() {
        // Once the changed pages do not fit into SQLite's memory it locks
        // readers out until the save ends. With 64 MB only a large one does.
        conn.pragma_update(None, "cache_size", -65_536)
            .map_err(&err)?;
    }
    let tx = conn.transaction().map_err(&err)?;
    let format = meta_value(&tx, "format").map_err(&err)?;
    refuse_newer(path, format.as_deref())?;
    let (format, body_table) = match format.as_deref() {
        Some(format) if format == FORMAT_3.as_bytes() => (FORMAT_3, BODY_TABLE_3),
        Some(format) if format == FORMAT_4.as_bytes() => (FORMAT_4, BODY_TABLE),
        _ => (FORMAT, BODY_TABLE),
    };
    let older_layout = format != FORMAT;
    tx.execute_batch(body_table).map_err(&err)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history(key INTEGER PRIMARY KEY, row BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history_order(seq INTEGER PRIMARY KEY, key INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS section_rows(section TEXT NOT NULL, hash BLOB NOT NULL,
             row BLOB NOT NULL, PRIMARY KEY(section, hash)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS section_order(section TEXT NOT NULL, seq INTEGER NOT NULL,
             hash BLOB NOT NULL, PRIMARY KEY(section, seq)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS history_index(key INTEGER PRIMARY KEY, crc INTEGER NOT NULL,
             data BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history_texts(key INTEGER PRIMARY KEY, crc INTEGER NOT NULL,
             data BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history_names(key INTEGER PRIMARY KEY, items INTEGER NOT NULL,
             texts INTEGER NOT NULL, crc INTEGER NOT NULL, data BLOB NOT NULL);",
    )
    .map_err(&err)?;
    let on_disk: Option<String> = tx
        .query_row("SELECT value FROM meta WHERE key = 'generation'", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .ok()
        .and_then(|v| String::from_utf8(v).ok());
    let ids = history.ids();
    let keys = keys(&ids);
    let by_id = keys.first() == ids.first().map(|id| id.cast_signed()).as_ref();
    drop(ids);
    let source = Source::of(&history);
    let of_session = matches!(source, Source::Session(_));
    // Rows this process wrote and nobody has changed since can be kept.
    let mut previous = written()
        .lock()
        .remove(path)
        .filter(|w| on_disk.as_deref() == Some(w.generation.as_str()));
    // What each row is now, worked out on all cores: on a save that writes
    // little, this is most of the work.
    let signatures = by_id.then(|| source.signatures());
    let blocks: Vec<IndexBlock>;
    let dictionaries = if older_layout {
        dict::Dictionaries::default()
    } else {
        dict::for_save(&tx, keys.len(), |at| {
            let item = source.items(at..at + 1).pop()?;
            let row = serde_json::to_vec(&StoredRow::of(&item)).ok()?;
            let bodies = parts_of(&item).into_iter().flatten().cloned().collect();
            Some((row, bodies))
        })
        .map_err(&err)?
    };
    {
        let known = previous
            .as_mut()
            .and_then(|w| w.rows.take())
            .filter(|_| by_id);
        let fresh = known.is_none();
        if fresh {
            tx.execute("DELETE FROM history", []).map_err(&err)?;
        }
        let old_order = previous.as_ref().map_or(&[][..], |w| &w.order);
        // The usual save adds items at the end or takes some out: the others
        // are in the order they were in, and nothing is looked up for them.
        let removed = previous.as_ref().and_then(|_| removed(old_order, &keys));
        let moved: HashMap<i64, u64> = match &known {
            Some(known) if removed.is_none() => (old_order.iter().copied())
                .zip(known.iter().copied())
                .collect(),
            _ => HashMap::new(),
        };
        let changed: Vec<bool> = match (&signatures, &known) {
            (Some(now), Some(known)) => match &removed {
                Some(removed) => {
                    let mut stayed = without(known, removed);
                    now.iter().map(|now| stayed.next() != Some(now)).collect()
                }
                None => (now.iter().zip(&keys))
                    .map(|(now, key)| moved.get(key) != Some(now))
                    .collect(),
            },
            _ => vec![true; keys.len()],
        };
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO history(key, row) VALUES (?1, ?2)")
            .map_err(&err)?;
        let mut stored_row = tx
            .prepare("SELECT row FROM history WHERE key = ?1")
            .map_err(&err)?;
        let mut bodies = BodyWriter::new(&tx, dictionaries.messages.clone()).map_err(&err)?;
        // What the file's row under a key names: nothing for a new one, or
        // for a damaged one, whose bodies then stay.
        let mut named_before = |key: i64| -> Result<Vec<BodyHash>, ProjectError> {
            use rusqlite::OptionalExtension as _;
            let row: Option<Vec<u8>> = stored_row
                .query_row([key], |r| r.get(0))
                .optional()
                .map_err(&err)?;
            Ok(row
                .and_then(|row| bodies_named(&row).ok())
                .unwrap_or_default())
        };
        // The bodies that a row replaced or deleted by this save named and
        // the row in its place does not.
        let mut dropped: HashSet<BodyHash> = HashSet::new();
        // The rows, some at a time, read and hashed on all cores. The bodies
        // they name follow in the order of their hashes, so for a long
        // history only those are remembered meanwhile.
        let empty = BodyHash::of(&[]);
        let to_write: Vec<usize> = (0..keys.len()).filter(|at| changed[*at]).collect();
        let mut wanted: Vec<WantedBody> = Vec::new();
        for some in to_write.chunks(WRITTEN_ROWS) {
            let made = par_map(
                some.to_vec(),
                || dict::Packer::new(dictionaries.rows.as_ref()),
                |packer, at| {
                    let item = source.items(at..at + 1).pop()?;
                    let stored = StoredRow::of(&item);
                    let row = serde_json::to_vec(&stored).map(|row| {
                        let packed = packer.as_mut().and_then(|packer| packer.row(&row));
                        packed.unwrap_or(row)
                    });
                    Some((at, stored.hashes(), row))
                },
            );
            for (at, hashes, row) in made.into_iter().flatten() {
                let row = row.map_err(|source| ProjectError::Serialize { source })?;
                if !fresh {
                    let gone = named_before(keys[at])?.into_iter();
                    dropped.extend(gone.filter(|hash| !hashes.contains(&Some(*hash))));
                }
                put.execute(rusqlite::params![keys[at], row])
                    .map_err(&err)?;
                for (part, hash) in (0u8..).zip(hashes) {
                    // An empty body needs no row: its hash says all there is.
                    if let Some(hash) = hash.filter(|hash| *hash != empty) {
                        let at = at as u32;
                        wanted.push(WantedBody { hash, at, part });
                    }
                }
            }
        }
        times.rows = lap(&mut clock);
        // Items kept by position have no index: it finds them by their ids.
        // It is made before the bodies are written, while `wanted` is in the
        // order of the items.
        let old_blocks = previous.as_ref().filter(|_| !rebuilt);
        let old_blocks = old_blocks.map_or(&[][..], |w| &w.blocks);
        blocks = if by_id {
            let old = OldIndex {
                order: old_order,
                blocks: old_blocks,
                older_layout,
            };
            write_index(&tx, path, source, &keys, &changed, &wanted, old)?
        } else {
            write_index(
                &tx,
                path,
                Source::Items(&[]),
                &[],
                &[],
                &[],
                OldIndex::default(),
            )?
        };
        times.index = lap(&mut clock);
        bodies.add_all(path, source, wanted)?;
        times.bodies = lap(&mut clock);
        if !fresh {
            let gone: Vec<i64> = if let Some(removed) = &removed {
                removed.iter().map(|at| old_order[*at]).collect()
            } else {
                let kept: HashSet<i64> = keys.iter().copied().collect();
                (moved.into_keys().filter(|key| !kept.contains(key))).collect()
            };
            let mut drop_row = tx
                .prepare("DELETE FROM history WHERE key = ?1")
                .map_err(&err)?;
            for key in gone {
                dropped.extend(named_before(key)?);
                drop_row.execute([key]).map_err(&err)?;
            }
        }
        // Bodies no row names any more. A file this process does not know
        // (every row was just written again) is always swept, unless it had
        // none.
        if !fresh {
            drop_bodies(&tx, path, dropped, by_id.then_some(&blocks[..]), &readers)?;
        } else if !bodies.starts_empty {
            sweep_bodies(&tx, path, &readers)?;
        }
        times.unused = lap(&mut clock);
        // The order is written from the first item on that is not where it
        // was. A save of a long history that adds a few items, or deletes some
        // of the last, then writes a few rows here, not one for every item.
        let from = match (&previous, &removed) {
            (None, _) => 0,
            (_, Some(removed)) => removed.first().copied().unwrap_or(old_order.len()),
            _ => (old_order.iter().zip(&keys))
                .take_while(|(old, new)| old == new)
                .count(),
        };
        if from == 0 {
            tx.execute("DELETE FROM history_order", []).map_err(&err)?;
        } else if from < old_order.len() {
            let rest = "DELETE FROM history_order WHERE seq >= ?1";
            tx.execute(rest, [from as i64]).map_err(&err)?;
        }
        let mut order = tx
            .prepare("INSERT INTO history_order(seq, key) VALUES (?1, ?2)")
            .map_err(&err)?;
        for (seq, key) in keys.iter().enumerate().skip(from) {
            order
                .execute(rusqlite::params![seq as i64, key])
                .map_err(&err)?;
        }
    }
    let mut section_hashes: HashMap<&'static str, Vec<RowHash>> = HashMap::new();
    macro_rules! write_section {
        ($f:ident) => {
            let name = stringify!($f);
            let known = previous.as_ref().and_then(|w| w.sections.get(name));
            let order = save_section(&tx, path, name, &sections.$f, known)?;
            section_hashes.insert(name, order);
        };
    }
    for_each_section!(write_section);
    drop(sections);
    // With the rows that take the place of what could not be read, so it is in
    // the file before and after.
    super::kept::write(&tx, &kept).map_err(&err)?;
    let generation = format!(
        "{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    );
    {
        let mut meta = tx
            .prepare("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)")
            .map_err(&err)?;
        meta.execute(rusqlite::params!["format", format.as_bytes()])
            .map_err(&err)?;
        meta.execute(rusqlite::params!["document", document])
            .map_err(&err)?;
        meta.execute(rusqlite::params!["generation", generation.as_bytes()])
            .map_err(&err)?;
        let list = IndexList {
            generation: generation.clone(),
            blocks: blocks.clone(),
            records: RECORDS,
        };
        if by_id {
            let list =
                serde_json::to_vec(&list).map_err(|source| ProjectError::Serialize { source })?;
            meta.execute(rusqlite::params!["history_index", list])
                .map_err(&err)?;
        } else {
            tx.execute("DELETE FROM meta WHERE key = 'history_index'", [])
                .map_err(&err)?;
        }
    }
    times.rest = lap(&mut clock);
    times.journal_bytes = std::fs::metadata(journal_of(path)).map_or(0, |m| m.len());
    tx.commit().map_err(&err)?;
    times.commit = lap(&mut clock);
    tracing::debug!(target: "webprobe", event_code = "project.save.times", ?times, "Project database saved");
    *LAST_SAVE.lock() = Some(times);
    if of_session {
        filed::saved_to(path);
    }
    written().lock().insert(
        path.to_path_buf(),
        Written {
            generation,
            rows: signatures,
            order: keys,
            blocks,
            sections: section_hashes,
            older_layout,
        },
    );
    Ok(())
}

/// Save `data` to the new file `to`, for a backup of the project at `from`
/// (DL-12): `from` is copied as it is, and what has changed since it was saved
/// is saved to the copy. No message is packed again, and `from` is only read.
/// When it is not as this process knows it, `to` is written from the start.
///
/// So it is without a `from`, for a backup that leaves something out: what is
/// deleted from a copy can still be read in the pages it was in.
pub fn save_over_copy(
    from: Option<&Path>,
    to: &Path,
    data: &ProjectData,
) -> Result<(), ProjectError> {
    // What an earlier one left when it was cut short.
    match webprobe_support::files::remove(to) {
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
            return Err(ProjectError::Replace {
                path: to.to_path_buf(),
                source,
            });
        }
        _ => {}
    }
    let known = from.and_then(|from| Some((from, written().lock().get(from).cloned()?)));
    let mut copied = None;
    if let Some((from, known)) = known {
        match copy(from, to, &known.generation) {
            Ok(Some(times)) => {
                copied = Some(times);
                written().lock().insert(to.to_path_buf(), known);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(target: "webprobe", event_code = "project.copy.failed", %error, "The project could not be copied, its backup is written from the start");
                let _ = webprobe_support::files::remove(to);
            }
        }
    }
    let saved = save(to, data, false);
    if let Some(times) = LAST_SAVE.lock().as_mut().filter(|_| saved.is_ok()) {
        times.copied = copied;
    }
    // The file is given another name now.
    written().lock().remove(to);
    saved
}

/// Copy the database `from` to the new file `to`: one state of it, with SQLite's
/// own means. (Closing any other handle on `from` would take the locks of this
/// process off it.) None, and no copy, when `from` is not of `generation`; else
/// how long the copy took, and the disk after it.
fn copy(
    from: &Path,
    to: &Path,
    generation: &str,
) -> Result<Option<(Duration, Duration)>, Box<dyn std::error::Error>> {
    let mut clock = Instant::now();
    let mut source = open_to_read(from)?;
    // The state that is looked at is the one that is copied.
    let source = source.transaction()?;
    if meta_value(&source, "generation")?.as_deref() != Some(generation.as_bytes()) {
        return Ok(None);
    }
    // Traffic, cookies and findings: private before there is any of it.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    drop(options.open(to)?);
    let mut target = rusqlite::Connection::open(to)?;
    // There is nothing to go back to: a copy that is cut short is thrown away.
    // With a journal, and a wait for the disk each time the cache is full, it
    // took longer than writing the project from the start. It waits once.
    target.pragma_update(None, "journal_mode", "OFF")?;
    target.pragma_update(None, "synchronous", "OFF")?;
    target.pragma_update(None, "cache_size", -65_536)?;
    let copying = rusqlite::backup::Backup::new(&source, &mut target)?;
    match copying.step(-1)? {
        rusqlite::backup::StepResult::Done => {}
        other => return Err(format!("SQLite says {other:?}").into()),
    }
    drop(copying);
    target.close().map_err(|(_, error)| error)?;
    let copied = lap(&mut clock);
    std::fs::OpenOptions::new()
        .write(true)
        .open(to)?
        .sync_all()?;
    Ok(Some((copied, lap(&mut clock))))
}

/// Read the database at `path`, every message of it.
pub fn load(path: &Path) -> Result<ProjectData, ProjectError> {
    read(path, false)
}

/// How far the projects opened last are in: the rows of their history are there
/// when [`open`] returns, and titles, cookies, notes and the names of the
/// messages follow. The blocks of items that are in, and all; `None` when
/// nothing is missing.
pub fn loading() -> Option<(usize, usize)> {
    filed::loading()
}

/// Wait until nothing of the open projects is missing.
pub fn load_rest() -> Result<(), ProjectError> {
    filed::load_all()
}

/// Read the database at `path` for a session: the history from its index,
/// with the messages left in the file until they are asked for. They are
/// checked in the background. A file of an older format is read as [`load`]
/// does, and so is one whose items cannot be listed by their ids. What cannot
/// be read of the history does not keep the project closed: it is left out and
/// kept as it is ([`super::kept`]), and the user is told how much that is.
pub fn open(path: &Path) -> Result<ProjectData, ProjectError> {
    read(path, true)
}

/// The bytes of a value, whatever its type became; none when there is none.
fn raw(value: rusqlite::types::ValueRef<'_>) -> Option<Vec<u8>> {
    use rusqlite::types::ValueRef;
    match value {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(n.to_string().into_bytes()),
        ValueRef::Real(n) => Some(n.to_string().into_bytes()),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => Some(bytes.to_vec()),
    }
}

/// The history row `key`, or what is kept of it when it cannot be read.
fn parse_row<T: serde::de::DeserializeOwned>(
    key: i64,
    bytes: Option<&[u8]>,
) -> Result<T, Box<Kept>> {
    // What is kept is not packed, when that can be undone: it may go into
    // another file.
    let unpacked = bytes.map(dict::unpack_row);
    let (row, read) = match &unpacked {
        Some(Ok(row)) => (
            Some(&**row),
            serde_json::from_slice(row).map_err(|e| e.to_string()),
        ),
        Some(Err(reason)) => (bytes, Err((*reason).into())),
        None => (None, Err("its row is gone".into())),
    };
    read.map_err(|reason| Box::new(Kept::row(key, None, row, reason)))
}

/// The messages no history row names that can be read. They may belong to a
/// row that cannot, and the next save would remove them as unused.
fn unnamed_messages(conn: &rusqlite::Connection) -> Result<Vec<Kept>, rusqlite::Error> {
    let mut named: HashSet<BodyHash> = HashSet::new();
    let mut all = conn.prepare("SELECT row FROM history")?;
    let mut rows = all.query([])?;
    while let Some(row) = rows.next()? {
        let hashes = raw(row.get_ref(0)?).and_then(|row| bodies_named(&row).ok());
        named.extend(hashes.unwrap_or_default());
    }
    let mut kept = Vec::new();
    let mut all = conn.prepare("SELECT hash FROM body")?;
    let mut hashes = all.query([])?;
    while let Some(row) = hashes.next()? {
        let Ok(hash) = row.get(0).map(BodyHash) else {
            continue;
        };
        if !named.contains(&hash) {
            let found = filed::look_up(conn, &hash.0)?;
            let reason = "no history item that can be read has this message: it may belong to one that cannot";
            kept.push(Kept::message(&hash.0, None, found, reason.into()));
        }
    }
    Ok(kept)
}

/// What is said of a project opened without `items` of its items and with
/// `messages` messages empty, because they cannot be read; `None` when that is
/// nothing.
fn left_out(path: &Path, items: usize, messages: usize) -> Option<String> {
    let what = super::kept::counted(items, messages)?;
    Some(format!(
        "{what} of {} cannot be read. The rest of the project is open. What the file has of them stays in it when you save: Project > Project file exports it",
        path.display()
    ))
}

/// What [`open_listed`] gives: the history, its index blocks, and what is kept
/// of the items whose rows cannot be read.
type OpenedListed = (HistoryItems, Vec<IndexBlock>, Vec<Kept>);

/// The history of the file as its index lists it, and its blocks: none when it
/// had no usable index. Last, what is kept of the items that were left out,
/// because their rows cannot be read. `None` when it has to be read item by item.
fn open_listed(
    conn: &rusqlite::Connection,
    path: &Path,
) -> Result<Option<OpenedListed>, ProjectError> {
    // Another WebProbe that opened the file just now may take messages out.
    let Ok(hold) = super::hold::take(path) else {
        return Ok(None);
    };
    let mut start = 0;
    let mut part = |key: i64, rows: usize, records: Option<Body>| {
        let records = records.map(std::sync::OnceLock::from).unwrap_or_default();
        start += rows;
        filed::Part {
            key,
            start: start - rows,
            rows,
            records,
        }
    };
    let mut left_out = Vec::new();
    let (chunks, parts, blocks): (Vec<Chunk>, Vec<_>, _) =
        match listed_in(conn).map_err(db_error(path))? {
            Some((chunks, blocks)) => {
                let parts = blocks.iter().map(|b| part(b.0, b.1, None)).collect();
                (chunks, parts, blocks)
            }
            None => {
                let Some(listed) = unindexed::list(conn).map_err(db_error(path))? else {
                    return Ok(None);
                };
                left_out = listed.left_out;
                let (chunks, parts) = (listed.blocks.into_iter())
                    .map(|(chunk, records)| {
                        let part = part(0, chunk.len(), Some(records));
                        (chunk, part)
                    })
                    .unzip();
                (chunks, parts, Vec::new())
            }
        };
    let (file, closed) = filed::ProjectFile::open(path, parts, hold)?;
    let Some(rows) = Prepared::of_index(chunks, file.clone()) else {
        return Ok(None);
    };
    file.load_newest();
    let history = HistoryItems {
        file: Some(path.into()),
        ..HistoryItems::of_session(rows.shot())
    };
    let ids = history.ids();
    // Listed by their ids, as a save lists them.
    if !keys(&ids)
        .iter()
        .zip(&ids)
        .all(|(key, id)| *key == id.cast_signed())
    {
        return Ok(None);
    }
    filed::load_in_background(&file);
    filed::check_in_background(&file, closed);
    Ok(Some((history, blocks, left_out)))
}

fn read(path: &Path, for_session: bool) -> Result<ProjectData, ProjectError> {
    let err = db_error(path);
    let label = path.display().to_string();
    roll_back(path)?;
    let conn = open_to_read(path)?;
    match first_read(&conn) {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => {
            return Err(ProjectError::NotADatabase {
                path: path.to_path_buf(),
            });
        }
        looked => looked.map_err(&err)?,
    }
    // One state of the file for the index and what follows it.
    let _tx = (for_session.then(|| conn.unchecked_transaction()))
        .transpose()
        .map_err(&err)?;
    let needed = |key: &str| meta_value(&conn, key).map_err(&err);
    let meta = |key: &str| meta_value(&conn, key).ok().flatten();
    let format = needed("format")?;
    refuse_newer(path, format.as_deref())?;
    let is = |one: &str| format.as_deref() == Some(one.as_bytes());
    let older_layout = is(FORMAT_3) || is(FORMAT_4);
    let with_bodies = older_layout || is(FORMAT);
    let with_sections = with_bodies || is(FORMAT_2);
    if !with_sections && !is(FORMAT_1) {
        return Err(ProjectError::NotADatabase {
            path: path.to_path_buf(),
        });
    }
    let document = needed("document")?.ok_or_else(|| ProjectError::NotADatabase {
        path: path.to_path_buf(),
    })?;
    let mut data = super::decode(&document, &label)?;
    data.kept = super::kept::read(&conn).map_err(&err)?;
    // Read first and again at the end: the same both times, nobody saved to
    // the file meanwhile, and what was read is what it holds.
    let generation = meta("generation");
    let listed = if for_session && with_bodies {
        open_listed(&conn, path)?
    } else {
        None
    };
    let mut rows = conn
        .prepare(
            "SELECT h.row, o.seq, o.key FROM history_order o
             LEFT JOIN history h ON h.key = o.key ORDER BY o.seq",
        )
        .map_err(&err)?;
    let mut found = rows.query([]).map_err(&err)?;
    let from_index = listed.is_some();
    let parse = |source| ProjectError::Parse {
        label: label.clone(),
        source,
    };
    // Format 3 rows are small (no messages), so they are all read before
    // their bodies are; older rows hold their messages and go one by one.
    let mut stored: Vec<StoredRow> = Vec::new();
    let mut whole = super::HistoryRead::default();
    let mut order: Vec<i64> = Vec::new();
    // The order's places count up from 0, as a save that adds to it expects.
    let mut in_place = true;
    // A session gets what can be read, and is told about the rest (#1838).
    let mut skipped: Vec<Kept> = Vec::new();
    while !from_index && let Some(row) = found.next().map_err(&err)? {
        in_place &= row.get::<_, i64>(1).map_err(&err)? == order.len() as i64;
        let key = row.get(2).map_err(&err)?;
        let bytes = raw(row.get_ref(0).map_err(&err)?);
        if for_session {
            let read = if with_bodies {
                parse_row(key, bytes.as_deref()).map(|row| stored.push(row))
            } else {
                parse_row(key, bytes.as_deref()).map(|item| whole.push(item))
            };
            match read {
                Ok(()) => order.push(key),
                Err(kept) => skipped.push(*kept),
            }
            continue;
        }
        let Some(bytes) = bytes else { continue };
        order.push(key);
        if with_bodies {
            stored.push(from_row(&bytes).map_err(parse)?);
        } else {
            whole.push(serde_json::from_slice(&bytes).map_err(parse)?);
        }
    }
    let mut blocks = None;
    let mut lost: Vec<Kept> = Vec::new();
    if let Some((history, listed, left_out)) = listed {
        skipped = left_out;
        order = history.ids().iter().map(|id| id.cast_signed()).collect();
        data.history = history;
        blocks = Some(listed);
    } else if with_bodies {
        let lost = for_session.then_some(&mut lost);
        data.history = items_with_bodies(&conn, path, stored, lost)?.into();
    } else {
        data.history = whole.items();
    }
    let mut sections: HashMap<&'static str, Vec<RowHash>> = HashMap::new();
    if with_sections {
        macro_rules! read_section {
            ($f:ident) => {
                let (rows, hashes) = load_section(&conn, path, &label, stringify!($f))?;
                data.$f = rows;
                sections.insert(stringify!($f), hashes);
            };
        }
        for_each_section!(read_section);
    }
    let in_file = || -> Result<i64, ProjectError> {
        conn.query_row("SELECT count(*) FROM history_order", [], |r| r.get(0))
            .map_err(&err)
    };
    // Of an index both are so: a save wrote it with the order.
    let listed_all = from_index
        || in_place && order.len() as i64 == in_file()? && keys(&data.history.ids()) == order;
    // Without an item that is in the file, the next save writes all rows again.
    let known = with_bodies
        && listed_all
        && skipped.is_empty()
        && lost.is_empty()
        && generation.is_some()
        && meta("generation") == generation;
    if known && let Some(generation) = generation.and_then(|g| String::from_utf8(g).ok()) {
        // Held as long as the process runs.
        order.shrink_to_fit();
        let ids = data.history.ids();
        let by_id = (order.iter().zip(&ids)).all(|(key, id)| *key == id.cast_signed());
        written().lock().insert(
            path.to_path_buf(),
            Written {
                generation,
                rows: by_id.then(|| Source::of(&data.history).signatures()),
                // An index that could not be used is made anew by the first
                // save.
                blocks: blocks
                    .or_else(|| index_blocks(meta).filter(|_| !for_session))
                    .filter(|blocks| blocks.iter().map(|b| b.1).sum::<usize>() == order.len())
                    .unwrap_or_default(),
                order,
                sections,
                older_layout,
            },
        );
        data.history.file = Some(path.into());
    }
    if let Some(text) = left_out(path, skipped.len(), lost.len()) {
        written().lock().remove(path);
        if with_bodies && !skipped.is_empty() {
            data.kept.extend(unnamed_messages(&conn).map_err(&err)?);
        }
        data.kept.append(&mut skipped);
        data.kept.append(&mut lost);
        filed::tell(&text);
    }
    Ok(data)
}

/// The formats a test can begin its file in: the tests of what an opened project
/// does run in all that are saved.
#[cfg(test)]
pub(crate) mod formats {
    use super::*;

    /// Makes the file a test is about to save to.
    pub(crate) type Begin = fn(&Path);

    /// None: the save makes one of the newest format.
    pub(crate) fn newest(_: &Path) {}

    /// An empty one of format 3, which stays one.
    pub(crate) fn format_3(path: &Path) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(BODY_TABLE_3).unwrap();
        conn.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            .unwrap();
        let format = rusqlite::params![FORMAT_3.as_bytes()];
        conn.execute("INSERT INTO meta VALUES ('format', ?1)", format)
            .unwrap();
    }

    /// An empty one of format 4, which stays one.
    pub(crate) fn format_4(path: &Path) {
        format_3(path);
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("DROP TABLE body").unwrap();
        conn.execute_batch(BODY_TABLE).unwrap();
        let format = rusqlite::params![FORMAT_4.as_bytes()];
        conn.execute("UPDATE meta SET value = ?1", format).unwrap();
    }

    /// Run each test, a function of [`Begin`], in all.
    macro_rules! in_both_formats {
        ($($name:ident)*) => {$(
            mod $name {
                #[test]
                fn in_the_newest_format() {
                    super::$name($crate::project::db::formats::newest);
                }
                #[test]
                fn in_format_4() {
                    super::$name($crate::project::db::formats::format_4);
                }
                #[test]
                fn in_format_3() {
                    super::$name($crate::project::db::formats::format_3);
                }
            }
        )*};
    }
    pub(crate) use in_both_formats;
}

#[cfg(test)]
mod tests {
    use super::formats::{Begin, in_both_formats};
    use super::*;

    in_both_formats! {
        a_save_writes_only_the_index_blocks_that_changed
        an_index_is_used_only_with_the_save_it_belongs_to
        a_project_opened_from_its_index_has_the_items_and_saves_only_what_changed
        an_item_deleted_and_saved_can_still_be_put_back
        a_session_saved_to_another_file_has_its_messages_in_both
        a_damaged_message_is_reported_when_it_is_read_and_by_the_check
        a_file_without_an_index_opens_with_the_same_rows
        a_row_that_cannot_be_read_does_not_keep_the_project_closed
        a_project_read_whole_opens_without_what_cannot_be_read
        the_records_of_a_long_history_follow_its_rows
        a_missing_or_damaged_body_is_an_error_that_names_the_item
        a_shared_body_is_kept_until_the_last_row_that_names_it_goes
    }

    fn format_of(path: &Path) -> String {
        let conn = rusqlite::Connection::open(path).unwrap();
        String::from_utf8(meta_value(&conn, "format").unwrap().unwrap()).unwrap()
    }

    /// Make `path` and its journal what a process killed while it saved leaves:
    /// a copy of both in the middle of a large write.
    fn cut_short(path: &Path) {
        let (file, journal) = (
            path.with_extension("cut"),
            path.with_extension("cut-journal"),
        );
        let conn = rusqlite::Connection::open(path).unwrap();
        // Next to no memory: what is written goes to the file before the commit.
        conn.pragma_update(None, "cache_size", 1).unwrap();
        conn.execute_batch("BEGIN; UPDATE meta SET value = zeroblob(100000)")
            .unwrap();
        std::fs::copy(path, &file).unwrap();
        std::fs::copy(journal_of(path), &journal).unwrap();
        drop(conn);
        std::fs::rename(&file, path).unwrap();
        std::fs::rename(&journal, journal_of(path)).unwrap();
    }

    /// #1884: the journal is what makes the file readable again.
    #[test]
    fn a_project_whose_save_was_cut_short_opens_as_it_was_before() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        for read in [load, open] {
            save(&path, &data, false).unwrap();
            cut_short(&path);
            let only_reading =
                open_to_read(&path).and_then(|c| first_read(&c).map_err(db_error(&path)));
            assert!(only_reading.is_err(), "the save was not cut short");
            assert_eq!(read(&path).unwrap().history.len(), 5);
            assert!(!journal_of(&path).exists());
        }
        save(&path, &data, false).unwrap();
        cut_short(&path);
        assert!(read_index(&path).unwrap().is_some());
    }

    /// #1866: under its new name too, and nothing of it is left for the next
    /// project of the old name.
    #[test]
    fn a_project_whose_save_was_cut_short_can_be_renamed() {
        let dir = TestDir::new();
        let (path, moved) = (dir.0.join("p.wpdb"), dir.0.join("p.crashed-1.wpdb"));
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        cut_short(&path);
        rename(&path, &moved).unwrap();
        assert!(!path.exists() && !journal_of(&path).exists());
        assert_eq!(load(&moved).unwrap().history.len(), 5);
    }

    #[test]
    fn a_format_3_file_stays_one_until_it_is_saved_under_another_name() {
        let dir = TestDir::new();
        let (path, copy) = (dir.0.join("p.wpdb"), dir.0.join("copy.wpdb"));
        formats::format_3(&path);
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let session = opened(&path);
        assert!(has_older_layout(&path));
        session.update(2, |e| e.note = Some("n".into()));
        session.push(entry(9, "").to_entry());
        save_rows(&path, &session);
        assert_eq!(format_of(&path), FORMAT_3);
        save_rows(&copy, &session);
        assert_eq!(format_of(&copy), FORMAT);
        assert!(!has_older_layout(&copy) && has_older_layout(&path));
        let items = [&path, &copy].map(|file| load(file).unwrap().history);
        assert_eq!(items[0].len(), 6);
        for (a, b) in items[0].iter().zip(&items[1]) {
            assert_eq!(
                (a.id, &a.request, &a.response),
                (b.id, &b.request, &b.response)
            );
            assert_eq!(a.note, b.note);
        }
    }

    #[test]
    fn a_file_of_a_later_format_is_refused_by_name() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: items(2),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let later = NEWEST_FORMAT + 1;
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE meta SET value = ?1 WHERE key = 'format'",
                [format!("{FORMAT_NAME}{later}").into_bytes()],
            )
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let refused = [
            load(&path).err(),
            open(&path).err(),
            save(&path, &data, false).err(),
        ];
        for error in refused {
            let error = error.expect("refused").to_string();
            assert!(
                error.contains(&format!("format {later}"))
                    && error.contains(&format!("up to {NEWEST_FORMAT}")),
                "{error}"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "left as it is");
    }

    fn entry(id: u64, note: &str) -> ProjectHistory {
        ProjectHistory {
            id,
            timestamp: 7,
            method: "GET".into(),
            host: "a.example".into(),
            port: 443,
            https: true,
            path: format!("/p/{id}"),
            status: "200".into(),
            request: format!("GET /p/{id} HTTP/1.1\r\nHost: a.example\r\n\r\n")
                .into_bytes()
                .into(),
            response: Some(vec![0x48, 0x54, 0xff, 0x00, id as u8].into()),
            note: (!note.is_empty()).then(|| note.to_string()),
            highlight: None,
            item_uuid: None,
            edited: false,
            ip: String::new(),
            listener_port: 8080,
            original_request: None,
            original_response: None,
            timing: None,
            source: Default::default(),
            derived: None,
        }
    }

    /// A directory of its own under the system temp directory, removed
    /// when the test ends.
    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "webprobe-project-db-test-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn row_count(path: &Path) -> i64 {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row("SELECT count(*) FROM history", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_database_project_round_trips_and_saves_only_what_changed() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        assert!(is_db_path(&path) && !is_db_path(&dir.0.join("p.wp")));
        let mut data = ProjectData {
            history: (1..=50).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        super::super::save(&path, &data).unwrap();
        assert!(is_db_file(&path));
        let back = super::super::load(&path).unwrap();
        assert_eq!(back.history.len(), 50);
        assert_eq!(back.history[49].path, "/p/50");
        assert_eq!(
            back.history[2].response.as_deref(),
            Some(&[0x48, 0x54, 0xff, 0x00, 3][..])
        );

        // A changed note, a removed item and a new one: three rows touched.
        data.history[4] = entry(5, "seen");
        data.history.remove(9);
        data.history.push(entry(51, ""));
        let before = written()
            .lock()
            .get(&path)
            .and_then(|w| w.rows.as_ref().map(Vec::len));
        assert_eq!(before, Some(50));
        super::super::save(&path, &data).unwrap();
        assert_eq!(row_count(&path), 50);
        let back = super::super::load(&path).unwrap();
        let ids: Vec<u64> = back.history.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 50);
        assert!(!ids.contains(&10) && ids.last() == Some(&51));
        assert_eq!(back.history[4].note.as_deref(), Some("seen"));
        assert_eq!(back.version, super::super::load(&path).unwrap().version);
    }

    #[test]
    fn a_file_changed_by_someone_else_is_rewritten_whole() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        super::super::save(&path, &data).unwrap();
        // Another writer empties the history and leaves its own generation.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "DELETE FROM history; UPDATE meta SET value = x'00' WHERE key = 'generation';",
        )
        .unwrap();
        drop(conn);
        super::super::save(&path, &data).unwrap();
        assert_eq!(super::super::load(&path).unwrap().history.len(), 5);
    }

    /// The project at `from` as a save that was killed leaves it: part of
    /// the save is in the file, and the journal to take it out again is
    /// beside it.
    fn killed_in_a_save(from: &Path, to: &Path) {
        let mut conn = rusqlite::Connection::open(from).unwrap();
        // A small cache writes to the file before the commit.
        conn.pragma_update(None, "cache_size", 1).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute("DELETE FROM history", []).unwrap();
        for key in 0..2000 {
            tx.execute(
                "INSERT INTO history(key, row) VALUES (?1, zeroblob(500))",
                [key],
            )
            .unwrap();
        }
        std::fs::copy(from, to).unwrap();
        std::fs::copy(journal_of(from), journal_of(to)).unwrap();
    }

    /// #1884: it used to be refused as "not a WebProbe project database".
    #[test]
    fn a_project_whose_save_was_killed_opens_as_it_was_before_that_save() {
        let dir = TestDir::new();
        let (path, killed) = (dir.0.join("p.wpdb"), dir.0.join("killed.wpdb"));
        let data = ProjectData {
            history: (1..=300).map(|id| entry(id, "note")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        killed_in_a_save(&path, &killed);
        assert_ne!(
            std::fs::read(&killed).unwrap(),
            std::fs::read(&path).unwrap(),
            "part of the save is in the file"
        );

        // Where the file cannot be written to, the message says what to do.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m| std::fs::set_permissions(&killed, PermissionsExt::from_mode(m)).unwrap();
            mode(0o400);
            // Root may write to it all the same.
            if std::fs::OpenOptions::new()
                .write(true)
                .open(&killed)
                .is_err()
            {
                let refused = load(&killed).err().unwrap().to_string();
                assert!(refused.contains("last save was interrupted"), "{refused}");
            }
            mode(0o600);
        }

        let back = load(&killed).unwrap();
        assert_eq!(back.history.len(), 300);
        assert!(
            back.history
                .iter()
                .all(|h| h.note.as_deref() == Some("note"))
        );
        assert!(!journal_of(&killed).exists(), "the save was taken back");
    }

    /// Another WebProbe saving right now is no interrupted save.
    #[test]
    fn a_project_is_read_beside_the_journal_of_a_save_going_on() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: vec![entry(1, "")].into(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let mut other = rusqlite::Connection::open(&path).unwrap();
        let tx = other.transaction().unwrap();
        tx.execute("DELETE FROM history", []).unwrap();
        assert!(journal_of(&path).exists());
        assert_eq!(load(&path).unwrap().history.len(), 1);
        tx.commit().unwrap();
        assert_eq!(row_count(&path), 0);
    }

    #[test]
    fn save_new_refuses_an_existing_file_and_a_non_database_is_not_overwritten() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData::default();
        super::super::save_new(&path, &data).unwrap();
        assert!(matches!(
            super::super::save_new(&path, &data),
            Err(ProjectError::Replace { .. })
        ));
        let other = dir.0.join("notes.wpdb");
        std::fs::write(&other, b"my notes").unwrap();
        assert!(matches!(
            super::super::save(&other, &data),
            Err(ProjectError::NotADatabase { .. })
        ));
        assert_eq!(std::fs::read(&other).unwrap(), b"my notes");
    }

    #[test]
    fn duplicate_item_ids_are_kept_in_order() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: vec![entry(3, "a"), entry(3, "b"), entry(1, "c")].into(),
            ..Default::default()
        };
        super::super::save(&path, &data).unwrap();
        super::super::save(&path, &data).unwrap();
        let notes: Vec<_> = super::super::load(&path)
            .unwrap()
            .history
            .iter()
            .map(|e| e.note.clone().unwrap())
            .collect();
        assert_eq!(notes, ["a", "b", "c"]);
    }

    fn issue(n: u64) -> super::super::ProjectIssue {
        serde_json::from_value(serde_json::json!({
            "id": n,
            "severity": "High",
            "name": format!("Issue {n}"),
            "host": "a.example",
            "path": "/",
            "detail": "",
        }))
        .expect("an issue with the required fields")
    }

    fn section_rows(path: &Path, section: &str) -> i64 {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM section_rows WHERE section = ?1",
                [section],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// SQLite's count of rows changed by this connection's statements, from a
    /// save: the measure of "writes only what changed".
    fn changes_of(path: &Path, data: &ProjectData) -> i64 {
        let before: i64 = rusqlite::Connection::open(path)
            .unwrap()
            .query_row("SELECT count(*) FROM section_rows", [], |r| r.get(0))
            .unwrap();
        save(path, data, false).unwrap();
        let after: i64 = rusqlite::Connection::open(path)
            .unwrap()
            .query_row("SELECT count(*) FROM section_rows", [], |r| r.get(0))
            .unwrap();
        after - before
    }

    #[test]
    fn sections_round_trip_and_leave_the_document() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            issues: (1..=40).map(issue).collect(),
            crawl_items: vec![entry(5, "crawl")],
            site_links: vec![
                ("a".into(), "b".into()),
                ("a".into(), "b".into()),
                ("c".into(), "d".into()),
            ],
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        assert_eq!(section_rows(&path, "issues"), 40);
        // Two equal elements are one row, named twice by the order.
        assert_eq!(section_rows(&path, "site_links"), 2);
        let document: Vec<u8> = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key = 'document'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&document).contains("Issue 7"),
            "issues are not in the document as well"
        );
        let back = load(&path).unwrap();
        assert_eq!(back.issues.len(), 40);
        assert_eq!(back.issues[6].name, "Issue 7");
        assert_eq!(back.site_links, data.site_links);
        assert_eq!(back.crawl_items.len(), 1);
        assert_eq!(back.crawl_items[0].note.as_deref(), Some("crawl"));
    }

    #[test]
    fn a_save_writes_only_the_section_rows_that_are_new() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            issues: (1..=100).map(issue).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        // Nothing changed: nothing written.
        assert_eq!(changes_of(&path, &data), 0);
        // One appended: one row.
        data.issues.push(issue(101));
        assert_eq!(changes_of(&path, &data), 1);
        // One edited: its new form is added and its old form goes.
        data.issues[10].name = "Renamed".into();
        assert_eq!(changes_of(&path, &data), 0);
        assert_eq!(section_rows(&path, "issues"), 101);
        // The oldest dropped (a capped list): one row goes, the rest stay.
        data.issues.remove(0);
        assert_eq!(changes_of(&path, &data), -1);
        let back = load(&path).unwrap();
        assert_eq!(back.issues.len(), 100);
        assert_eq!(back.issues[0].id, 2);
        assert_eq!(back.issues[9].name, "Renamed");
        // Another process (no memory of the file) saves the same data: the
        // rows are found in the file, not written again.
        written().lock().remove(&path);
        assert_eq!(changes_of(&path, &data), 0);
        assert_eq!(load(&path).unwrap().issues.len(), 100);
    }

    #[test]
    fn a_format_1_database_still_opens_and_is_upgraded_on_save() {
        let dir = TestDir::new();
        let path = dir.0.join("old.wpdb");
        let data = ProjectData {
            issues: vec![issue(1), issue(2)],
            history: vec![entry(1, "")].into(),
            ..Default::default()
        };
        // Format 1 by hand: everything but the history in the document.
        let mut shell = data.clone();
        let history = std::mem::take(&mut shell.history);
        let mut document = super::super::header_line(shell.version).into_bytes();
        serde_json::to_writer(&mut document, &shell).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE history(key INTEGER PRIMARY KEY, row BLOB NOT NULL);
             CREATE TABLE history_order(seq INTEGER PRIMARY KEY, key INTEGER NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta VALUES ('format', ?1)",
            [FORMAT_1.as_bytes()],
        )
        .unwrap();
        conn.execute("INSERT INTO meta VALUES ('document', ?1)", [&document])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('generation', x'00')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO history VALUES (1, ?1)",
            [serde_json::to_vec(&history[0]).unwrap()],
        )
        .unwrap();
        conn.execute("INSERT INTO history_order VALUES (0, 1)", [])
            .unwrap();
        drop(conn);
        let back = load(&path).unwrap();
        assert_eq!(
            back.issues.len(),
            2,
            "format 1 keeps its lists in the document"
        );
        assert_eq!(back.history.len(), 1);
        save(&path, &back, false).unwrap();
        assert_eq!(section_rows(&path, "issues"), 2);
        assert_eq!(load(&path).unwrap().issues.len(), 2);
    }

    fn count(path: &Path, sql: &str) -> i64 {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(sql, [], |r| r.get(0))
            .unwrap()
    }

    fn body_rows(path: &Path) -> i64 {
        count(path, "SELECT count(*) FROM body")
    }

    /// The codec of the body row holding `bytes`, and its stored length.
    fn stored_as(path: &Path, bytes: &[u8]) -> (i64, i64) {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT codec, length(data) FROM body WHERE hash = ?1",
                rusqlite::params![BodyHash::of(bytes).0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    /// A page of repeated words, which deflate shrinks.
    fn page() -> Vec<u8> {
        "<p>the quick brown fox</p>\n".repeat(200).into_bytes()
    }

    #[test]
    fn all_four_bodies_round_trip_whether_text_binary_or_empty() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut full = entry(1, "n");
        full.request = page().into();
        full.response = Some(vec![0u8, 0xff, 0x80, 0x0a].into());
        full.original_request = Some("GET /before HTTP/1.1\r\n\r\n".into());
        full.original_response = Some(Body::default());
        let mut bare = entry(2, "");
        bare.request = Body::default();
        bare.response = None;
        let data = ProjectData {
            history: vec![full.clone(), bare].into(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        // The empty bodies have no rows.
        assert_eq!(body_rows(&path), 3);
        let back = load(&path).unwrap().history;
        assert_eq!(back[0].request, full.request);
        assert_eq!(back[0].response, full.response);
        assert_eq!(back[0].original_request, full.original_request);
        assert_eq!(back[0].original_response, Some(Body::default()));
        assert_eq!(back[0].note.as_deref(), Some("n"));
        assert!(back[1].request.is_empty());
        assert!(back[1].response.is_none());
        assert!(back[1].original_request.is_none() && back[1].original_response.is_none());
    }

    #[test]
    fn two_rows_with_the_same_response_store_and_load_one_body() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: vec![entry(1, ""), entry(2, "")].into(),
            ..Default::default()
        };
        for e in &mut data.history {
            e.response = Some(page().into());
        }
        save(&path, &data, false).unwrap();
        // Two requests and one response.
        assert_eq!(body_rows(&path), 3);
        let back = load(&path).unwrap().history;
        let first = back[0].response.as_ref().unwrap();
        let second = back[1].response.as_ref().unwrap();
        assert_eq!(&first[..], &page()[..]);
        assert_eq!(first.as_ptr(), second.as_ptr(), "one body in memory too");
    }

    /// Earlier builds packed and unpacked with zlib. Both ways round: what they
    /// wrote is read here, and what is written here they can read.
    #[test]
    fn messages_are_packed_as_earlier_builds_do() {
        let words = page();
        let long = page().repeat(400);
        for bytes in [&words, &long] {
            let mut zlib = flate2::Compress::new(flate2::Compression::new(6), false);
            let mut theirs = Vec::with_capacity(bytes.len());
            zlib.compress_vec(bytes, &mut theirs, flate2::FlushCompress::Finish)
                .unwrap();
            let len = bytes.len() as i64;
            let mut inflater = Inflater::new();
            let unpacked = inflater.unpack(CODEC_DEFLATE, len, &theirs).unwrap();
            assert!(unpacked[..] == bytes[..]);
            let viewed = inflater.view(CODEC_DEFLATE, len, &theirs).unwrap();
            assert!(viewed == &bytes[..]);

            let (codec, ours) = encode_body(&mut packer(None), bytes);
            assert_eq!(codec, CODEC_DEFLATE);
            let mut read = Vec::new();
            std::io::Read::read_to_end(
                &mut flate2::read::DeflateDecoder::new(&ours[..]),
                &mut read,
            )
            .unwrap();
            assert!(read == bytes[..]);
        }
    }

    /// One look after the other in the same room: a short message after a long
    /// one has nothing of it, and a damaged one is an error and harms no other.
    #[test]
    fn a_look_at_a_message_leaves_nothing_for_the_next() {
        let (long, short) = (page().repeat(3), page());
        let mut inflater = Inflater::new();
        let pack = |bytes: &[u8]| encode_body(&mut packer(None), bytes).1.into_owned();
        let (long_packed, short_packed) = (pack(&long), pack(&short));
        let mut look = |raw: &[u8], data: &[u8]| {
            (inflater.view(CODEC_DEFLATE, raw.len() as i64, data)).map(|bytes| bytes == raw)
        };
        assert_eq!(look(&long, &long_packed), Ok(true));
        assert_eq!(look(&short, &short_packed), Ok(true));
        assert!(look(&short, &long_packed).is_err());
        assert!(look(&long, &short_packed).is_err());
        assert!(look(&long, &[0xff; 40]).is_err());
        assert_eq!(look(&long, &long_packed), Ok(true));
        assert_eq!(inflater.view(CODEC_STORED, 3, b"abc"), Ok(&b"abc"[..]));
    }

    #[test]
    fn a_body_is_deflated_only_when_that_makes_it_smaller() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let noise: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
        let short = vec![b'a'; MIN_COMPRESS - 1];
        let mut e = entry(1, "");
        e.request = short.clone().into();
        e.response = Some(page().into());
        e.original_response = Some(noise.clone().into());
        let data = ProjectData {
            history: vec![e].into(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let (codec, len) = stored_as(&path, &page());
        assert_eq!(codec, CODEC_DEFLATE);
        assert!(len < page().len() as i64 / 2);
        assert_eq!(stored_as(&path, &noise), (CODEC_STORED, 4096));
        assert_eq!(stored_as(&path, &short).0, CODEC_STORED);
        let back = load(&path).unwrap().history;
        assert_eq!(&back[0].request[..], &short[..]);
        assert_eq!(&back[0].response.as_ref().unwrap()[..], &page()[..]);
        assert_eq!(&back[0].original_response.as_ref().unwrap()[..], &noise[..]);
    }

    /// Record every history and body row that later saves write or delete.
    fn watch_writes(path: &Path) {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE touched(what TEXT NOT NULL);
                 CREATE TRIGGER history_in AFTER INSERT ON history
                     BEGIN INSERT INTO touched VALUES ('history'); END;
                 CREATE TRIGGER history_out AFTER DELETE ON history
                     BEGIN INSERT INTO touched VALUES ('history'); END;
                 CREATE TRIGGER body_in AFTER INSERT ON body
                     BEGIN INSERT INTO touched VALUES ('body'); END;
                 CREATE TRIGGER body_out AFTER DELETE ON body
                     BEGIN INSERT INTO touched VALUES ('body'); END;",
            )
            .unwrap();
    }

    fn touched(path: &Path, what: &str) -> i64 {
        count(
            path,
            &format!("SELECT count(*) FROM touched WHERE what = '{what}'"),
        )
    }

    #[test]
    fn a_save_that_adds_items_appends_to_the_order() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE order_writes(n INTEGER);
                 CREATE TRIGGER order_in AFTER INSERT ON history_order
                     BEGIN INSERT INTO order_writes VALUES (1); END;
                 CREATE TRIGGER order_out AFTER DELETE ON history_order
                     BEGIN INSERT INTO order_writes VALUES (1); END;",
            )
            .unwrap();
        let writes = || count(&path, "SELECT count(*) FROM order_writes");
        // Nothing new: nothing written.
        save(&path, &data, false).unwrap();
        assert_eq!(writes(), 0);
        // Two items at the end: two rows.
        data.history.push(entry(6, ""));
        data.history.push(entry(7, ""));
        save(&path, &data, false).unwrap();
        assert_eq!(writes(), 2);
        // An item gone from the middle: the order is written again.
        data.history.remove(2);
        save(&path, &data, false).unwrap();
        assert!(writes() > 2);
        let ids: Vec<u64> = load(&path).unwrap().history.iter().map(|e| e.id).collect();
        assert_eq!(ids, [1, 2, 4, 5, 6, 7]);
    }

    #[test]
    fn a_save_writes_no_body_the_file_already_holds() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        watch_writes(&path);
        // Nothing changed.
        save(&path, &data, false).unwrap();
        assert_eq!(touched(&path, "history"), 0);
        assert_eq!(touched(&path, "body"), 0);
        // A note: that row, and no body.
        data.history[2].note = Some("seen".into());
        save(&path, &data, false).unwrap();
        assert_eq!(touched(&path, "history"), 1);
        assert_eq!(touched(&path, "body"), 0);
        // A new response: its body is added and the old one goes.
        data.history[2].response = Some(page().into());
        save(&path, &data, false).unwrap();
        assert_eq!(touched(&path, "body"), 2);
        assert_eq!(body_rows(&path), 10);
        assert_eq!(load(&path).unwrap().history.len(), 5);
    }

    #[test]
    fn the_first_save_of_an_opened_project_writes_only_what_changed() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            issues: (1..=3).map(issue).collect(),
            ..Default::default()
        };
        data.history[0].response = Some(page().into());
        save(&path, &data, false).unwrap();
        watch_writes(&path);
        // Another process: it knows the file only from opening it.
        written().lock().remove(&path);
        let mut opened = load(&path).unwrap();
        // The items go through the session's rows, as in the app.
        opened.history = (opened.history.iter())
            .map(|item| ProjectHistory::from_entry(&item.to_entry()))
            .collect();
        save(&path, &opened, false).unwrap();
        assert_eq!(touched(&path, "history"), 0);
        assert_eq!(touched(&path, "body"), 0);
        opened.history[2].note = Some("seen".into());
        opened.history.push(entry(6, ""));
        save(&path, &opened, false).unwrap();
        // The note's row and the new item with its two bodies.
        assert_eq!(touched(&path, "history"), 2);
        assert_eq!(touched(&path, "body"), 2);
        let back = load(&path).unwrap();
        let ids: Vec<u64> = back.history.iter().map(|e| e.id).collect();
        assert_eq!(ids, [1, 2, 3, 4, 5, 6]);
        assert_eq!(back.history[2].note.as_deref(), Some("seen"));
        assert_eq!(back.issues.len(), 3);
    }

    /// The way of the app: the items become a session's rows, which are saved.
    /// The rows have records of their own, and are still the file's.
    #[test]
    fn a_session_saves_only_what_changed_since_its_project_was_opened() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        data.history[0].response = Some(page().into());
        save(&path, &data, false).unwrap();
        watch_writes(&path);
        written().lock().remove(&path);
        let session = webprobe_session::history::ProxyHistory::default();
        session.replace_with(super::super::prepare_history(&load(&path).unwrap()));
        let save_session = || {
            let data = ProjectData {
                history: HistoryItems::of_session(session.shot()),
                ..Default::default()
            };
            save(&path, &data, false).unwrap();
            // The items that were not written were not read either.
            assert!(data.history.items.get().is_none());
            (touched(&path, "history"), touched(&path, "body"))
        };
        assert_eq!(save_session(), (0, 0), "nothing changed");
        assert_eq!(block_keys(&path), [1]);
        session.update(3, |e| e.note = Some("seen".into()));
        assert_eq!(save_session(), (1, 0), "a note");
        session.fill_ip("a.example", "127.0.0.1");
        assert_eq!(save_session(), (6, 0), "the address of every item");
        session.push(entry(6, "").to_entry());
        assert_eq!(save_session(), (7, 2), "a new item and its messages");
        session.retain(|e| e.id != 2);
        assert_eq!(save_session(), (8, 4), "an item gone with its messages");
        assert_eq!(save_session(), (8, 4), "nothing changed");
        let ids = vec![1, 3, 4, 5, 6];
        assert_eq!(indexed(&path), Some(ids));
        let back = load(&path).unwrap().history;
        assert_eq!(back[1].note.as_deref(), Some("seen"));
        assert_eq!(back[1].ip, "127.0.0.1");
        assert_eq!(back[0].response.as_deref(), Some(&page()[..]));
    }

    /// The project at `path` as a session that was just started has it.
    fn opened(path: &Path) -> webprobe_session::history::ProxyHistory {
        written().lock().remove(path);
        let data = open(path).unwrap();
        assert!(data.history.session.is_some(), "opened from its index");
        let session = webprobe_session::history::ProxyHistory::default();
        session.replace_with(super::super::prepare_history(&data));
        session
    }

    fn save_rows(path: &Path, session: &webprobe_session::history::ProxyHistory) {
        let data = ProjectData {
            history: HistoryItems::of_session(session.shot()),
            ..Default::default()
        };
        save(path, &data, false).unwrap();
        assert!(data.history.items.get().is_none(), "no list was made");
    }

    /// Items as a scan leaves them: short messages that are much alike, one long
    /// one, and `mark` in each of those whose number `marked` accepts.
    fn alike(n: u64, mark: &str, marked: impl Fn(u64) -> bool) -> Vec<ProjectHistory> {
        let item = |i: u64| {
            let mut e = entry(i, "");
            let mark = if marked(i) { mark } else { "" };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nServer: demo/1.0\r\nContent-Type: application/json\r\n\r\n{{\"id\":{i},\"name\":\"{mark}\"}}"
            );
            e.response = Some(answer.into_bytes().into());
            if i == 5 {
                e.original_response = Some(page().repeat(40).into());
            }
            e
        };
        (1..=n).map(item).collect()
    }

    fn of(items: Vec<ProjectHistory>) -> ProjectData {
        ProjectData {
            history: items.into(),
            ..Default::default()
        }
    }

    #[track_caller]
    fn assert_same(a: &HistoryItems, b: &HistoryItems) {
        assert_eq!(a.len(), b.len());
        for (a, b) in a.iter().zip(b.iter()) {
            assert_eq!((a.id, &a.path), (b.id, &b.path));
            assert!(parts_of(a) == parts_of(b), "messages of item {}", a.id);
        }
    }

    const WITH_DICTIONARY: &str = "SELECT count(*) FROM body WHERE codec = 2";
    const PACKED_ROWS: &str = "SELECT count(*) FROM history WHERE substr(row, 1, 1) = x'01'";

    fn dictionaries(path: &Path) -> Vec<Vec<u8>> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut all = conn
            .prepare("SELECT data FROM dictionary ORDER BY kind, copy")
            .unwrap();
        let all = all.query_map([], |r| r.get(0)).unwrap();
        all.collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn a_project_that_grows_gets_its_dictionaries_once_and_reads_the_same() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let few = of(alike(500, "", |_| false));
        save(&path, &few, false).unwrap();
        assert!(dictionaries(&path).is_empty());
        assert_eq!(count(&path, PACKED_ROWS), 0);

        let more = of(alike(1_500, "", |_| false));
        save(&path, &more, false).unwrap();
        let made = dictionaries(&path);
        assert_eq!(made.len(), 4, "two copies of each");
        assert_eq!(count(&path, PACKED_ROWS), 1_000, "the new rows");
        assert!(count(&path, WITH_DICTIONARY) >= 1_000);
        let long = page().repeat(40);
        assert!(long.len() > dict::MOST);
        assert_eq!(stored_as(&path, &long).0, CODEC_DEFLATE);
        assert_same(&load(&path).unwrap().history, &more.history);

        let most = of(alike(3_200, "", |_| false));
        save(&path, &most, false).unwrap();
        assert!(dictionaries(&path) == made, "never made anew");
        dict::forget(&path);
        assert_same(&load(&path).unwrap().history, &most.history);
        dict::forget(&path);
        let session = opened(&path);
        assert_same(&HistoryItems::of_session(session.shot()), &most.history);
    }

    /// What is packed with a dictionary is of no use without it.
    #[test]
    fn a_copy_of_a_project_with_dictionaries_needs_nothing_of_it() {
        for begin in [
            formats::newest as Begin,
            formats::format_4,
            formats::format_3,
        ] {
            let dir = TestDir::new();
            let (path, copy) = (dir.0.join("p.wpdb"), dir.0.join("copy.wpdb"));
            let data = of(alike(1_200, "", |_| false));
            save(&path, &data, false).unwrap();
            begin(&copy);
            let session = opened(&path);
            save_rows(&copy, &session);
            drop(session);
            if format_of(&copy) != FORMAT {
                assert_eq!(count(&copy, WITH_DICTIONARY), 0);
                assert_eq!(count(&copy, PACKED_ROWS), 0);
            }
            dict::forget(&path);
            std::fs::remove_file(&path).unwrap();
            assert_same(&load(&copy).unwrap().history, &data.history);
        }
    }

    /// A dictionary holds pieces of what it was made from.
    #[test]
    fn a_copy_without_some_items_has_no_piece_of_them_in_its_dictionaries() {
        const MARK: &str = "left-out-of-the-copy";
        let has = |path: &Path| {
            let all = dictionaries(path);
            assert_eq!(all.len(), 4);
            (all.iter()).any(|d| d.windows(MARK.len()).any(|part| part == MARK.as_bytes()))
        };
        let dir = TestDir::new();
        let (path, copy) = (dir.0.join("p.wpdb"), dir.0.join("copy.wpdb"));
        let mut items = alike(2_400, MARK, |i| i.is_multiple_of(2));
        save(&path, &of(items.clone()), false).unwrap();
        assert!(has(&path));
        items.retain(|item| !item.id.is_multiple_of(2));
        save_over_copy(None, &copy, &of(items)).unwrap();
        assert!(!has(&copy));
    }

    #[test]
    fn a_damaged_copy_of_a_dictionary_loses_nothing_and_two_say_so() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = of(alike(1_200, "", |_| false));
        save(&path, &data, false).unwrap();
        let damage = |copy: i64| {
            dict::forget(&path);
            let conn = rusqlite::Connection::open(&path).unwrap();
            let sql = "UPDATE dictionary SET data = zeroblob(100) WHERE copy = ?1";
            conn.execute(sql, [copy]).unwrap();
        };
        damage(0);
        assert_same(&load(&path).unwrap().history, &data.history);
        damage(1);
        let e = load(&path).err().unwrap().to_string();
        assert!(e.contains("dictionary"), "{e}");
    }

    #[test]
    fn a_deleted_item_takes_its_packed_messages_with_it() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut items = alike(1_200, "", |_| false);
        save(&path, &of(items.clone()), false).unwrap();
        let before = body_rows(&path);
        items.remove(700);
        save(&path, &of(items.clone()), false).unwrap();
        assert_eq!(body_rows(&path), before - 2);
        assert_same(&load(&path).unwrap().history, &of(items).history);
    }

    /// Items with messages of every kind.
    fn items(n: u64) -> HistoryItems {
        let item = |i: u64| {
            let mut e = entry(i, if i.is_multiple_of(3) { "noted" } else { "" });
            e.response = Some([&page()[..], format!("n{i}").as_bytes()].concat().into());
            e.original_response = (i == 2).then(Body::default);
            e.original_request = (i == 3).then(|| "GET /before HTTP/1.1\r\n\r\n".into());
            e
        };
        (1..=n).map(item).collect()
    }

    fn a_project_opened_from_its_index_has_the_items_and_saves_only_what_changed(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let data = ProjectData {
            history: items(9),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        watch_writes(&path);
        let session = opened(&path);
        let row = session.row(3).unwrap();
        #[cfg(debug_assertions)]
        let before = reads_here();
        assert_eq!((row.path(), row.has_note), ("/p/3", true));
        session.update(4, |e| e.note = Some("seen".into()));
        save_rows(&path, &session);
        // Nor by the save, which makes the block of the index anew.
        #[cfg(debug_assertions)]
        assert_eq!(reads_here(), before, "no message was needed so far");
        let saved = || (touched(&path, "history"), touched(&path, "body"));
        assert_eq!(saved(), (1, 0), "the note");
        for (e, item) in session.shot().entries().zip(&data.history) {
            let back = ProjectHistory::from_entry(&e);
            assert_eq!(back.request, item.request);
            assert_eq!(back.response, item.response);
            assert_eq!(back.original_request, item.original_request);
            assert_eq!(back.original_response, item.original_response);
            assert_eq!((e.resp_len, &e.ip), (item.to_entry().resp_len, &item.ip));
        }
        session.push(entry(10, "").to_entry());
        save_rows(&path, &session);
        assert_eq!(saved(), (2, 2), "a new item");
        assert_eq!(indexed(&path), Some((1..=10).collect()));
        // And once more from what this session wrote.
        let again = opened(&path);
        assert_eq!(again.get(4).unwrap().note.as_deref(), Some("seen"));
        assert_eq!(
            again.get(3).unwrap().orig_req,
            data.history[2].original_request
        );
        assert_eq!(again.get(10).unwrap().req_raw, entry(10, "").request);
    }

    /// The save took the messages out of the file, and Undo needs them.
    fn an_item_deleted_and_saved_can_still_be_put_back(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let session = opened(&path);
        let removed = session.remove_where(|e| e.id == 2 || e.id == 3);
        save_rows(&path, &session);
        assert_eq!(body_rows(&path), 6);
        // The other way a save removes them: of a file it does not know.
        let more = session.remove_where(|e| e.id == 5);
        written().lock().remove(&path);
        save_rows(&path, &session);
        assert_eq!(body_rows(&path), 4);
        session.restore(more);
        session.restore(removed);
        assert_eq!(session.get(3).unwrap().resp_raw, data.history[2].response);
        save_rows(&path, &session);
        let back = load(&path).unwrap().history;
        assert_eq!(back.len(), 5);
        for (item, was) in back.iter().zip(&data.history) {
            assert_eq!(
                (&item.request, &item.response),
                (&was.request, &was.response)
            );
        }
    }

    fn a_session_saved_to_another_file_has_its_messages_in_both(begin: Begin) {
        let dir = TestDir::new();
        let (path, copy) = (dir.0.join("p.wpdb"), dir.0.join("copy.wpdb"));
        begin(&path);
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let session = opened(&path);
        save_rows(&copy, &session);
        let back = load(&copy).unwrap().history;
        assert_eq!(back[4].response, data.history[4].response);
        assert_eq!(indexed(&copy), Some((1..=5).collect()));
        // Another program takes the messages out of the first file.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DELETE FROM body", [])
            .unwrap();
        assert_eq!(session.get(1).unwrap().resp_raw, data.history[0].response);
        // Another session is saved over the copy while this one has it open: in
        // place, so nothing has to be closed, and nothing is lost to it.
        let session = opened(&copy);
        let other = webprobe_session::history::ProxyHistory::default();
        other.extend((20..=22).map(|i| entry(i, "").to_entry()));
        save_rows(&copy, &other);
        assert_eq!(indexed(&copy), Some(vec![20, 21, 22]));
        for (e, was) in session.shot().entries().zip(&data.history) {
            assert_eq!((&e.req_raw, &e.resp_raw), (&was.request, &was.response));
        }
    }

    /// Where a file can be moved or removed while it is open, the session that
    /// has it goes on reading it. Windows refuses to move it.
    #[cfg(unix)]
    #[test]
    fn a_file_that_was_removed_is_read_by_the_session_that_has_it_open() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: items(3),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let session = opened(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(session.get(1).unwrap().resp_raw, data.history[0].response);
    }

    /// The project opens, and says which item is damaged when that is read, or
    /// when the check comes to it.
    fn a_damaged_message_is_reported_when_it_is_read_and_by_the_check(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let data = ProjectData {
            history: items(5),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let hash = |body: &Body| BodyHash::of(body).0;
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE body SET codec = 0, data = zeroblob(raw_len) WHERE hash = ?1",
            [hash(data.history[1].response.as_ref().unwrap())],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM body WHERE hash = ?1",
            [hash(&data.history[3].request)],
        )
        .unwrap();
        drop(conn);
        let session = opened(&path);
        let damaged = session.get(2).unwrap().resp_raw.unwrap();
        let error = damaged.checked().unwrap_err().to_string();
        assert!(error.contains("history item 2: its response body is damaged"));
        assert!(session.get(2).unwrap().resp_raw.unwrap().is_empty());
        assert_eq!(session.get(1).unwrap().resp_raw, data.history[0].response);

        let found = filed::readers_of(&path)[0].check();
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0], error);
        assert!(found[1].contains("history item 4: its request body is missing"));

        // A file is not written with an empty message in its place.
        let json = dir.0.join("p.json");
        let data = ProjectData {
            history: HistoryItems::of_session(session.shot()),
            ..Default::default()
        };
        let saved = super::super::save(&json, &data);
        assert!(saved.unwrap_err().to_string().contains("history item 2"));
        assert!(!json.exists());
    }

    /// A file without an index, or with one of an earlier form: what tables show
    /// is worked out from its messages, which stay in the file, and is what
    /// the session showed that recorded them. The first save writes the index.
    fn a_file_without_an_index_opens_with_the_same_rows(begin: Begin) {
        use webprobe_support::hist::Listed as _;
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut recorded = items(6);
        // The fifth does not look like a response, and the sixth has none.
        for e in &mut recorded[..4] {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a=b; Path=/\r\n";
            let body = format!("\r\n<title>Page {}</title>", e.id);
            e.response = Some([head, &body].concat().into());
        }
        recorded[2].request = "POST /up.php?x=1 HTTP/1.1\r\nHost: a.example\r\n\r\n".into();
        recorded[5].response = None;
        let before = webprobe_session::history::ProxyHistory::default();
        before.extend(recorded.iter().map(|e| e.to_entry()));
        for change in [
            "DELETE FROM meta WHERE key = 'history_index'",
            "UPDATE meta SET value = CAST(replace(CAST(value AS TEXT), '\"records\":3',
                 '\"records\":0') AS BLOB) WHERE key = 'history_index'",
            "DELETE FROM history_texts",
            "UPDATE history_texts SET data = zeroblob(length(data))",
        ] {
            begin(&path);
            save_rows(&path, &before);
            let change_file = || {
                let conn = rusqlite::Connection::open(&path).unwrap();
                conn.execute_batch(change).unwrap();
            };
            change_file();
            let session = opened(&path);
            for (row, was) in session.shot().rows().zip(before.shot().rows()) {
                assert_eq!((row.path(), row.host()), (was.path(), was.host()));
                assert_eq!((row.title(), row.cookies()), (was.title(), was.cookies()));
                assert_eq!((row.note(), row.mime), (was.note(), was.mime));
                assert_eq!(row.content_type(), was.content_type());
                assert_eq!((row.resp_len(), row.params), (was.resp_len(), was.params));
                assert_eq!(row.extension(), was.extension());
                let in_file = row.request().filed_as().is_some();
                assert!(in_file, "{change}: item {} was copied", row.id);
                assert_eq!(
                    (row.request(), row.response()),
                    (was.request(), was.response())
                );
            }
            assert_eq!(session.len(), 6);
            save_rows(&path, &session);
            assert_eq!(indexed_ids(&path), [1, 2, 3, 4, 5, 6], "{change}");
            let sound = "SELECT count(*) FROM history_texts WHERE data != zeroblob(length(data))";
            assert_eq!(count(&path, sound), 1, "{change}: written again");
            drop(session);
            std::fs::remove_file(&path).unwrap();
        }
    }

    /// What the file keeps, in the order of the ids.
    fn kept_in(path: &Path) -> Vec<Kept> {
        let conn = open_to_read(path).unwrap();
        by_id(super::super::kept::read(&conn).unwrap())
    }

    fn by_id(mut kept: Vec<Kept>) -> Vec<Kept> {
        kept.sort_by_key(|one| one.id);
        kept
    }

    fn message_key(message: &Body) -> String {
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash_of(message).0)
    }

    /// #1838: with the index gone too, the item is left out of the session. Its
    /// row, and the messages nothing names without it, stay in the file as
    /// they were, save after save, and go along to another file.
    fn a_row_that_cannot_be_read_does_not_keep_the_project_closed(begin: Begin) {
        use super::super::{apply_engine_content, capture_engine, kept};
        let dir = TestDir::new();
        let data = ProjectData {
            history: items(6),
            ..Default::default()
        };
        let response = data.history[2].response.clone().unwrap();
        for (n, damage, row) in [
            (
                0,
                "UPDATE history SET row = x'7b00ff' WHERE key = 3",
                Some(&b"\x7b\x00\xff"[..]),
            ),
            (1, "DELETE FROM history WHERE key = 3", None),
        ] {
            let path = dir.0.join(format!("{n}.wpdb"));
            begin(&path);
            save(&path, &data, false).unwrap();
            assert!(kept_in(&path).is_empty());
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(damage).unwrap();
            conn.execute_batch("DELETE FROM meta WHERE key = 'history_index'")
                .unwrap();
            let packed = filed::look_up(&conn, &hash_of(&response).0).unwrap();
            let packed = packed.unwrap();
            drop(conn);

            assert!(kept_in(&path).is_empty(), "nothing is written by opening");
            let opened = open(&path).unwrap();
            assert_eq!(opened.history.ids(), [1, 2, 4, 5, 6], "{damage}");
            let found = by_id(opened.kept.clone());
            let rows: Vec<&Kept> = found.iter().filter(|k| k.source == "history").collect();
            assert_eq!(rows.len(), 1, "{damage}");
            assert_eq!((rows[0].item, rows[0].key.as_str()), (Some(3), "3"));
            assert_eq!(rows[0].data.as_deref(), row, "{damage}");
            let key = message_key(&response);
            let message = found.iter().find(|k| k.key == key).expect("its response");
            assert_eq!(message.data.as_deref(), Some(&packed.data[..]));
            assert_eq!(message.codec, Some(packed.codec));
            assert_eq!(message.raw_len, Some(packed.raw_len));

            let shared = crate::net::Shared::in_memory();
            apply_engine_content(&shared, &opened);
            for id in [10, 11] {
                shared.history.push(entry(id, "").to_entry());
                save(&path, &capture_engine(&shared), false).unwrap();
                assert_eq!(kept_in(&path), found, "{damage}: item {id}");
            }
            assert_eq!(indexed_ids(&path), [1, 2, 4, 5, 6, 10, 11], "{damage}");
            // Opened again, from its index now, it is not found a second time.
            assert_eq!(by_id(open(&path).unwrap().kept), found, "{damage}");
            let back = load(&path).unwrap();
            for item in back.history.iter().take(5) {
                let was = &data.history[item.id as usize - 1];
                assert_eq!(
                    (&item.request, &item.response),
                    (&was.request, &was.response)
                );
            }

            for name in ["other.wpdb", "other.json"] {
                let other = dir.0.join(format!("{n}-{name}"));
                super::super::save(&other, &capture_engine(&shared)).unwrap();
                let there = super::super::load(&other).unwrap();
                assert_eq!(by_id(there.kept), found, "{damage}: {name}");
            }

            let export = dir.0.join(format!("{n}.sqlite"));
            kept::export(&export, &found).unwrap();
            assert_eq!(kept_in(&export), found, "{damage}");
            // It never takes the place of a file: that may be the project.
            assert!(kept::export(&path, &found).is_err());
            assert_eq!(kept_in(&path), found);

            kept::replace(&shared, Vec::new());
            save(&path, &capture_engine(&shared), false).unwrap();
            assert!(kept_in(&path).is_empty(), "removed by the user");
        }
    }

    /// Items with the same id are not listed by it, so the file is read item
    /// by item. [`load`] still says what is wrong.
    fn a_project_read_whole_opens_without_what_cannot_be_read(begin: Begin) {
        let dir = TestDir::new();
        let mut twice = items(4);
        twice[1].id = 1;
        let data = ProjectData {
            history: twice,
            ..Default::default()
        };
        let response = data.history[3].response.clone().unwrap();
        for (n, damage, bytes) in [
            (0, "DELETE FROM body WHERE hash = ?1", None),
            (
                1,
                "UPDATE body SET codec = 9, data = x'00ff17' WHERE hash = ?1",
                Some(&b"\x00\xff\x17"[..]),
            ),
        ] {
            let path = dir.0.join(format!("{n}.wpdb"));
            begin(&path);
            save(&path, &data, false).unwrap();
            // The keys are the places. The fourth item loses its response.
            let conn = rusqlite::Connection::open(&path).unwrap();
            let row = br#"{"item":{"id":3,"#;
            conn.execute(
                "UPDATE history SET row = ?1 WHERE key = 2",
                rusqlite::params![&row[..]],
            )
            .unwrap();
            conn.execute(damage, rusqlite::params![hash_of(&response).0])
                .unwrap();
            drop(conn);
            assert!(load(&path).is_err());
            let back = open(&path).unwrap();
            assert_eq!(back.history.ids(), [1, 1, 4]);
            assert_eq!(back.history[0].response, data.history[0].response);
            assert_eq!(back.history[2].response, Some(Body::default()));
            let found = by_id(back.kept.clone());
            let kept_row = found.iter().find(|k| k.source == "history").unwrap();
            assert_eq!((kept_row.item, kept_row.key.as_str()), (Some(3), "2"));
            assert_eq!(kept_row.data.as_deref(), Some(&row[..]));
            let key = message_key(&response);
            let message = found.iter().find(|k| k.key == key).unwrap();
            assert_eq!((message.item, message.data.as_deref()), (Some(4), bytes));
            assert!(message.reason.contains("of item 4"), "{}", message.reason);
            for _ in 0..2 {
                save(&path, &back, false).unwrap();
                assert_eq!(kept_in(&path), found, "{damage}");
            }
            assert_eq!(load(&path).unwrap().history.len(), 3);
        }
    }

    #[test]
    fn a_project_with_nothing_unreadable_has_no_table_for_it() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: items(2),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let tables = "SELECT count(*) FROM sqlite_master WHERE name = 'unreadable'";
        assert_eq!(count(&path, tables), 0);
    }

    #[test]
    fn what_was_left_out_of_an_opened_project_is_counted() {
        let said = |items, messages| left_out(Path::new("p.wpdb"), items, messages);
        assert_eq!(said(0, 0), None);
        let one = said(1, 0).unwrap();
        assert!(one.starts_with("1 history item of p.wpdb"), "{one}");
        let both = said(2, 3).unwrap();
        assert!(both.starts_with("2 history items and 3 messages of"));
    }

    /// The rows are there when a project is open, and the rest of its index
    /// follows; what asks for more sooner gets it, and a save leaves nothing
    /// out.
    fn the_records_of_a_long_history_follow_its_rows(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let n = 5 * index::ROWS as u64;
        let data = ProjectData {
            history: (1..=n).map(|i| entry(i, &format!("note {i}"))).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        // Packed, but for an older build that is to read the file.
        let magic = zstd_safe::MAGICNUMBER.to_le_bytes();
        for texts in stored_texts(&path) {
            let plain = webprobe_session::history::are_records(&texts, index::ROWS);
            assert_eq!(plain, has_older_layout(&path));
            assert_ne!(plain, texts.starts_with(&magic));
        }
        let session = opened(&path);
        assert_eq!(session.len() as u64, n);
        // The newest are complete at once, for the table's first frame.
        assert!(session.row(n).unwrap().is_in());
        assert_eq!(session.get(7).unwrap().note.as_deref(), Some("note 7"));
        assert!(session.row(7).unwrap().is_in());
        session.update(9, |e| e.note = Some("changed".into()));
        let json = dir.0.join("p.json");
        let rows = ProjectData {
            history: HistoryItems::of_session(session.shot()),
            ..Default::default()
        };
        super::super::save(&json, &rows).unwrap();
        save_rows(&path, &session);
        load_rest().unwrap();
        assert!(session.shot().rows().all(|row| row.is_in()));
        for file in [&path, &json] {
            let back = super::super::load(file).unwrap().history;
            assert_eq!(back.len() as u64, n);
            for (item, was) in back.iter().zip(&data.history) {
                assert_eq!((item.id, &item.request), (was.id, &was.request));
                let note = if was.id == 9 {
                    Some("changed")
                } else {
                    was.note.as_deref()
                };
                assert_eq!(item.note.as_deref(), note);
            }
        }
    }

    /// The records of each block as they are in the file.
    fn stored_texts(path: &Path) -> Vec<Vec<u8>> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut read = conn.prepare("SELECT data FROM history_texts").unwrap();
        let rows = read.query_map([], |r| r.get(0)).unwrap();
        let texts: Vec<Vec<u8>> = rows.collect::<Result<_, _>>().unwrap();
        assert!(!texts.is_empty());
        texts
    }

    /// Records that are damaged, or whose length is not what the frame says,
    /// are none.
    #[test]
    fn packed_records_that_are_damaged_are_not_used() {
        let records = webprobe_session::history::encode_records(std::iter::empty());
        let records = [records, vec![7; 5_000]].concat();
        let sum = crc(&records);
        let packed = pack_texts(&records).unwrap();
        assert!(packed.len() < records.len());
        assert_eq!(sound_texts(packed.clone(), sum, 0), Some(records.clone()));
        assert_eq!(sound_texts(records.clone(), sum, 0), Some(records));
        assert_eq!(sound_texts(packed.clone(), sum, 1), None);
        assert_eq!(sound_texts(packed.clone(), sum ^ 1, 0), None);
        for len in 0..packed.len() {
            assert_eq!(sound_texts(packed[..len].to_vec(), sum, 0), None, "{len}");
        }
        // A frame that says it holds four gigabytes.
        let mut long = zstd_safe::MAGICNUMBER.to_le_bytes().to_vec();
        long.extend([0xe0, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(sound_texts(long, sum, 0), None);
    }

    /// The items the stored index lists.
    fn indexed_ids(path: &Path) -> Vec<u64> {
        let chunks = read_index(path).unwrap().expect("an index");
        let lines = chunks.iter().flat_map(|chunk| chunk.lines());
        lines.map(|line| line.id).collect()
    }

    /// A session's rows written as JSON, or left out of a backup, are read one
    /// at a time and not as a list; what comes out is what a list gives.
    #[test]
    fn a_sessions_items_are_written_and_filtered_without_a_list_of_them() {
        let session = webprobe_session::history::ProxyHistory::default();
        session.extend((1..=9).map(|i| entry(i, "n").to_entry()));
        let mut lazy = HistoryItems::of_session(session.shot());
        let list: HistoryItems = lazy.clone().into_iter().collect();
        let json = |items: &HistoryItems| serde_json::to_string(items).unwrap();
        assert_eq!(json(&lazy), json(&list));
        let odd = |_: bool, host: &str, _: u16, path: &str| {
            host == "a.example" && path.ends_with(['1', '3', '5', '7', '9'])
        };
        lazy.keep(odd);
        assert_eq!((lazy.len(), lazy.ids()), (5, vec![1, 3, 5, 7, 9]));
        let mut list = list;
        list.keep(odd);
        assert_eq!(json(&lazy), json(&list));
        assert!(lazy.items.get().is_none());
        assert_eq!(session.len(), 9, "the session keeps its rows");
    }

    #[test]
    fn a_file_saved_by_someone_else_since_it_was_opened_is_rewritten_whole() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let opened = load(&path).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "DELETE FROM history WHERE key = 3;
                 UPDATE meta SET value = x'00' WHERE key = 'generation';",
            )
            .unwrap();
        save(&path, &opened, false).unwrap();
        assert_eq!(load(&path).unwrap().history.len(), 5);
    }

    /// Which bodies a deleted item leaves behind is read from the file; a
    /// row there that cannot be read does not make the save fail, and the
    /// bodies it names, which the index still knows, stay.
    #[test]
    fn a_damaged_row_does_not_stop_a_save_that_deletes_another() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=3).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE history SET row = x'7b' WHERE key = 2", [])
            .unwrap();
        data.history.remove(0);
        save(&path, &data, false).unwrap();
        assert_eq!(row_count(&path), 2);
        let conn = rusqlite::Connection::open(&path).unwrap();
        for e in &data.history {
            for body in [Some(&e.request), e.response.as_ref()]
                .into_iter()
                .flatten()
            {
                let there = "SELECT count(*) FROM body WHERE hash = ?1";
                let hash = BodyHash::of(body);
                let count: i64 = conn.query_row(there, [hash.0], |r| r.get(0)).unwrap();
                assert_eq!(count, 1, "a message of item {}", e.id);
            }
        }
        assert_eq!(body_rows(&path), 4, "those of the deleted item went");
    }

    /// The ids the stored index lists, and whether each of its lines says
    /// what the item itself does.
    fn indexed(path: &Path) -> Option<Vec<u64>> {
        let chunks = read_index(path).unwrap()?;
        let items = load(path).unwrap().history;
        let lines: Vec<_> = chunks.iter().flat_map(|c| c.lines()).collect();
        assert_eq!(lines.len(), items.len());
        for (line, item) in lines.iter().zip(&items) {
            let e = item.to_entry();
            assert_eq!((line.id, line.path()), (e.id, e.path.as_str()));
            assert_eq!((line.host(), line.status()), (e.host.as_str(), "200"));
            assert_eq!(
                (line.has_note, line.has_title),
                (e.note.is_some(), !e.title.is_empty())
            );
            assert_eq!((line.resp_len(), line.mime), (e.resp_len, e.mime_code()));
        }
        Some(lines.iter().map(|line| line.id).collect())
    }

    fn block_keys(path: &Path) -> Vec<i64> {
        let conn = rusqlite::Connection::open(path).unwrap();
        let keys = |table: &str| -> Vec<i64> {
            conn.prepare(&format!("SELECT key FROM {table} ORDER BY key"))
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let lines = keys("history_index");
        assert_eq!(lines, keys("history_texts"));
        lines
    }

    fn a_save_writes_only_the_index_blocks_that_changed(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let n = index::ROWS as u64;
        let mut data = ProjectData {
            history: (1..=3 * n + 10).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        assert_eq!(block_keys(&path), [1, 2, 3, 4]);
        // Nothing changed, also for a process that only opened the file.
        written().lock().remove(&path);
        load(&path).unwrap();
        save(&path, &data, false).unwrap();
        assert_eq!(block_keys(&path), [1, 2, 3, 4]);
        // New items go into the block that has room.
        data.history.push(entry(3 * n + 11, ""));
        save(&path, &data, false).unwrap();
        assert_eq!(block_keys(&path), [1, 2, 3, 5]);
        // A note in the second block, an item gone from the first.
        data.history[n as usize + 7].note = Some("seen".into());
        save(&path, &data, false).unwrap();
        assert_eq!(block_keys(&path), [1, 3, 5, 6]);
        data.history.remove(3);
        save(&path, &data, false).unwrap();
        assert_eq!(block_keys(&path), [3, 5, 6, 7]);
        let ids: Vec<u64> = data.history.iter().map(|e| e.id).collect();
        assert_eq!(indexed(&path), Some(ids));
    }

    /// A save of a session's rows takes what they have worked out, and does not
    /// read their messages again for the index.
    #[test]
    fn the_index_of_a_sessions_rows_is_made_from_the_rows() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let history = webprobe_session::history::ProxyHistory::default();
        history.extend((1..=3).map(|i| entry(i, "n").to_entry()));
        let row = history.row(2).unwrap();
        let mut item = ProjectHistory::from_row(&row);
        let known = item.derived.as_deref().expect("worked out by the history");
        assert_eq!((known.mime, known.params), (row.mime, row.params));
        // Told apart from what the messages say.
        item.derived = Some(Arc::new(super::super::DerivedFields {
            params: true,
            extension: "told".into(),
            title: "Told".into(),
            cookies: String::new(),
            mime: 260,
            content_type: "application/told".into(),
            resp_len: 5,
            mark: 1,
        }));
        let data = ProjectData {
            history: vec![item].into(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        let chunks = read_index(&path).unwrap().expect("an index");
        let line = chunks[0].line(0).expect("a line");
        assert_eq!((line.extension(), line.mime), ("told", 260));
        assert_eq!(line.content_type(), "application/told");
        assert!(line.params && line.has_title);
        // Not in the file itself.
        assert!(load(&path).unwrap().history[0].derived.is_none());
    }

    fn an_index_is_used_only_with_the_save_it_belongs_to(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let mut data = ProjectData {
            history: (1..=5).map(|i| entry(i, "")).collect(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        assert_eq!(indexed(&path), Some(vec![1, 2, 3, 4, 5]));
        let change = |sql: &str| {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(sql).unwrap();
        };
        // A build that does not know the index saved the file.
        change("UPDATE meta SET value = x'00' WHERE key = 'generation'");
        assert_eq!(indexed(&path), None);
        // The next save of this one makes it anew.
        save(&path, &data, false).unwrap();
        assert_eq!(indexed(&path), Some(vec![1, 2, 3, 4, 5]));
        // Damage is seen, and the items themselves still open.
        change("UPDATE history_index SET data = zeroblob(length(data))");
        assert_eq!(indexed(&path), None);
        // Items with the same id are kept by position, without an index.
        data.history.push(entry(5, "again"));
        save(&path, &data, false).unwrap();
        assert_eq!(indexed(&path), None);
        assert!(block_keys(&path).is_empty());
    }

    /// A backup is a copy of the project file with what is not saved yet
    /// written to it, and the project's file is only read (DL-12). The table
    /// that is no business of ours shows which way it was made.
    #[test]
    fn a_backup_is_a_copy_with_the_changes_since() {
        for known in [true, false] {
            let dir = TestDir::new();
            let (path, copy) = (dir.0.join("p.wpdb"), dir.0.join("part.wpdb"));
            let data = ProjectData {
                history: (1..=5).map(|n| entry(n, "")).collect::<Vec<_>>().into(),
                ..Default::default()
            };
            save(&path, &data, false).unwrap();
            // As the session has it: the messages are read from the file.
            let mut data = open(&path).unwrap();
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE mark(x)").unwrap();
            drop(conn);
            if !known {
                written().lock().remove(&path);
            }
            let before = std::fs::read(&path).unwrap();
            data.history.remove(1);
            data.history.push(entry(9, "new"));
            data.history[0].note = Some("changed".into());
            data.history[0].derived = None;
            // What an earlier backup left there is written over.
            std::fs::write(&copy, "cut short").unwrap();

            save_over_copy(Some(&path), &copy, &data).unwrap();
            // Before it is read, which would make it known again.
            assert!(written().lock().get(&copy).is_none());

            assert!(std::fs::read(&path).unwrap() == before, "only read");
            let conn = rusqlite::Connection::open(&copy).unwrap();
            let marks = "SELECT count(*) FROM sqlite_schema WHERE name = 'mark'";
            let copied: bool = conn.query_row(marks, [], |r| r.get(0)).unwrap();
            assert_eq!(copied, known);
            let back = load(&copy).unwrap().history;
            let ids: Vec<u64> = back.iter().map(|e| e.id).collect();
            assert_eq!(ids, [1, 3, 4, 5, 9]);
            assert_eq!(back[0].note.as_deref(), Some("changed"));
            assert_eq!(body_rows(&copy), 10, "none of the deleted item");
            for e in back.iter() {
                let request = format!("GET /p/{} HTTP/1.1\r\n", e.id);
                assert!(e.request.starts_with(request.as_bytes()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }

    /// What a save takes the items to be that are gone, and those that stay.
    #[test]
    fn the_items_that_are_gone_are_found_in_order() {
        let old = [1, 2, 3, 4, 5];
        for (new, gone) in [
            (&[1, 2, 3, 4, 5][..], Some(vec![])),
            (&[1, 2, 3, 4, 5, 9], Some(vec![])),
            (&[2, 4, 9, 8], Some(vec![0, 2, 4])),
            (&[1, 2, 3], Some(vec![3, 4])),
            (&[], Some(vec![0, 1, 2, 3, 4])),
            (&[9], Some(vec![0, 1, 2, 3, 4])),
            // Another place, or something new between them.
            (&[2, 1, 3, 4, 5], None),
            (&[1, 2, 9, 3, 4, 5], None),
        ] {
            assert_eq!(removed(&old, new), gone, "{new:?}");
            if let Some(gone) = gone {
                let stay: Vec<i64> = without(&old, &gone).copied().collect();
                assert!(new.starts_with(&stay), "{new:?}");
            }
        }
    }

    /// Items deleted, added, changed and moved, save after save: the file has
    /// what the session has, in its order, as one written from the start does.
    #[test]
    fn deletions_anywhere_leave_the_file_as_a_new_one_would_be() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let mut data = ProjectData {
            history: (1..=40).map(|n| entry(n, "")).collect::<Vec<_>>().into(),
            ..Default::default()
        };
        save(&path, &data, false).unwrap();
        type Change = fn(&mut ProjectData);
        let changes: [Change; 7] = [
            |d| drop(d.history.remove(39)),
            |d| drop(d.history.remove(0)),
            |d| {
                d.history.remove(20);
                d.history.remove(5);
                d.history.push(entry(50, "new"));
            },
            |d| {
                d.history.remove(7);
                d.history[8].note = Some("changed".into());
            },
            |d| {
                let moved = d.history.remove(3);
                d.history.push(moved);
            },
            |d| drop(d.history.remove(35)),
            |d| d.history.push(entry(51, "last")),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            change(&mut data);
            save(&path, &data, false).unwrap();
            let rows = |path: &Path| -> Vec<(i64, i64, Vec<u8>)> {
                let conn = rusqlite::Connection::open(path).unwrap();
                let sql = "SELECT o.seq, o.key, h.row FROM history_order o
                    JOIN history h ON h.key = o.key ORDER BY o.seq";
                let mut all = conn.prepare(sql).unwrap();
                let rows = all.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
                rows.unwrap().map(Result::unwrap).collect()
            };
            let new = dir.0.join(format!("new{n}.wpdb"));
            save(&new, &data, false).unwrap();
            assert_eq!(rows(&path).len(), data.history.len(), "change {n}");
            assert!(rows(&path) == rows(&new), "change {n}");
            assert_eq!(body_rows(&path), body_rows(&new), "change {n}");
            assert!(read_index(&path).unwrap().is_some(), "change {n}");
        }
    }

    /// A deletion asks the index which messages others use (DL-11). An item of
    /// another block has one of them, and that block or its short names are
    /// whole, damaged, gone or not from each other: the message stays each time,
    /// and one that nobody uses goes. Short names that were no use are made anew.
    #[test]
    fn a_deletion_asks_the_index_and_trusts_only_a_whole_one() {
        let last = index::ROWS as u64 + 5;
        let harm = [
            None,
            Some("UPDATE history_texts SET data = zeroblob(64) WHERE key = 2"),
            Some("DELETE FROM history_texts WHERE key = 2"),
            Some("UPDATE history_names SET data = zeroblob(length(data)) WHERE key = 2"),
            Some("UPDATE history_names SET texts = texts + 1, data = x'' WHERE key = 2"),
            Some("UPDATE history_names SET items = items + 1 WHERE key = 2"),
            Some("DELETE FROM history_names WHERE key = 2"),
        ];
        for harm in harm {
            let dir = TestDir::new();
            let path = dir.0.join("p.wpdb");
            let mut data = ProjectData {
                history: (1..=last).map(|n| entry(n, "")).collect::<Vec<_>>().into(),
                ..Default::default()
            };
            for at in [0, last as usize - 1] {
                data.history[at].response = Some(page().into());
            }
            save(&path, &data, false).unwrap();
            let before = body_rows(&path);
            if let Some(harm) = harm {
                let conn = rusqlite::Connection::open(&path).unwrap();
                assert_eq!(conn.execute(harm, []).unwrap(), 1, "{harm}");
            }
            data.history.remove(0);
            save(&path, &data, false).unwrap();
            assert_eq!(body_rows(&path), before - 1, "{harm:?}: its request alone");
            let back = load(&path).unwrap().history;
            let kept = back[last as usize - 2].response.as_ref().unwrap();
            assert_eq!(&kept[..], &page()[..], "{harm:?}");
            if harm.is_none_or(|harm| harm.contains("history_names")) {
                let conn = rusqlite::Connection::open(&path).unwrap();
                let short = "SELECT n.items, n.crc, n.data FROM history_names n
                    JOIN history_texts t ON t.key = n.key AND t.crc = n.texts WHERE n.key = 2";
                let (items, sum, data): (i64, u32, Vec<u8>) = conn
                    .query_row(short, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .unwrap();
                // Five items, each with a request and a response.
                assert_eq!(
                    (items, sum, data.len()),
                    (5, crc(&data), 10 * 4),
                    "{harm:?}"
                );
                assert!(data.ends_with(&short_name(&BodyHash::of(&page()).0)));
            }
        }
    }

    fn a_shared_body_is_kept_until_the_last_row_that_names_it_goes(begin: Begin) {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        begin(&path);
        let mut data = ProjectData {
            history: vec![entry(1, ""), entry(2, ""), entry(3, "")].into(),
            ..Default::default()
        };
        for e in &mut data.history[..2] {
            e.response = Some(page().into());
        }
        save(&path, &data, false).unwrap();
        assert_eq!(body_rows(&path), 5);
        data.history.remove(0);
        save(&path, &data, false).unwrap();
        // The first request went; the response the second row names stayed.
        assert_eq!(body_rows(&path), 4);
        let back = load(&path).unwrap().history;
        assert_eq!(&back[0].response.as_ref().unwrap()[..], &page()[..]);
        data.history.remove(0);
        save(&path, &data, false).unwrap();
        assert_eq!(body_rows(&path), 2);
        // A process that does not know the file sweeps it too.
        written().lock().remove(&path);
        data.history.clear();
        save(&path, &data, false).unwrap();
        assert_eq!(body_rows(&path), 0);
    }

    #[test]
    fn a_format_2_database_still_opens_and_is_upgraded_on_save() {
        let dir = TestDir::new();
        let path = dir.0.join("two.wpdb");
        let mut item = entry(1, "kept");
        item.response = Some(page().into());
        // Format 2 by hand: whole messages in the history row, the lists in
        // their section rows and no body table.
        let mut document = super::super::header_line(2).into_bytes();
        serde_json::to_writer(&mut document, &ProjectData::default()).unwrap();
        let listed = serde_json::to_vec(&issue(7)).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE history(key INTEGER PRIMARY KEY, row BLOB NOT NULL);
             CREATE TABLE history_order(seq INTEGER PRIMARY KEY, key INTEGER NOT NULL);
             CREATE TABLE section_rows(section TEXT NOT NULL, hash BLOB NOT NULL,
                 row BLOB NOT NULL, PRIMARY KEY(section, hash)) WITHOUT ROWID;
             CREATE TABLE section_order(section TEXT NOT NULL, seq INTEGER NOT NULL,
                 hash BLOB NOT NULL, PRIMARY KEY(section, seq)) WITHOUT ROWID;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta VALUES ('format', ?1)",
            [FORMAT_2.as_bytes()],
        )
        .unwrap();
        conn.execute("INSERT INTO meta VALUES ('document', ?1)", [&document])
            .unwrap();
        conn.execute("INSERT INTO meta VALUES ('generation', x'00')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO history VALUES (1, ?1)",
            [serde_json::to_vec(&item).unwrap()],
        )
        .unwrap();
        conn.execute("INSERT INTO history_order VALUES (0, 1)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO section_rows VALUES ('issues', ?1, ?2)",
            rusqlite::params![row_hash(&listed), listed],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO section_order VALUES ('issues', 0, ?1)",
            rusqlite::params![row_hash(&listed)],
        )
        .unwrap();
        drop(conn);
        let back = load(&path).unwrap();
        assert_eq!(back.issues.len(), 1);
        assert_eq!(back.history[0].response, item.response);
        save(&path, &back, false).unwrap();
        let format: Vec<u8> = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(format, FORMAT.as_bytes());
        assert_eq!(body_rows(&path), 2);
        let again = load(&path).unwrap();
        assert_eq!(again.issues.len(), 1);
        assert_eq!(again.history[0].request, item.request);
        assert_eq!(again.history[0].response, item.response);
        assert_eq!(again.history[0].note.as_deref(), Some("kept"));
    }

    fn a_missing_or_damaged_body_is_an_error_that_names_the_item(begin: Begin) {
        let dir = TestDir::new();
        let mut e = entry(42, "");
        e.response = Some(page().into());
        let data = ProjectData {
            history: vec![e].into(),
            ..Default::default()
        };
        let key = BodyHash::of(&page()).0;
        let broken = [
            "DELETE FROM body WHERE hash = ?1",
            "UPDATE body SET data = x'ffffffff' WHERE hash = ?1",
            "UPDATE body SET raw_len = raw_len - 1 WHERE hash = ?1",
            "UPDATE body SET codec = 9 WHERE hash = ?1",
            // The right length, the wrong bytes.
            "UPDATE body SET codec = 0, data = zeroblob(raw_len) WHERE hash = ?1",
        ];
        for (n, sql) in broken.iter().enumerate() {
            let path = dir.0.join(format!("{n}.wpdb"));
            begin(&path);
            save(&path, &data, false).unwrap();
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute(sql, rusqlite::params![key])
                .unwrap();
            let Err(err) = load(&path) else {
                panic!("loaded after: {sql}");
            };
            match (n, &err) {
                (0, ProjectError::MissingBody { item: 42, .. }) => {}
                (1.., ProjectError::DamagedBody { item: 42, .. }) => {}
                _ => panic!("after {sql}: {err}"),
            }
            assert!(err.to_string().contains("history item 42"), "{err}");
            assert!(err.to_string().contains("response body"), "{err}");
        }
    }
}
