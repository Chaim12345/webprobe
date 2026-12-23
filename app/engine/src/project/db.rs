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
//! A history row does not hold its messages (format 3): each body is in the
//! `body` table once, under its SHA-256, deflated when that makes it smaller
//! (ADR 0005, step 2.2), so the same response served a thousand times costs
//! one copy.
//!
//! A path ending in `.wpdb` is saved in this form; a file is loaded in
//! this form when it starts with SQLite's header, whatever its name.
//! The rollback journal is used (not WAL), so a closed project is a
//! single file that can be copied.

use super::{ProjectData, ProjectError, ProjectHistory};
use base64::Engine as _;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use webprobe_support::body::Body;
use webprobe_support::sync::Mutex;

/// The extension that selects the database form on save.
pub const EXTENSION: &str = "wpdb";
/// Format 1: history in rows, everything else in `document`. Format 2 adds
/// the section tables; a build that knows only format 1 refuses a format 2
/// file instead of opening it with those lists empty.
const FORMAT_1: &str = "webprobe-project-db 1";
const FORMAT_2: &str = "webprobe-project-db 2";
/// Format 3 moves history's messages into the `body` table. A format 2
/// build refuses it instead of opening every item without its messages.
const FORMAT: &str = "webprobe-project-db 3";

/// A body stored as it is.
const CODEC_STORED: i64 = 0;
/// A body stored as raw deflate. Codec numbers above this one are free (a
/// later zstd).
const CODEC_DEFLATE: i64 = 1;
/// Shorter bodies are not worth compressing.
const MIN_COMPRESS: usize = 256;
/// How much body data one step of a save or a load holds while it is
/// compressed or checked, so a project of any size costs a bounded amount of
/// memory beyond what it loads.
const BATCH_BYTES: usize = 64 << 20;

/// `f` over `items` on all cores, results in the order of `items`. Each
/// worker has its own `state` (a compressor is worth keeping between
/// bodies). A few items are done here: threads cost more than they save.
fn par_map<T: Send, S, R: Send>(
    mut items: Vec<T>,
    state: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, T) -> R + Sync,
) -> Vec<R> {
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8);
    if workers < 2 || items.len() < 32 {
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
    fn hashes(&self) -> [Option<BodyHash>; 4] {
        [
            Some(self.request),
            self.response,
            self.original_request,
            self.original_response,
        ]
    }
}

fn packer() -> flate2::Compress {
    flate2::Compress::new(flate2::Compression::new(6), false)
}

/// The bytes a body row holds, and how: deflated only when that saves at
/// least a tenth, so images and compressed downloads are not made slower to
/// load for nothing.
fn encode_body<'a>(packer: &mut flate2::Compress, bytes: &'a [u8]) -> (i64, Cow<'a, [u8]>) {
    if bytes.len() >= MIN_COMPRESS {
        packer.reset();
        // Room for nine tenths and no more: a body that needs more is
        // stored as it is, and the compressor stops as soon as that shows.
        let mut packed = Vec::with_capacity(bytes.len() - bytes.len().div_ceil(10));
        if let Ok(flate2::Status::StreamEnd) =
            packer.compress_vec(bytes, &mut packed, flate2::FlushCompress::Finish)
        {
            return (CODEC_DEFLATE, Cow::Owned(packed));
        }
    }
    (CODEC_STORED, Cow::Borrowed(bytes))
}

/// Where a body's bytes are, for the length of one save: the bodies are not
/// changed or freed while it runs, so this names the content.
fn place(body: &[u8]) -> (usize, usize) {
    (body.as_ptr() as usize, body.len())
}

/// The statements that add a body the file does not hold yet.
struct BodyWriter<'c> {
    has: rusqlite::Statement<'c>,
    put: rusqlite::Statement<'c>,
    packer: flate2::Compress,
    /// The file held no body when this save began (a first save): nothing
    /// needs looking up before it is written.
    starts_empty: bool,
    /// The bodies [`Self::add_all`] has seen to, by [`place`].
    put_already: HashMap<(usize, usize), BodyHash>,
}

impl<'c> BodyWriter<'c> {
    fn new(conn: &'c rusqlite::Connection) -> Result<Self, rusqlite::Error> {
        Ok(Self {
            has: conn.prepare("SELECT 1 FROM body WHERE hash = ?1")?,
            put: conn.prepare(
                "INSERT OR IGNORE INTO body(hash, codec, raw_len, data) VALUES (?1, ?2, ?3, ?4)",
            )?,
            packer: packer(),
            starts_empty: !conn.prepare("SELECT 1 FROM body LIMIT 1")?.exists([])?,
            put_already: HashMap::new(),
        })
    }

    /// Write the rows of the `bodies` the file does not hold yet. They are
    /// hashed and compressed on all cores, which is most of what a first
    /// save of a long history costs; [`Self::add`] then only looks the
    /// hash up.
    fn add_all(&mut self, bodies: Vec<&[u8]>) -> Result<(), rusqlite::Error> {
        let hashes = par_map(bodies.clone(), || (), |(), body| BodyHash::of(body));
        let mut seen = HashSet::new();
        let mut missing: Vec<(BodyHash, &[u8])> = Vec::new();
        for (body, hash) in bodies.into_iter().zip(hashes) {
            self.put_already.insert(place(body), hash);
            // Looked up first: a body already held is not compressed again.
            if !body.is_empty()
                && seen.insert(hash)
                && (self.starts_empty || !self.has.exists(rusqlite::params![hash.0])?)
            {
                missing.push((hash, body));
            }
        }
        // In key order, so the table grows at its end instead of all over.
        missing.sort_unstable_by_key(|(hash, _)| hash.0);
        let mut missing = missing.into_iter().peekable();
        while missing.peek().is_some() {
            let mut batch = Vec::new();
            let mut bytes = 0;
            while bytes < BATCH_BYTES
                && let Some((hash, body)) = missing.next()
            {
                bytes += body.len();
                batch.push((hash, body));
            }
            let packed = par_map(batch, packer, |packer, (hash, body)| {
                let (codec, data) = encode_body(packer, body);
                (hash, codec, body.len() as i64, data)
            });
            for (hash, codec, raw_len, data) in packed {
                self.put
                    .execute(rusqlite::params![hash.0, codec, raw_len, data])?;
            }
        }
        Ok(())
    }

    /// The body's hash, after writing its row if the file has none. An
    /// empty body needs no row: its hash says all there is.
    fn add(&mut self, body: &[u8]) -> Result<BodyHash, rusqlite::Error> {
        if let Some(hash) = self.put_already.get(&place(body)) {
            return Ok(*hash);
        }
        let hash = BodyHash::of(body);
        // Looked up first: a body already held is not compressed again.
        if !body.is_empty() && !self.has.exists(rusqlite::params![hash.0])? {
            let (codec, data) = encode_body(&mut self.packer, body);
            self.put
                .execute(rusqlite::params![hash.0, codec, body.len() as i64, data])?;
        }
        Ok(hash)
    }

    /// The row to write for `entry`, with its bodies put in the file.
    fn row(&mut self, entry: &ProjectHistory) -> Result<StoredRow, rusqlite::Error> {
        let mut item = entry.clone();
        item.request = Body::default();
        item.response = None;
        item.original_request = None;
        item.original_response = None;
        let mut optional = |body: &Option<Body>| body.as_deref().map(|b| self.add(b)).transpose();
        let response = optional(&entry.response)?;
        let original_request = optional(&entry.original_request)?;
        let original_response = optional(&entry.original_response)?;
        Ok(StoredRow {
            item,
            request: self.add(&entry.request)?,
            response,
            original_request,
            original_response,
        })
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

fn bodies_named(row: &[u8]) -> Result<Vec<BodyHash>, serde_json::Error> {
    let named: NamedBodies = serde_json::from_slice(row)?;
    let others = [
        named.response,
        named.original_request,
        named.original_response,
    ];
    let mut out = vec![named.request];
    out.extend(others.into_iter().flatten());
    Ok(out)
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
fn sweep_bodies(conn: &rusqlite::Connection, path: &Path) -> Result<(), ProjectError> {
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
    conn.execute_batch(
        "DELETE FROM body WHERE hash NOT IN (SELECT hash FROM temp.live_body);
         DROP TABLE temp.live_body;",
    )
    .map_err(&err)
}

/// Remove those of the bodies `dropped` that no history row names any more.
/// The rows are gone through only when there are any, so a save that adds
/// items or notes does not pay for it.
fn drop_bodies(
    conn: &rusqlite::Connection,
    path: &Path,
    mut dropped: HashSet<BodyHash>,
) -> Result<(), ProjectError> {
    // An empty body has no row.
    dropped.remove(&BodyHash::of(&[]));
    if dropped.is_empty() {
        return Ok(());
    }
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
    let err = db_error(path);
    let mut delete = conn
        .prepare("DELETE FROM body WHERE hash = ?1")
        .map_err(&err)?;
    for hash in dropped {
        delete.execute(rusqlite::params![hash.0]).map_err(&err)?;
    }
    Ok(())
}

/// The bytes of a body row, checked against the length the row states and
/// the hash that is its key; the error says what is wrong with it.
fn decode_body(
    codec: i64,
    raw_len: i64,
    data: Vec<u8>,
    hash: BodyHash,
) -> Result<Vec<u8>, &'static str> {
    let raw_len = u64::try_from(raw_len).map_err(|_| "its length is negative")?;
    let bytes = match codec {
        CODEC_STORED => data,
        CODEC_DEFLATE => {
            // The stated length is not trusted with the allocation.
            let mut out = Vec::with_capacity(raw_len.min(16 << 20) as usize);
            // One byte past the stated length is enough to see that
            // the row is wrong, however far it would inflate.
            flate2::read::DeflateDecoder::new(data.as_slice())
                .take(raw_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|_| "it does not decompress")?;
            out
        }
        _ => return Err("it is compressed in a way this build does not know"),
    };
    if bytes.len() as u64 != raw_len {
        return Err("its length does not match");
    }
    if BodyHash::of(&bytes) != hash {
        return Err("its content does not match its hash");
    }
    Ok(bytes)
}

/// The history items of format 3 rows, with their messages. Each body is
/// read once, and rows that name the same hash share one [`Body`]. The
/// bodies are decompressed and checked on all cores, [`BATCH_BYTES`] at a
/// time.
fn items_with_bodies(
    conn: &rusqlite::Connection,
    path: &Path,
    rows: Vec<StoredRow>,
) -> Result<Vec<ProjectHistory>, ProjectError> {
    let err = db_error(path);
    let empty = BodyHash::of(&[]);
    // Each body with the first message that names it, which an error names.
    let mut wanted: HashMap<BodyHash, (u64, &'static str)> = HashMap::new();
    for row in &rows {
        let parts = [
            "request",
            "response",
            "original request",
            "original response",
        ];
        for (hash, part) in row.hashes().into_iter().zip(parts) {
            if let Some(hash) = hash
                && hash != empty
            {
                wanted.entry(hash).or_insert((row.item.id, part));
            }
        }
    }
    let mut loaded: HashMap<BodyHash, Body> = HashMap::with_capacity(wanted.len());
    let mut decode = |batch: Vec<(BodyHash, i64, i64, Vec<u8>)>| -> Result<(), ProjectError> {
        let decoded = par_map(
            batch,
            || (),
            |(), (hash, codec, raw_len, data)| {
                let body = decode_body(codec, raw_len, data, hash)
                    .map(|bytes| webprobe_support::body::spill(&bytes.into()));
                (hash, body)
            },
        );
        for (hash, body) in decoded {
            let body = body.map_err(|reason| {
                let (item, part) = wanted[&hash];
                ProjectError::DamagedBody {
                    path: path.to_path_buf(),
                    item,
                    part,
                    reason,
                }
            })?;
            loaded.insert(hash, body);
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
        batch.push((hash, codec, raw_len, data));
        if bytes >= BATCH_BYTES {
            decode(std::mem::take(&mut batch))?;
            bytes = 0;
        }
    }
    decode(batch)?;
    // In the order of the rows, so the first message without its body is
    // the one named.
    for row in &rows {
        let parts = [
            "request",
            "response",
            "original request",
            "original response",
        ];
        for (hash, part) in row.hashes().into_iter().zip(parts) {
            if let Some(hash) = hash
                && hash != empty
                && !loaded.contains_key(&hash)
            {
                return Err(ProjectError::MissingBody {
                    path: path.to_path_buf(),
                    item: row.item.id,
                    part,
                });
            }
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
struct Written {
    generation: String,
    /// Each history row's [`signature`], in `order`. None when the history
    /// was keyed by position (duplicate ids): such a history is rewritten
    /// whole.
    rows: Option<Vec<u64>>,
    /// The history row keys, in order.
    order: Vec<i64>,
    /// Each section's row hashes, in order.
    sections: HashMap<&'static str, Vec<RowHash>>,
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

fn hash_body(h: &mut impl Hasher, body: &webprobe_support::body::Body) {
    match body.stored_key() {
        // A stored body is never rewritten and its key is never used
        // again, so the key names its content.
        Some(key) => (1u8, key).hash(h),
        None => (0u8, &body[..]).hash(h),
    }
}

/// A value that changes when the row's saved form would.
fn signature(e: &ProjectHistory) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (e.id, e.timestamp, &e.method, &e.host, e.port, e.https).hash(&mut h);
    (&e.path, &e.status, &e.note, e.highlight, &e.item_uuid).hash(&mut h);
    (e.edited, &e.ip, e.listener_port, e.source).hash(&mut h);
    e.timing.hash(&mut h);
    hash_body(&mut h, &e.request);
    for body in [&e.response, &e.original_request, &e.original_response] {
        match body {
            Some(b) => {
                1u8.hash(&mut h);
                hash_body(&mut h, b);
            }
            None => 0u8.hash(&mut h),
        }
    }
    h.finish()
}

/// The [`signature`] of each item, worked out on all cores, in no more
/// memory than they take: they are kept.
fn signatures(history: &[ProjectHistory]) -> Vec<u64> {
    let items = history.iter().collect();
    let mut all = par_map(items, || (), |(), item| signature(item));
    all.shrink_to_fit();
    all
}

/// Row keys: the item ids when they are unique, else positions.
fn keys(history: &[ProjectHistory]) -> Vec<i64> {
    let unique = || {
        let mut seen = std::collections::HashSet::with_capacity(history.len());
        history.iter().all(|e| seen.insert(e.id))
    };
    // Recorded items are in the order of their ids, which a glance shows.
    if history.is_sorted_by(|a, b| a.id < b.id) || unique() {
        history.iter().map(|e| e.id.cast_signed()).collect()
    } else {
        (0..history.len() as i64).collect()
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
    let mut document = super::header_line(shell.version).into_bytes();
    serde_json::to_writer(&mut document, &shell)
        .map_err(|source| ProjectError::Serialize { source })?;
    drop(shell);

    let err = db_error(path);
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
    let tx = conn.transaction().map_err(&err)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history(key INTEGER PRIMARY KEY, row BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS history_order(seq INTEGER PRIMARY KEY, key INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS section_rows(section TEXT NOT NULL, hash BLOB NOT NULL,
             row BLOB NOT NULL, PRIMARY KEY(section, hash)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS section_order(section TEXT NOT NULL, seq INTEGER NOT NULL,
             hash BLOB NOT NULL, PRIMARY KEY(section, seq)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS body(hash BLOB PRIMARY KEY, codec INTEGER NOT NULL,
             raw_len INTEGER NOT NULL, data BLOB NOT NULL) WITHOUT ROWID;",
    )
    .map_err(&err)?;
    let on_disk: Option<String> = tx
        .query_row("SELECT value FROM meta WHERE key = 'generation'", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .ok()
        .and_then(|v| String::from_utf8(v).ok());
    let keys = keys(&history);
    let by_id = history
        .first()
        .is_none_or(|first| keys[0] == first.id.cast_signed());
    // Rows this process wrote and nobody has changed since can be kept.
    let mut previous = written()
        .lock()
        .remove(path)
        .filter(|w| on_disk.as_deref() == Some(w.generation.as_str()));
    // What each row is now, worked out on all cores: on a save that writes
    // little, this is most of the work.
    let signatures = by_id.then(|| signatures(&history));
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
        // The usual save only adds items at the end: the old rows then keep
        // their places, and nothing is looked up or rebuilt for them.
        let appended = previous.is_some() && keys.starts_with(old_order);
        let moved: HashMap<i64, u64> = match &known {
            Some(known) if !appended => (old_order.iter().copied())
                .zip(known.iter().copied())
                .collect(),
            _ => HashMap::new(),
        };
        let changed: Vec<bool> = match (&signatures, &known) {
            (Some(now), Some(known)) => (now.iter().enumerate())
                .map(|(at, now)| {
                    let old = if appended {
                        known.get(at)
                    } else {
                        moved.get(&keys[at])
                    };
                    old != Some(now)
                })
                .collect(),
            _ => vec![true; history.len()],
        };
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO history(key, row) VALUES (?1, ?2)")
            .map_err(&err)?;
        let mut stored_row = tx
            .prepare("SELECT row FROM history WHERE key = ?1")
            .map_err(&err)?;
        let mut bodies = BodyWriter::new(&tx).map_err(&err)?;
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
        // The bodies of the rows this save writes go in first, hashed and
        // compressed on all cores; `row` then finds each one there.
        let mut to_put: Vec<&[u8]> = Vec::new();
        for (entry, _) in history
            .iter()
            .zip(&changed)
            .filter(|(_, changed)| **changed)
        {
            to_put.push(&entry.request);
            let others = [
                &entry.response,
                &entry.original_request,
                &entry.original_response,
            ];
            to_put.extend(others.into_iter().filter_map(|body| body.as_deref()));
        }
        bodies.add_all(to_put).map_err(&err)?;
        for (at, entry) in history.iter().enumerate() {
            if !changed[at] {
                continue;
            }
            let stored = bodies.row(entry).map_err(&err)?;
            if !fresh {
                let now = stored.hashes();
                let gone = named_before(keys[at])?.into_iter();
                dropped.extend(gone.filter(|hash| !now.contains(&Some(*hash))));
            }
            let row =
                serde_json::to_vec(&stored).map_err(|source| ProjectError::Serialize { source })?;
            put.execute(rusqlite::params![keys[at], row])
                .map_err(&err)?;
        }
        if !moved.is_empty() {
            let kept: HashSet<i64> = keys.iter().copied().collect();
            let mut drop_row = tx
                .prepare("DELETE FROM history WHERE key = ?1")
                .map_err(&err)?;
            for key in moved.keys().filter(|key| !kept.contains(key)) {
                dropped.extend(named_before(*key)?);
                drop_row.execute([key]).map_err(&err)?;
            }
        }
        // Bodies no row names any more. A file this process does not know
        // (every row was just written again) is always swept, unless it had
        // none.
        if !fresh {
            drop_bodies(&tx, path, dropped)?;
        } else if !bodies.starts_empty {
            sweep_bodies(&tx, path)?;
        }
        // The order: appended to when the old one is a prefix of the new one
        // (the usual case: items are added at the end), else rewritten. A
        // save of a long history that adds a few items then writes a few
        // rows here, not one for every item.
        let from = if appended {
            old_order.len()
        } else {
            tx.execute("DELETE FROM history_order", []).map_err(&err)?;
            0
        };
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
    let generation = format!(
        "{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    );
    {
        let mut meta = tx
            .prepare("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)")
            .map_err(&err)?;
        meta.execute(rusqlite::params!["format", FORMAT.as_bytes()])
            .map_err(&err)?;
        meta.execute(rusqlite::params!["document", document])
            .map_err(&err)?;
        meta.execute(rusqlite::params!["generation", generation.as_bytes()])
            .map_err(&err)?;
    }
    tx.commit().map_err(&err)?;
    written().lock().insert(
        path.to_path_buf(),
        Written {
            generation,
            rows: signatures,
            order: keys,
            sections: section_hashes,
        },
    );
    Ok(())
}

/// Read the database at `path`.
pub fn load(path: &Path) -> Result<ProjectData, ProjectError> {
    let err = db_error(path);
    let label = path.display().to_string();
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(&err)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(&err)?;
    let meta = |key: &str| -> Option<Vec<u8>> {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .ok()
    };
    let format = meta("format");
    let with_bodies = format.as_deref() == Some(FORMAT.as_bytes());
    let with_sections = with_bodies || format.as_deref() == Some(FORMAT_2.as_bytes());
    if !with_sections && format.as_deref() != Some(FORMAT_1.as_bytes()) {
        return Err(ProjectError::NotADatabase {
            path: path.to_path_buf(),
        });
    }
    let document = meta("document").ok_or_else(|| ProjectError::NotADatabase {
        path: path.to_path_buf(),
    })?;
    let mut data = super::decode(&document, &label)?;
    // Read first and again at the end: the same both times, nobody saved to
    // the file meanwhile, and what was read is what it holds.
    let generation = meta("generation");
    let mut rows = conn
        .prepare(
            "SELECT h.row, o.seq, o.key FROM history_order o
             JOIN history h ON h.key = o.key ORDER BY o.seq",
        )
        .map_err(&err)?;
    let mut found = rows.query([]).map_err(&err)?;
    let parse = |source| ProjectError::Parse {
        label: label.clone(),
        source,
    };
    // Format 3 rows are small (no messages), so they are all read before
    // their bodies are; older rows hold their messages and go one by one.
    let mut stored: Vec<StoredRow> = Vec::new();
    let mut order: Vec<i64> = Vec::new();
    // The order's places count up from 0, as a save that adds to it expects.
    let mut in_place = true;
    while let Some(row) = found.next().map_err(&err)? {
        in_place &= row.get::<_, i64>(1).map_err(&err)? == order.len() as i64;
        order.push(row.get(2).map_err(&err)?);
        let bytes = row.get_ref(0).map_err(&err)?.as_blob().map_err(|e| {
            err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(e),
            ))
        })?;
        if with_bodies {
            stored.push(serde_json::from_slice(bytes).map_err(parse)?);
        } else {
            data.history
                .push(serde_json::from_slice(bytes).map_err(parse)?);
        }
    }
    if with_bodies {
        data.history = items_with_bodies(&conn, path, stored)?.into();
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
    let ordered: i64 = conn
        .query_row("SELECT count(*) FROM history_order", [], |r| r.get(0))
        .map_err(&err)?;
    let known = with_bodies
        && in_place
        && ordered == order.len() as i64
        && keys(&data.history) == order
        && generation.is_some()
        && meta("generation") == generation;
    if known
        && let Some(generation) = generation.and_then(|g| String::from_utf8(g).ok())
    {
        // Held as long as the process runs.
        order.shrink_to_fit();
        let by_id = (order.iter().zip(&data.history)).all(|(key, e)| *key == e.id.cast_signed());
        written().lock().insert(
            path.to_path_buf(),
            Written {
                generation,
                rows: by_id.then(|| signatures(&data.history)),
                order,
                sections,
            },
        );
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    /// row there that cannot be read does not make the save fail, and no
    /// body it may name goes.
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
        assert_eq!(body_rows(&path), 6);
    }

    #[test]
    fn a_shared_body_is_kept_until_the_last_row_that_names_it_goes() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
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

    #[test]
    fn a_missing_or_damaged_body_is_an_error_that_names_the_item() {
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
