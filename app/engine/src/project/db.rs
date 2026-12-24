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
//! not hold yet. Settings and small tool state stay one JSON document.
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

/// Remove the body rows that no hash in `live` names.
fn sweep_bodies(
    conn: &rusqlite::Connection,
    live: &HashSet<BodyHash>,
) -> Result<(), rusqlite::Error> {
    conn.execute_batch("CREATE TEMP TABLE live_body(hash BLOB PRIMARY KEY) WITHOUT ROWID;")?;
    {
        let mut put = conn.prepare("INSERT INTO temp.live_body(hash) VALUES (?1)")?;
        for hash in live {
            put.execute(rusqlite::params![hash.0])?;
        }
    }
    conn.execute_batch(
        "DELETE FROM body WHERE hash NOT IN (SELECT hash FROM temp.live_body);
         DROP TABLE temp.live_body;",
    )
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

/// What this process knows of a history row it wrote: the signature of the
/// item and the bodies the row names.
#[derive(Clone, Copy)]
struct RowState {
    signature: u64,
    bodies: [Option<BodyHash>; 4],
}

/// What this process last wrote to a database: the generation it left in
/// the file and each history row's state.
struct Written {
    generation: String,
    /// Each history row's state, in `order`. None when the history was keyed
    /// by position (duplicate ids): such a history is rewritten whole.
    rows: Option<Vec<RowState>>,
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

/// Read one section, in order.
fn load_section<T: serde::de::DeserializeOwned>(
    conn: &rusqlite::Connection,
    path: &Path,
    label: &str,
    name: &str,
) -> Result<Vec<T>, ProjectError> {
    let err = db_error(path);
    let mut q = conn
        .prepare(
            "SELECT r.row FROM section_order o
             JOIN section_rows r ON r.section = o.section AND r.hash = o.hash
             WHERE o.section = ?1 ORDER BY o.seq",
        )
        .map_err(&err)?;
    let mut found = q.query([name]).map_err(&err)?;
    let mut out = Vec::new();
    while let Some(row) = found.next().map_err(&err)? {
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
    Ok(out)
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
    match body.stored_identity() {
        // A stored body is never rewritten and its address is never
        // reused, so the range names its content.
        Some(range) => (1u8, range).hash(h),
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
    let mut rows: Vec<RowState>;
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
        let mut moved: HashMap<i64, RowState> = HashMap::new();
        rows = match known {
            Some(known) if appended => known,
            Some(known) => {
                moved = old_order.iter().copied().zip(known).collect();
                Vec::with_capacity(history.len())
            }
            None => Vec::with_capacity(history.len()),
        };
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO history(key, row) VALUES (?1, ?2)")
            .map_err(&err)?;
        let mut bodies = BodyWriter::new(&tx).map_err(&err)?;
        // The bodies that a row replaced or deleted by this save named and
        // the row in its place does not.
        let mut dropped: Vec<BodyHash> = Vec::new();
        // What each row is now, worked out on all cores: on a save that
        // writes little, this is most of the work.
        let signatures: Vec<u64> = if by_id {
            par_map(
                history.iter().collect(),
                || (),
                |(), entry| signature(entry),
            )
        } else {
            vec![0; history.len()]
        };
        let old_row = |rows: &[RowState], at: usize| {
            if moved.is_empty() {
                rows.get(at).copied()
            } else {
                moved.get(&keys[at]).copied()
            }
        };
        let changed: Vec<bool> = (0..history.len())
            .map(|at| old_row(&rows, at).is_none_or(|old| old.signature != signatures[at]))
            .collect();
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
            if appended && !changed[at] {
                // Its state is in its place already.
                continue;
            }
            let old = old_row(&rows, at);
            let state = match old {
                Some(old) if !changed[at] => old,
                _ => {
                    let stored = bodies.row(entry).map_err(&err)?;
                    let row = serde_json::to_vec(&stored)
                        .map_err(|source| ProjectError::Serialize { source })?;
                    put.execute(rusqlite::params![keys[at], row])
                        .map_err(&err)?;
                    let now = stored.hashes();
                    if let Some(old) = old {
                        dropped.extend(
                            old.bodies
                                .iter()
                                .flatten()
                                .filter(|h| !now.iter().flatten().any(|kept| kept == *h)),
                        );
                    }
                    RowState {
                        signature: signatures[at],
                        bodies: now,
                    }
                }
            };
            match rows.get_mut(at) {
                Some(row) => *row = state,
                None => rows.push(state),
            }
        }
        if !moved.is_empty() {
            let kept: HashSet<i64> = keys.iter().copied().collect();
            let mut drop_row = tx
                .prepare("DELETE FROM history WHERE key = ?1")
                .map_err(&err)?;
            for (key, old) in moved.iter().filter(|(k, _)| !kept.contains(k)) {
                drop_row.execute([key]).map_err(&err)?;
                dropped.extend(old.bodies.iter().flatten());
            }
        }
        // Bodies no row names any more. A file this process does not know
        // (every row was just written again) is always swept. Otherwise
        // only when a replaced or deleted row named a body that no kept
        // row does, so editing a note does not rewrite the whole list of
        // hashes into the temporary table.
        if fresh || !dropped.is_empty() {
            let live: HashSet<BodyHash> = rows
                .iter()
                .flat_map(|r| r.bodies.into_iter().flatten())
                .collect();
            let empty = BodyHash::of(&[]);
            if fresh || dropped.iter().any(|h| *h != empty && !live.contains(h)) {
                sweep_bodies(&tx, &live).map_err(&err)?;
            }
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
            rows: by_id.then_some(rows),
            order: keys,
            sections: section_hashes,
        },
    );
    Ok(())
}

/// The rollback journal SQLite keeps beside the database at `path` while it
/// writes.
fn journal_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push("-journal");
    name.into()
}

/// A connection that only reads the project at `path`.
fn open_to_read(path: &Path) -> Result<rusqlite::Connection, ProjectError> {
    use rusqlite::{ErrorCode, OpenFlags};
    let err = db_error(path);
    let open = |access| {
        let conn =
            rusqlite::Connection::open_with_flags(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        Ok(conn)
    };
    let first_read = |conn: &rusqlite::Connection| {
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
    };
    let conn = open(OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(&err)?;
    // #1884: a save that was killed leaves its journal, and the first read
    // takes the half-written save back out of the file. Only a connection
    // that may write can do that, and this one says so. (The journal of a
    // save going on now is nobody's to touch, and reads work beside it.)
    let killed_save = |e: &rusqlite::Error| e.sqlite_error_code() == Some(ErrorCode::ReadOnly);
    if journal_of(path).exists() && first_read(&conn).is_err_and(|e| killed_save(&e)) {
        open(OpenFlags::SQLITE_OPEN_READ_WRITE)
            .and_then(|conn| first_read(&conn))
            .map_err(|source| ProjectError::InterruptedSave {
                path: path.to_path_buf(),
                source,
            })?;
    }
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

/// Read the database at `path`.
pub fn load(path: &Path) -> Result<ProjectData, ProjectError> {
    let err = db_error(path);
    let label = path.display().to_string();
    let conn = open_to_read(path)?;
    let meta = |key: &str| meta_value(&conn, key).map_err(&err);
    let format = meta("format")?;
    let with_bodies = format.as_deref() == Some(FORMAT.as_bytes());
    let with_sections = with_bodies || format.as_deref() == Some(FORMAT_2.as_bytes());
    if !with_sections && format.as_deref() != Some(FORMAT_1.as_bytes()) {
        return Err(ProjectError::NotADatabase {
            path: path.to_path_buf(),
        });
    }
    let document = meta("document")?.ok_or_else(|| ProjectError::NotADatabase {
        path: path.to_path_buf(),
    })?;
    let mut data = super::decode(&document, &label)?;
    let mut rows = conn
        .prepare("SELECT h.row FROM history_order o JOIN history h ON h.key = o.key ORDER BY o.seq")
        .map_err(&err)?;
    let mut found = rows.query([]).map_err(&err)?;
    let parse = |source| ProjectError::Parse {
        label: label.clone(),
        source,
    };
    // Format 3 rows are small (no messages), so they are all read before
    // their bodies are; older rows hold their messages and go one by one.
    let mut stored: Vec<StoredRow> = Vec::new();
    while let Some(row) = found.next().map_err(&err)? {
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
    if with_sections {
        macro_rules! read_section {
            ($f:ident) => {
                data.$f = load_section(&conn, path, &label, stringify!($f))?;
            };
        }
        for_each_section!(read_section);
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
