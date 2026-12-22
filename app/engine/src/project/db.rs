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
use std::io::{Read as _, Write as _};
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

/// The bytes a body row holds, and how: deflated only when that saves at
/// least a tenth, so images and compressed downloads are not made slower to
/// load for nothing.
fn encode_body(bytes: &[u8]) -> (i64, Cow<'_, [u8]>) {
    if bytes.len() >= MIN_COMPRESS {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        // Writing into a Vec does not fail; storing as is would be right
        // if it did.
        if encoder.write_all(bytes).is_ok()
            && let Ok(packed) = encoder.finish()
            && packed.len() * 10 <= bytes.len() * 9
        {
            return (CODEC_DEFLATE, Cow::Owned(packed));
        }
    }
    (CODEC_STORED, Cow::Borrowed(bytes))
}

/// The statements that add a body the file does not hold yet.
struct BodyWriter<'c> {
    has: rusqlite::Statement<'c>,
    put: rusqlite::Statement<'c>,
}

impl<'c> BodyWriter<'c> {
    fn new(conn: &'c rusqlite::Connection) -> Result<Self, rusqlite::Error> {
        Ok(Self {
            has: conn.prepare("SELECT 1 FROM body WHERE hash = ?1")?,
            put: conn.prepare(
                "INSERT OR IGNORE INTO body(hash, codec, raw_len, data) VALUES (?1, ?2, ?3, ?4)",
            )?,
        })
    }

    /// The body's hash, after writing its row if the file has none. An
    /// empty body needs no row: its hash says all there is.
    fn add(&mut self, body: &[u8]) -> Result<BodyHash, rusqlite::Error> {
        let hash = BodyHash::of(body);
        // Looked up first: a body already held is not compressed again.
        if !body.is_empty() && !self.has.exists(rusqlite::params![hash.0])? {
            let (codec, data) = encode_body(body);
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

/// The bodies of one load. Rows that name the same hash share one [`Body`].
struct BodyReader<'c> {
    get: rusqlite::Statement<'c>,
    loaded: HashMap<BodyHash, Body>,
}

impl BodyReader<'_> {
    /// The body `hash` names, checked against its key; `item` and `part`
    /// name the message in the error.
    fn body(
        &mut self,
        path: &Path,
        item: u64,
        part: &'static str,
        hash: BodyHash,
    ) -> Result<Body, ProjectError> {
        if let Some(body) = self.loaded.get(&hash) {
            return Ok(body.clone());
        }
        if hash == BodyHash::of(&[]) {
            return Ok(Body::default());
        }
        let err = db_error(path);
        let damaged = |reason: &'static str| ProjectError::DamagedBody {
            path: path.to_path_buf(),
            item,
            part,
            reason,
        };
        let mut found = self.get.query(rusqlite::params![hash.0]).map_err(&err)?;
        let Some(row) = found.next().map_err(&err)? else {
            return Err(ProjectError::MissingBody {
                path: path.to_path_buf(),
                item,
                part,
            });
        };
        let codec: i64 = row.get(0).map_err(&err)?;
        let raw_len: i64 = row.get(1).map_err(&err)?;
        let data: Vec<u8> = row.get(2).map_err(&err)?;
        let raw_len = u64::try_from(raw_len).map_err(|_| damaged("its length is negative"))?;
        let bytes = match codec {
            CODEC_STORED => data,
            CODEC_DEFLATE => {
                let mut out = Vec::new();
                // One byte past the stated length is enough to see that
                // the row is wrong, however far it would inflate.
                flate2::read::DeflateDecoder::new(data.as_slice())
                    .take(raw_len.saturating_add(1))
                    .read_to_end(&mut out)
                    .map_err(|_| damaged("it does not decompress"))?;
                out
            }
            _ => {
                return Err(damaged(
                    "it is compressed in a way this build does not know",
                ));
            }
        };
        if bytes.len() as u64 != raw_len {
            return Err(damaged("its length does not match"));
        }
        if BodyHash::of(&bytes) != hash {
            return Err(damaged("its content does not match its hash"));
        }
        let body = webprobe_support::body::spill(&bytes.into());
        self.loaded.insert(hash, body.clone());
        Ok(body)
    }

    /// The history item of a format 3 row, with its messages.
    fn item(&mut self, path: &Path, row: StoredRow) -> Result<ProjectHistory, ProjectError> {
        let mut item = row.item;
        let id = item.id;
        item.request = self.body(path, id, "request", row.request)?;
        let mut optional = |part: &'static str, hash: Option<BodyHash>| {
            hash.map(|hash| self.body(path, id, part, hash)).transpose()
        };
        item.response = optional("response", row.response)?;
        item.original_request = optional("original request", row.original_request)?;
        item.original_response = optional("original response", row.original_response)?;
        Ok(item)
    }
}

/// What this process knows of a history row it wrote: the signature of the
/// item and the bodies the row names.
#[derive(Clone, Copy)]
struct RowState {
    signature: u64,
    bodies: [Option<BodyHash>; 4],
}

/// What this process last wrote to a database: the generation it left in
/// the file and each history row's state by key.
struct Written {
    generation: String,
    /// None when the history was keyed by position (duplicate ids): such a
    /// history is rewritten whole.
    rows: Option<HashMap<i64, RowState>>,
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
    format!("{:?}", e.timing).hash(&mut h);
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
    let mut seen = std::collections::HashSet::with_capacity(history.len());
    if history.iter().all(|e| seen.insert(e.id)) {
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
    let previous = written()
        .lock()
        .remove(path)
        .filter(|w| on_disk.as_deref() == Some(w.generation.as_str()));
    let mut rows: HashMap<i64, RowState> = HashMap::with_capacity(history.len());
    {
        let known = previous
            .as_ref()
            .and_then(|w| w.rows.as_ref())
            .filter(|_| by_id);
        if known.is_none() {
            tx.execute("DELETE FROM history", []).map_err(&err)?;
        }
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO history(key, row) VALUES (?1, ?2)")
            .map_err(&err)?;
        let mut bodies = BodyWriter::new(&tx).map_err(&err)?;
        // The bodies named by rows that this save replaces or deletes.
        let mut dropped: Vec<BodyHash> = Vec::new();
        for (entry, key) in history.iter().zip(&keys) {
            let signature = if by_id { signature(entry) } else { 0 };
            let old = known.and_then(|k| k.get(key));
            let named = match old {
                Some(old) if old.signature == signature => old.bodies,
                _ => {
                    let stored = bodies.row(entry).map_err(&err)?;
                    let row = serde_json::to_vec(&stored)
                        .map_err(|source| ProjectError::Serialize { source })?;
                    put.execute(rusqlite::params![key, row]).map_err(&err)?;
                    if let Some(old) = old {
                        dropped.extend(old.bodies.iter().flatten());
                    }
                    stored.hashes()
                }
            };
            rows.insert(
                *key,
                RowState {
                    signature,
                    bodies: named,
                },
            );
        }
        if let Some(known) = known {
            let mut drop_row = tx
                .prepare("DELETE FROM history WHERE key = ?1")
                .map_err(&err)?;
            for (key, old) in known.iter().filter(|(k, _)| !rows.contains_key(k)) {
                drop_row.execute([key]).map_err(&err)?;
                dropped.extend(old.bodies.iter().flatten());
            }
        }
        // Bodies no row names any more. A file this process does not know
        // (every row was just written again) is always swept. Otherwise
        // only when a replaced or deleted row named a body that no kept
        // row does, so editing a note does not rewrite the whole list of
        // hashes into the temporary table.
        if known.is_none() || !dropped.is_empty() {
            let live: HashSet<BodyHash> = rows
                .values()
                .flat_map(|r| r.bodies.into_iter().flatten())
                .collect();
            let empty = BodyHash::of(&[]);
            if known.is_none() || dropped.iter().any(|h| *h != empty && !live.contains(h)) {
                sweep_bodies(&tx, &live).map_err(&err)?;
            }
        }
        tx.execute("DELETE FROM history_order", []).map_err(&err)?;
        let mut order = tx
            .prepare("INSERT INTO history_order(seq, key) VALUES (?1, ?2)")
            .map_err(&err)?;
        for (seq, key) in keys.iter().enumerate() {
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
    let mut rows = conn
        .prepare("SELECT h.row FROM history_order o JOIN history h ON h.key = o.key ORDER BY o.seq")
        .map_err(&err)?;
    let mut found = rows.query([]).map_err(&err)?;
    let mut bodies = if with_bodies {
        Some(BodyReader {
            get: conn
                .prepare("SELECT codec, raw_len, data FROM body WHERE hash = ?1")
                .map_err(&err)?,
            loaded: HashMap::new(),
        })
    } else {
        None
    };
    while let Some(row) = found.next().map_err(&err)? {
        let bytes = row.get_ref(0).map_err(&err)?.as_blob().map_err(|e| {
            err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(e),
            ))
        })?;
        let parse = |source| ProjectError::Parse {
            label: label.clone(),
            source,
        };
        let entry: ProjectHistory = match &mut bodies {
            Some(bodies) => {
                let stored: StoredRow = serde_json::from_slice(bytes).map_err(parse)?;
                bodies.item(path, stored)?
            }
            None => serde_json::from_slice(bytes).map_err(parse)?,
        };
        data.history.push(entry);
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
            .and_then(|w| w.rows.as_ref().map(HashMap::len));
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
            history: vec![entry(3, "a"), entry(3, "b"), entry(1, "c")],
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
            history: vec![entry(1, "")],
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
            history: vec![full.clone(), bare],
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
            history: vec![entry(1, ""), entry(2, "")],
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
            history: vec![e],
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
            history: vec![entry(1, ""), entry(2, ""), entry(3, "")],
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
            history: vec![e],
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
