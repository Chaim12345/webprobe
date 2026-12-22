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
//! A path ending in `.wpdb` is saved in this form; a file is loaded in
//! this form when it starts with SQLite's header, whatever its name.
//! The rollback journal is used (not WAL), so a closed project is a
//! single file that can be copied.

use super::{ProjectData, ProjectError, ProjectHistory};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use webprobe_support::sync::Mutex;

/// The extension that selects the database form on save.
pub const EXTENSION: &str = "wpdb";
/// Format 1: history in rows, everything else in `document`. Format 2 adds
/// the section tables; a build that knows only format 1 refuses a format 2
/// file instead of opening it with those lists empty.
const FORMAT_1: &str = "webprobe-project-db 1";
const FORMAT: &str = "webprobe-project-db 2";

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
    use std::io::Read;
    let mut head = [0u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == SQLITE_MAGIC
}

/// What this process last wrote to a database: the generation it left in
/// the file and each history row's signature by key.
struct Written {
    generation: String,
    /// None when the history was keyed by position (duplicate ids): such a
    /// history is rewritten whole.
    rows: Option<HashMap<i64, u64>>,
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
             hash BLOB NOT NULL, PRIMARY KEY(section, seq)) WITHOUT ROWID;",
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
    let mut rows: HashMap<i64, u64> = HashMap::with_capacity(history.len());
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
        for (entry, key) in history.iter().zip(&keys) {
            let sig = if by_id { signature(entry) } else { 0 };
            if known.and_then(|k| k.get(key)) != Some(&sig) || !by_id {
                let row = serde_json::to_vec(entry)
                    .map_err(|source| ProjectError::Serialize { source })?;
                put.execute(rusqlite::params![key, row]).map_err(&err)?;
            }
            rows.insert(*key, sig);
        }
        if let Some(known) = known {
            let mut drop_row = tx
                .prepare("DELETE FROM history WHERE key = ?1")
                .map_err(&err)?;
            for key in known.keys().filter(|k| !rows.contains_key(k)) {
                drop_row.execute([key]).map_err(&err)?;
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
    let with_sections = format.as_deref() == Some(FORMAT.as_bytes());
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
    while let Some(row) = found.next().map_err(&err)? {
        let bytes = row.get_ref(0).map_err(&err)?.as_blob().map_err(|e| {
            err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(e),
            ))
        })?;
        let entry: ProjectHistory =
            serde_json::from_slice(bytes).map_err(|source| ProjectError::Parse {
                label: label.clone(),
                source,
            })?;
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
}
