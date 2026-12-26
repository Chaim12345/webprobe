//! On-disk layout of the team server (design §6): one directory per server,
//! one subdirectory per shared project. Slice 2 persists the uploaded
//! snapshot, the project meta and the membership, and appends one audit
//! record per mutation (§7: the trail never has a silent gap; the read
//! path lands in slice 4). The op log (`ops.log`) arrives with slice 3.

use std::collections::BTreeMap;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use webprobe_engine::project::{self, ProjectData, ProjectError};
use webprobe_support::files::write_private_atomic;
use webprobe_support::util::now_secs;

use crate::{hex_lower, random_bytes};

/// Explicit caps, named by this slice (design §6: "named in the
/// implementation slice, not invented here").
pub const MAX_PROJECTS: usize = 64;
/// Upload bodies are whole project files. 64 MiB covers ordinary projects;
/// a bigger file needs the streaming upload of a later slice, not a bigger
/// in-memory buffer (32 client threads times the cap is the memory bound).
pub const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

const META_VERSION: u32 = 1;
pub(crate) const SNAPSHOT_FILE: &str = "snapshot.json";
const META_FILE: &str = "meta.json";
const MEMBERS_FILE: &str = "members.json";
pub(crate) const AUDIT_FILE: &str = "audit.log";
/// The cross-process lock file of a project directory (#1687). It holds no
/// data: only the advisory lock on it matters.
const LOCK_FILE: &str = "project.lock";

/// An exclusive advisory lock on one project directory, held until dropped.
///
/// The server's registry mutex orders writers inside the server process,
/// but `webprobe-server member` runs in its own process and writes the same
/// files. Everything that appends an audit record or rewrites `members.json`
/// takes this lock around its read-modify-write, so two processes never
/// read the same next sequence or the same member list (#1687). Taking it
/// blocks until the other writer is done; each holder keeps it only for a
/// few small file writes. The operating system releases it when the holder
/// exits, so a crashed writer leaves nothing to clean up.
///
/// Not re-entrant: a second `lock_project` on the same directory blocks,
/// also in the same thread. The public write functions take it once and the
/// private helpers (`append_event`) expect it held.
struct ProjectLock {
    _file: std::fs::File,
}

fn lock_project(pdir: &Path) -> Result<ProjectLock, StoreError> {
    let path = pdir.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(io("open", &path))?;
    file.lock().map_err(io("lock", &path))?;
    Ok(ProjectLock { _file: file })
}

/// Per-project role (design §8): viewer reads, annotator annotates
/// (slice 3), admin also exports and manages membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Annotator,
    Admin,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectMeta {
    pub version: u32,
    pub project_id: String,
    pub created_by: String,
    pub created_at: u64,
    /// The sequence of the next audit record (§7); the op log gets its own
    /// sequence when slice 3 lands.
    pub next_audit_seq: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Members {
    version: u32,
    members: BTreeMap<String, Role>,
}

/// What an import did to the uploaded document (design D4): every dropped
/// key is named by host so the uploader can re-supply it locally.
#[derive(Debug, Serialize)]
pub struct ImportSummary {
    pub dropped_keys: Vec<String>,
    pub client_certificates: usize,
    pub history_items: usize,
    pub logger_rows: usize,
    /// Rows the server minted an identity for (D1: the server owns
    /// identity at the boundary).
    pub uuids_assigned: usize,
}

#[derive(Debug, Serialize)]
pub struct ListedProject {
    pub project_id: String,
    pub created_by: String,
    pub created_at: u64,
    pub role: Role,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse {}: {source}", .path.display())]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("project store: {0}")]
    Project(#[from] ProjectError),
    #[error("project limit reached ({0}); `webprobe-server project retire` makes room")]
    Capacity(usize),
    #[error("the op log reached its {0} byte cap; compaction lands with slice 4")]
    LogFull(u64),
    #[error("the op payload is {0} bytes, past the 64 KiB per-op cap")]
    OpTooLarge(usize),
    #[error("no such project: {0}")]
    NotFound(String),
    #[error("the shared history reached its {0} byte cap on this project")]
    HistoryFull(u64),
    #[error("the history batch is {0} bytes when stored, past what one batch may be")]
    HistoryBatchTooLarge(usize),
    #[error("the stored history batch of op {0} is missing or damaged")]
    HistoryDamaged(u64),
    /// An append failed and what it wrote could not be taken back out. The
    /// file must be read again, which repairs its end, before the next
    /// append.
    #[error("cannot write {}: {source}; the unfinished part is still in the file ({undo})", .path.display())]
    Unfinished {
        path: PathBuf,
        source: std::io::Error,
        undo: std::io::Error,
    },
    #[error(
        "{} holds an operation at byte {offset} that this version of the server cannot read; it may come from a newer version", .path.display()
    )]
    UnknownOp { path: PathBuf, offset: usize },
}

pub(crate) fn io<'a>(
    action: &'static str,
    path: &'a Path,
) -> impl Fn(std::io::Error) -> StoreError + 'a {
    move |source| StoreError::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

/// Append to a log file and flush it: all of what `write` writes, or
/// nothing. When the write or the flush fails (a full disk), the file is cut
/// back to its old length, so the next append does not land after half a
/// frame. Returns where the new bytes start.
///
/// The caller holds the lock that orders the writers of this file.
pub(crate) fn append_whole(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<u64, StoreError> {
    // Not append mode: Windows does not let such a handle cut the file.
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(io("open", path))?;
    let start = file
        .seek(std::io::SeekFrom::End(0))
        .map_err(io("read", path))?;
    let Err(source) = write(&mut file).and_then(|()| file.sync_data()) else {
        return Ok(start);
    };
    match file.set_len(start).and_then(|()| file.sync_data()) {
        Ok(()) => Err(io("write", path)(source)),
        Err(undo) => Err(StoreError::Unfinished {
            path: path.to_path_buf(),
            source,
            undo,
        }),
    }
}

pub fn projects_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("projects")
}

/// Server-generated ids are 16 random bytes as lowercase hex; anything
/// else is not a project id and must never reach a path join.
fn valid_project_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn new_project_id() -> String {
    hex_lower(&random_bytes::<16>())
}

/// A per-request correlation id for the audit record (§7 `op_id`).
fn new_op_id() -> String {
    hex_lower(&random_bytes::<8>())
}

/// Serialize `value` and atomically replace `path`, the desktop save path's
/// discipline: a unique sibling temp file, flushed, then renamed into place.
/// Only the server's user can read it.
pub(crate) fn write_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), std::io::Error> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    write_private_atomic(path, &bytes)
}

/// Design D4: the server never stores client-cert private keys. Embedded
/// key material (the `key_pem` field, or key blocks inside a combined
/// certificate PEM, exactly the #571 cleartext case) is removed; the
/// certificate entry stays, its keychain reference is the resolution path
/// (each member's client resolves it locally), and every dropped key is
/// named in the summary.
pub fn redact_import(data: &mut ProjectData) -> ImportSummary {
    let mut dropped_keys = Vec::new();
    for cert in &mut data.proxy.client_certificates {
        let mut dropped = false;
        if !cert.key_pem.is_empty() {
            cert.key_pem.clear();
            dropped = true;
        }
        if project::has_private_key(&cert.certificate_pem) {
            cert.certificate_pem = project::strip_private_keys(&cert.certificate_pem);
            dropped = true;
        }
        if dropped {
            dropped_keys.push(cert.host.clone());
        }
    }
    // The keys that read a member's Collaborator calls are theirs.
    data.collaborator.callbacks.clear();
    ImportSummary {
        dropped_keys,
        client_certificates: data.proxy.client_certificates.len(),
        history_items: data.history.len(),
        logger_rows: data.logger.len(),
        // create_project overwrites this after stamp_item_identity runs.
        uuids_assigned: 0,
    }
}

fn load_meta(pdir: &Path) -> Result<ProjectMeta, StoreError> {
    let path = pdir.join(META_FILE);
    let bytes = std::fs::read(&path).map_err(io("read", &path))?;
    serde_json::from_slice(&bytes).map_err(|source| StoreError::Parse { path, source })
}

fn load_members(pdir: &Path) -> Result<BTreeMap<String, Role>, StoreError> {
    let path = pdir.join(MEMBERS_FILE);
    let bytes = std::fs::read(&path).map_err(io("read", &path))?;
    let members: Members =
        serde_json::from_slice(&bytes).map_err(|source| StoreError::Parse { path, source })?;
    Ok(members.members)
}

/// One mutation or rejected mutation attempt for the audit trail (§7).
/// The record shape is the generic one so every later op logs through the
/// same path; None fields are omitted from the JSON line.
#[derive(Debug, Default)]
pub struct AuditEvent {
    pub user: String,
    pub op: &'static str,
    pub op_id: Option<String>,
    pub item_uuid: Option<String>,
    pub comment_uuid: Option<String>,
    pub field: Option<&'static str>,
    pub old: Option<String>,
    pub new: Option<String>,
    /// The op-log sequence this record mirrors (None for import/export and
    /// for rejected attempts, which are never sequenced).
    pub op_seq: Option<u64>,
    /// "ok" or "rejected" (R5: rejected attempts are logged like any
    /// mutation attempt, with the reason).
    pub result: &'static str,
    pub reason: Option<String>,
    /// For a record about several items (a history batch): how many, and
    /// which. Identities only, never message bytes.
    pub count: Option<u64>,
    pub item_uuids: Option<Vec<String>>,
}

impl AuditEvent {
    pub fn ok(user: &str, op: &'static str, op_id: Option<String>) -> Self {
        AuditEvent {
            user: user.to_string(),
            op,
            op_id,
            result: "ok",
            ..Default::default()
        }
    }

    pub fn rejected(user: &str, op: &'static str, reason: String) -> Self {
        AuditEvent {
            user: user.to_string(),
            op,
            result: "rejected",
            reason: Some(reason),
            ..Default::default()
        }
    }
}

/// Append one audit event for a project: the counter reconciles against
/// the log (see append_event), so import/export and op events share one
/// gap-free per-project audit sequence.
pub fn record_audit(
    data_dir: &Path,
    project_id: &str,
    event: AuditEvent,
) -> Result<(), StoreError> {
    let pdir = projects_dir(data_dir).join(project_id);
    let _lock = lock_project(&pdir)?;
    let mut meta = load_meta(&pdir)?;
    append_event(&pdir, &mut meta, &event)
}

/// What an audit query selects (design §7 read path): records after
/// `after`, by user, op and item, at most `limit`.
#[derive(Debug, Default)]
pub struct AuditQuery {
    pub after: u64,
    pub user: Option<String>,
    pub op: Option<String>,
    pub item_uuid: Option<String>,
    pub limit: usize,
    /// Only records before this sequence number.
    pub before: Option<u64>,
    /// The newest `limit` matches, not the oldest (#1471): a view that
    /// shows recent activity asks for one bounded page.
    pub newest: bool,
}

/// One page of audit records, in sequence order.
#[derive(Debug, Default)]
pub struct AuditPage {
    pub records: Vec<serde_json::Value>,
    /// The cursor for the next page (`after`), when later records match.
    pub next: Option<u64>,
    /// The cursor for the page before (`before`), when a newest-first
    /// read left earlier matches out.
    pub previous: Option<u64>,
}

/// The project's audit records that `q` selects, in sequence order, with
/// the cursor for the next page (the last record's seq) when more match,
/// or for the page before (the first record's seq) on a newest-first read.
/// A torn final line (a crash mid-append) is skipped.
pub fn read_audit(
    data_dir: &Path,
    project_id: &str,
    q: &AuditQuery,
) -> Result<AuditPage, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    // Oldest archive first, the live log last (retention moves old records
    // to archive files; a read still sees them all). An archive that is
    // gone ends the walk there: its records are no longer on this server.
    let files = audit_chain(&pdir)?.files;
    let field =
        |r: &serde_json::Value, k: &str| r.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let names_item = |r: &serde_json::Value, item: &str| {
        r.get("item_uuid").and_then(|v| v.as_str()) == Some(item)
            || r.get("item_uuids")
                .and_then(|v| v.as_array())
                .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(item)))
    };
    let mut out = std::collections::VecDeque::new();
    let mut more = false;
    let mut dropped = false;
    'files: for path in &files {
        // An archive's name says which sequences it holds, so a page read
        // with `after` past them skips the file unread.
        if archive_range(path).is_some_and(|(_, last)| last <= q.after) {
            continue;
        }
        // Read line by line: a page holds at most `limit` records however
        // long the log has grown, so a whole file is never in memory.
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io("read", path)(e)),
        };
        for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
            let line = line.map_err(io("read", path))?;
            let Ok(record) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let seq = record.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
            if seq <= q.after
                || q.before.is_some_and(|before| seq >= before)
                || q.user
                    .as_ref()
                    .is_some_and(|u| field(&record, "user").as_ref() != Some(u))
                || q.op
                    .as_ref()
                    .is_some_and(|o| field(&record, "op").as_ref() != Some(o))
                || q.item_uuid
                    .as_ref()
                    .is_some_and(|i| !names_item(&record, i))
            {
                continue;
            }
            if out.len() == q.limit {
                if !q.newest {
                    more = true;
                    break 'files;
                }
                // Keep the newest: the oldest held makes room.
                out.pop_front();
                dropped = true;
            }
            out.push_back(record);
        }
    }
    let seq_of =
        |r: Option<&serde_json::Value>| r.and_then(|r| r.get("seq")).and_then(|v| v.as_u64());
    let next = more.then(|| seq_of(out.back())).flatten();
    let previous = dropped.then(|| seq_of(out.front())).flatten();
    Ok(AuditPage {
        records: out.into(),
        next,
        previous,
    })
}

/// Grant or change a project role (the membership endpoint of a later
/// slice drives this; tests use it directly).
pub fn set_role(
    data_dir: &Path,
    project_id: &str,
    account: &str,
    role: Role,
) -> Result<(), StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let _lock = lock_project(&pdir)?;
    let mut members = load_members(&pdir)?;
    members.insert(account.to_string(), role);
    write_json_atomic(
        &pdir.join(MEMBERS_FILE),
        &Members {
            version: META_VERSION,
            members,
        },
    )
    .map_err(io("write", &pdir.join(MEMBERS_FILE)))
}

/// The user an audit record names when the server itself wrote it (the
/// record that links the live log to an archive file).
pub const SERVER_USER: &str = "(server)";
/// The op of the record that starts a live log after retention moved the
/// older records to an archive file.
pub const AUDIT_ARCHIVE_OP: &str = "audit_archive";

/// What the first chained record of a project's audit log chains from: a
/// fixed value that includes the project id, so one project's log cannot
/// pass for another's.
pub fn audit_anchor(project_id: &str) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"webprobe-team-audit-log/1\n");
    hasher.update(project_id.as_bytes());
    hex_lower(&hasher.finalize())
}

/// The SHA-256 of one audit line (without its newline), as lowercase hex:
/// what the next record carries in `prev`.
fn line_hash(line: &[u8]) -> String {
    use sha2::Digest;
    hex_lower(&sha2::Sha256::digest(line))
}

/// `audit-archive-<first seq>-<last seq>.jsonl`.
fn archive_name(first: u64, last: u64) -> String {
    format!("audit-archive-{first}-{last}.jsonl")
}

/// The sequence range an archive file's name states; `None` for any other
/// name. Also the check that a name read from a log record is an archive
/// name and nothing else before it is joined to the project directory.
fn archive_range_of_name(name: &str) -> Option<(u64, u64)> {
    let range = name
        .strip_prefix("audit-archive-")?
        .strip_suffix(".jsonl")?;
    let (first, last) = range.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(first) || !digits(last) {
        return None;
    }
    Some((first.parse().ok()?, last.parse().ok()?))
}

fn archive_range(path: &Path) -> Option<(u64, u64)> {
    archive_range_of_name(path.file_name()?.to_str()?)
}

/// The first line of a file, without its newline; `None` for a missing or
/// empty file.
fn first_line(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("read", path)(e)),
    };
    let mut line = Vec::new();
    std::io::BufRead::read_until(&mut std::io::BufReader::new(file), b'\n', &mut line)
        .map_err(io("read", path))?;
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    Ok((!line.is_empty()).then_some(line))
}

/// The archive file a log's first record names, when that record is the
/// link retention writes.
fn linked_archive(first: &[u8]) -> Option<String> {
    let record: serde_json::Value = serde_json::from_slice(first).ok()?;
    if record.get("op").and_then(|v| v.as_str()) != Some(AUDIT_ARCHIVE_OP) {
        return None;
    }
    let name = record.get("archive")?.as_str()?;
    archive_range_of_name(name).map(|_| name.to_string())
}

/// The files that hold a project's audit records.
struct AuditChain {
    /// Oldest archive first, the live log last.
    files: Vec<PathBuf>,
    /// An archive a link record names that is not in the project
    /// directory: the records before it cannot be read or verified.
    missing: Option<String>,
}

/// Follow the link records back from the live log: each log that retention
/// started names the archive that holds the records before it.
fn audit_chain(pdir: &Path) -> Result<AuditChain, StoreError> {
    let mut files = vec![pdir.join(AUDIT_FILE)];
    let mut seen = std::collections::BTreeSet::new();
    let mut missing = None;
    loop {
        let newest_unread = files.last().expect("never empty");
        let Some(name) = first_line(newest_unread)?.and_then(|line| linked_archive(&line)) else {
            break;
        };
        // A log edited to name itself or an earlier file must not loop.
        if !seen.insert(name.clone()) {
            break;
        }
        let path = pdir.join(&name);
        if !path.is_file() {
            missing = Some(name);
            break;
        }
        files.push(path);
    }
    files.reverse();
    Ok(AuditChain { files, missing })
}

/// The end of the live audit log: the last complete record's sequence and
/// the hash of its line.
#[derive(Debug, Default, PartialEq)]
struct AuditTail {
    /// 0 for an empty or missing log, and for a last line that carries no
    /// sequence.
    seq: u64,
    /// `None` for an empty or missing log.
    hash: Option<String>,
}

/// Read the tail of the live log. A torn final line (a crash mid-append:
/// bytes after the last newline) is cut off first, so the next record
/// starts on its own line and chains from the last complete one. The
/// caller holds the project lock.
fn audit_tail(path: &Path) -> Result<AuditTail, StoreError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AuditTail::default()),
        Err(e) => return Err(io("open", path)(e)),
    };
    let len = file.metadata().map_err(io("read", path))?.len();
    // Read backwards in growing steps until the buffer holds the whole
    // last complete line (or the whole file). Lines are at most a few
    // tens of kilobytes, so this is normally one read.
    let mut span: u64 = 16 * 1024;
    loop {
        let start = len.saturating_sub(span);
        file.seek(SeekFrom::Start(start))
            .map_err(io("read", path))?;
        let mut tail = Vec::with_capacity((len - start) as usize);
        file.read_to_end(&mut tail).map_err(io("read", path))?;
        let Some(end) = tail.iter().rposition(|&b| b == b'\n') else {
            if start > 0 {
                span = span.saturating_mul(4);
                continue;
            }
            // No complete line at all: whatever is there is torn.
            if len > 0 {
                file.set_len(0).map_err(io("truncate", path))?;
                file.sync_data().map_err(io("sync", path))?;
            }
            return Ok(AuditTail::default());
        };
        let line_start = match tail[..end].iter().rposition(|&b| b == b'\n') {
            Some(newline) => newline + 1,
            None if start == 0 => 0,
            None => {
                span = span.saturating_mul(4);
                continue;
            }
        };
        if end + 1 < tail.len() {
            file.set_len(start + end as u64 + 1)
                .map_err(io("truncate", path))?;
            file.sync_data().map_err(io("sync", path))?;
        }
        let line = &tail[line_start..end];
        let seq = serde_json::from_slice::<serde_json::Value>(line)
            .ok()
            .and_then(|record| record.get("seq").and_then(|s| s.as_u64()))
            .unwrap_or(0);
        return Ok(AuditTail {
            seq,
            hash: Some(line_hash(line)),
        });
    }
}

/// One audit record per mutation (§7), appended at the moment the
/// operation is sequenced.
///
/// Tamper evidence (§7, slice 5): every record carries `prev`, the SHA-256
/// of the line before it, and the first record of a log chains from
/// [`audit_anchor`]. Changing, removing or inserting a record breaks the
/// link of the record after it, which `verify_audit` reports. A log
/// written before the field existed keeps its records as they are; the
/// first new record chains from the last old line.
///
/// The §7 invariant that wins a crash is "no silent gap" (D5): the record
/// is flushed to the log BEFORE the counter is persisted, so a crash can
/// leave the counter behind but never lose a record that acknowledged a
/// mutation. The counter then reconciles against the log (the larger of
/// the two), so that crash cannot mint a duplicate seq either.
///
/// The caller holds the project's file lock (`lock_project`) from before it
/// loaded `meta` until this returns, so no other writer, in this process or
/// in the operator's `member` command, reads the same next sequence or the
/// same previous hash.
fn append_event(pdir: &Path, meta: &mut ProjectMeta, event: &AuditEvent) -> Result<(), StoreError> {
    let path = pdir.join(AUDIT_FILE);
    let tail = audit_tail(&path)?;
    let seq = meta.next_audit_seq.max(tail.seq + 1);
    let mut record = serde_json::json!({
        "seq": seq,
        "ts": now_secs(),
        "user": event.user,
        "op": event.op,
        "result": event.result,
        "prev": tail.hash.unwrap_or_else(|| audit_anchor(&meta.project_id)),
    });
    let optional = [
        ("op_id", event.op_id.as_deref()),
        ("item_uuid", event.item_uuid.as_deref()),
        ("comment_uuid", event.comment_uuid.as_deref()),
        ("field", event.field),
        ("old", event.old.as_deref()),
        ("new", event.new.as_deref()),
        ("reason", event.reason.as_deref()),
    ];
    for (key, value) in optional {
        if let Some(value) = value {
            record[key] = serde_json::Value::String(value.to_string());
        }
    }
    if let Some(op_seq) = event.op_seq {
        record["op_seq"] = serde_json::Value::from(op_seq);
    }
    if let Some(count) = event.count {
        record["count"] = serde_json::Value::from(count);
    }
    if let Some(item_uuids) = &event.item_uuids {
        record["item_uuids"] = serde_json::Value::from(item_uuids.clone());
    }
    let mut line = serde_json::to_vec(&record).map_err(|source| StoreError::Parse {
        path: path.clone(),
        source,
    })?;
    line.push(b'\n');
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(io("open", &path))?;
    file.write_all(&line).map_err(io("write", &path))?;
    file.sync_data().map_err(io("sync", &path))?;
    meta.next_audit_seq = seq + 1;
    write_json_atomic(&pdir.join(META_FILE), meta).map_err(io("write", &pdir.join(META_FILE)))
}

/// The fewest records `--audit-max-records` accepts. Every move to an
/// archive starts the live log with one link record, so a smaller cap
/// would archive on every append.
pub const MIN_AUDIT_MAX_RECORDS: u64 = 2;

/// Audit retention (§7): when the live log holds more than `max_records`
/// records, all of them move to `audit-archive-<first seq>-<last
/// seq>.jsonl` in the project directory and the live log starts again
/// with one record that names that file. Nothing is deleted. The link
/// record's `prev` is the hash of the archive's last line, the same rule
/// as every other record, so the chain runs unbroken from the archive
/// into the live log and `verify_audit` follows it across files.
///
/// Returns the archive's file name when records moved. Crash-safe: the
/// archive is complete on disk before the live log is replaced, and each
/// of the two steps is one rename. A crash between them leaves the
/// records in both files; the live log is then still the whole truth and
/// the next call archives it again under its new range.
pub fn enforce_audit_retention(
    data_dir: &Path,
    project_id: &str,
    max_records: u64,
) -> Result<Option<String>, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let max_records = max_records.max(MIN_AUDIT_MAX_RECORDS);
    let _lock = lock_project(&pdir)?;
    let path = pdir.join(AUDIT_FILE);
    let tail = audit_tail(&path)?;
    let Some(tail_hash) = tail.hash else {
        return Ok(None);
    };
    let first_seq = first_line(&path)?
        .and_then(|line| serde_json::from_slice::<serde_json::Value>(&line).ok())
        .and_then(|record| record.get("seq").and_then(|s| s.as_u64()))
        .unwrap_or(0);
    // Sequences are gap-free, so the two ends give the count without a
    // read of the whole log on every request.
    if first_seq == 0 || tail.seq < first_seq || tail.seq - first_seq < max_records {
        return Ok(None);
    }
    let name = archive_name(first_seq, tail.seq);
    let archive = pdir.join(&name);
    let live = std::fs::read(&path).map_err(io("read", &path))?;
    write_private_atomic(&archive, &live).map_err(io("write", &archive))?;
    let mut meta = load_meta(&pdir)?;
    let seq = meta.next_audit_seq.max(tail.seq + 1);
    let record = serde_json::json!({
        "seq": seq,
        "ts": now_secs(),
        "user": SERVER_USER,
        "op": AUDIT_ARCHIVE_OP,
        "result": "ok",
        "archive": name,
        "first_seq": first_seq,
        "last_seq": tail.seq,
        "prev": tail_hash,
    });
    let mut line = serde_json::to_vec(&record).map_err(|source| StoreError::Parse {
        path: path.clone(),
        source,
    })?;
    line.push(b'\n');
    write_private_atomic(&path, &line).map_err(io("write", &path))?;
    meta.next_audit_seq = seq + 1;
    write_json_atomic(&pdir.join(META_FILE), &meta).map_err(io("write", &pdir.join(META_FILE)))?;
    Ok(Some(name))
}

/// Where an audit chain is broken.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditBreak {
    /// The file name inside the project directory.
    pub file: String,
    /// The line in that file, from 1.
    pub line: u64,
    /// The record's sequence, when the line still states one.
    pub seq: Option<u64>,
    pub reason: String,
}

/// What `verify_audit` found.
#[derive(Debug, Default, PartialEq)]
pub struct AuditVerification {
    /// The files walked, oldest first (archives, then `audit.log`).
    pub files: Vec<String>,
    /// Complete records read, in all files.
    pub records: u64,
    /// Records at the start that carry no `prev` (written before tamper
    /// evidence existed). The chain does not cover their content, except
    /// that the last of them is what the first chained record chains from.
    pub unchained: u64,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    /// The hash of the last record's line. Kept somewhere the server's
    /// administrators cannot write, it is the trust anchor: a later
    /// verify with `expect_head` proves the log still contains it.
    pub head: Option<String>,
    /// The first broken link, `None` when every link holds.
    pub broken: Option<AuditBreak>,
    /// The live log ends in a partial line (a crash mid-append, or an
    /// append in flight). It is not a record and is not counted.
    pub torn_tail: bool,
    /// With `expect_head`: whether a record with that line hash is in the
    /// chain. `None` when no hash was asked for.
    pub expected_head_found: Option<bool>,
}

impl AuditVerification {
    /// Every link holds and, when a head was expected, it is in the chain.
    pub fn intact(&self) -> bool {
        self.broken.is_none() && self.expected_head_found != Some(false)
    }
}

/// Walk a project's audit log from its oldest archive to the end of the
/// live log and check every link of the hash chain (§7). Reports the first
/// broken link. `expect_head` is a head hash kept from an earlier run: the
/// walk also says whether a record with that hash is still in the chain,
/// which is what catches a log whose tail was cut off or rewritten whole
/// (a chain alone cannot: whoever can rewrite every record can recompute
/// every hash).
///
/// The project lock is held only while the files are opened, so a verify
/// of a long log does not hold up the server. Archives never change once
/// written, and an append that lands in the live log during the walk is
/// either read whole or seen as a partial last line.
pub fn verify_audit(
    data_dir: &Path,
    project_id: &str,
    expect_head: Option<&str>,
) -> Result<AuditVerification, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let (chain, opened) = {
        let _lock = lock_project(&pdir)?;
        let chain = audit_chain(&pdir)?;
        let mut opened = Vec::new();
        for path in &chain.files {
            match std::fs::File::open(path) {
                Ok(file) => opened.push((path.clone(), file)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io("read", path)(e)),
            }
        }
        (chain, opened)
    };
    let name_of = |path: &Path| {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let mut report = AuditVerification {
        files: opened.iter().map(|(path, _)| name_of(path)).collect(),
        expected_head_found: expect_head.map(|_| false),
        ..Default::default()
    };
    if let Some(name) = chain.missing {
        let first = opened.first().map(|(path, _)| name_of(path));
        report.broken = Some(AuditBreak {
            file: first.unwrap_or_else(|| AUDIT_FILE.to_string()),
            line: 1,
            seq: None,
            reason: format!(
                "this record names the archive {name}, which is not in the project directory; \
                 the records before it cannot be verified"
            ),
        });
        return Ok(report);
    }
    let anchor = audit_anchor(project_id);
    let mut previous: Option<String> = None;
    let mut chained = false;
    let last_file = opened.len().saturating_sub(1);
    for (index, (path, file)) in opened.into_iter().enumerate() {
        let mut reader = std::io::BufReader::new(file);
        let mut line_number = 0u64;
        loop {
            let mut line = Vec::new();
            let read = std::io::BufRead::read_until(&mut reader, b'\n', &mut line)
                .map_err(io("read", &path))?;
            if read == 0 {
                break;
            }
            line_number += 1;
            let broken = |seq: Option<u64>, reason: String| AuditBreak {
                file: name_of(&path),
                line: line_number,
                seq,
                reason,
            };
            if line.last() != Some(&b'\n') {
                // Only the live log can be mid-append; an archive is
                // written whole, so a partial line there is damage.
                if index == last_file {
                    report.torn_tail = true;
                } else {
                    report.broken =
                        Some(broken(None, "the file ends in a partial line".to_string()));
                }
                break;
            }
            line.pop();
            let Ok(record) = serde_json::from_slice::<serde_json::Value>(&line) else {
                report.broken = Some(broken(None, "the line is not a JSON record".to_string()));
                return Ok(report);
            };
            let seq = record.get("seq").and_then(|v| v.as_u64());
            let Some(seq_value) = seq else {
                report.broken = Some(broken(
                    None,
                    "the record has no sequence number".to_string(),
                ));
                return Ok(report);
            };
            if report.last_seq.is_some_and(|last| seq_value <= last) {
                report.broken = Some(broken(
                    seq,
                    format!(
                        "the sequence does not increase (the record before it is {})",
                        report.last_seq.unwrap_or(0)
                    ),
                ));
                return Ok(report);
            }
            match record.get("prev").and_then(|v| v.as_str()) {
                Some(prev) => {
                    let expected = previous.as_deref().unwrap_or(&anchor);
                    if prev != expected {
                        let what = if previous.is_some() {
                            "the record before it: one of the two was changed, or a record \
                             between them was removed or inserted"
                        } else {
                            "this project's anchor: the first record was changed, or records \
                             before it were removed"
                        };
                        report.broken =
                            Some(broken(seq, format!("its prev hash does not match {what}")));
                        return Ok(report);
                    }
                    chained = true;
                }
                None if chained => {
                    report.broken = Some(broken(
                        seq,
                        "the record carries no prev hash inside the chained part of the log"
                            .to_string(),
                    ));
                    return Ok(report);
                }
                None => report.unchained += 1,
            }
            let hash = line_hash(&line);
            if expect_head == Some(hash.as_str()) {
                report.expected_head_found = Some(true);
            }
            report.records += 1;
            report.first_seq.get_or_insert(seq_value);
            report.last_seq = seq;
            previous = Some(hash);
        }
        if report.broken.is_some() {
            return Ok(report);
        }
    }
    report.head = previous;
    Ok(report)
}

/// Design D1: the server owns identity at the import boundary. Every
/// history or logger row that lacks an `item_uuid` gets a fresh one; rows
/// that carry one keep it as an opaque value (it was minted by the
/// client's slice-1 build). All annotation ops address items by this id.
fn stamp_item_identity(data: &mut ProjectData) -> usize {
    let mut assigned = 0;
    for row in &mut data.history {
        if row.item_uuid.is_none() {
            row.item_uuid = Some(webprobe_support::ids::new_item_uuid());
            assigned += 1;
        }
    }
    for row in &mut data.logger {
        if row.item_uuid.is_none() {
            row.item_uuid = Some(webprobe_support::ids::new_item_uuid());
            assigned += 1;
        }
    }
    assigned
}

/// Import an uploaded project: redact (D4), store the snapshot, make the
/// uploader the first member (an admin, §8) and record the mutation.
///
/// The caller runs one import at a time: the limit is checked before the new
/// directory exists.
pub fn create_project(
    data_dir: &Path,
    account: &str,
    data: ProjectData,
) -> Result<(String, ImportSummary), StoreError> {
    create_project_with(data_dir, account, data, project::save_new)
}

/// `create_project` with the snapshot's write passed in, so a test can make
/// that one step fail.
fn create_project_with(
    data_dir: &Path,
    account: &str,
    mut data: ProjectData,
    save: impl FnOnce(&Path, &ProjectData) -> Result<(), ProjectError>,
) -> Result<(String, ImportSummary), StoreError> {
    let dir = projects_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(io("create", &dir))?;
    let count = std::fs::read_dir(&dir)
        .map_err(io("read", &dir))?
        .filter(|entry| entry.as_ref().is_ok_and(|e| e.path().is_dir()))
        .count();
    if count >= MAX_PROJECTS {
        return Err(StoreError::Capacity(MAX_PROJECTS));
    }
    let mut summary = redact_import(&mut data);
    summary.uuids_assigned = stamp_item_identity(&mut data);
    let id = new_project_id();
    let pdir = dir.join(&id);
    webprobe_support::util::private_dir(&pdir).map_err(io("create", &pdir))?;
    let filled = fill_project(&pdir, &id, account, || {
        save(&pdir.join(SNAPSHOT_FILE), &data)
    });
    if let Err(e) = filled {
        // Nobody was told the id, and what is left would count as a project.
        if let Err(left) = std::fs::remove_dir_all(&pdir) {
            tracing::error!(error = %left, project = id, "a failed import was not removed");
        }
        return Err(e);
    }
    Ok((id, summary))
}

/// Write the files of a new project into its empty directory.
fn fill_project(
    pdir: &Path,
    id: &str,
    account: &str,
    save: impl FnOnce() -> Result<(), ProjectError>,
) -> Result<(), StoreError> {
    // Nobody else knows the new id yet, but the lock is the rule for every
    // audit append, so the import takes it like any other writer.
    let _lock = lock_project(pdir)?;
    save()?;
    let mut members = BTreeMap::new();
    members.insert(account.to_string(), Role::Admin);
    write_json_atomic(
        &pdir.join(MEMBERS_FILE),
        &Members {
            version: META_VERSION,
            members,
        },
    )
    .map_err(io("write", &pdir.join(MEMBERS_FILE)))?;
    let mut meta = ProjectMeta {
        version: META_VERSION,
        project_id: id.to_string(),
        created_by: account.to_string(),
        created_at: now_secs(),
        next_audit_seq: 1,
    };
    append_event(
        pdir,
        &mut meta,
        &AuditEvent::ok(account, "import", Some(new_op_id())),
    )
}

/// Where `webprobe-server project retire` puts projects: beside
/// [`projects_dir`], so they are not served and do not count.
pub fn retired_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("retired")
}

/// Take a project out of the server's service (`project retire`): the audit
/// log records it, and the directory moves, whole, to [`retired_dir`]. Nothing
/// is deleted. Returns the new place.
///
/// Safe while the server runs: every request looks for the project's directory
/// first, and an open feed ends at its next message.
pub fn retire_project(
    data_dir: &Path,
    project_id: &str,
    operator: &str,
) -> Result<PathBuf, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let retired = retired_dir(data_dir);
    webprobe_support::util::private_dir(&retired).map_err(io("create", &retired))?;
    {
        let _lock = lock_project(&pdir)?;
        // An import that was cut off has no log to write this in.
        if pdir.join(META_FILE).exists() {
            let mut meta = load_meta(&pdir)?;
            append_event(
                &pdir,
                &mut meta,
                &AuditEvent::ok(operator, "retire", Some(new_op_id())),
            )?;
        }
        // Windows does not move a directory with an open file in it, so the
        // lock's file is closed first.
    }
    let target = retired.join(project_id);
    webprobe_support::files::replace(&pdir, &target).map_err(io("move", &pdir))?;
    Ok(target)
}

/// The directories that count towards [`MAX_PROJECTS`] and hold no project that
/// can be read, such as an import the machine went down in.
pub fn unreadable_projects(data_dir: &Path) -> Result<Vec<String>, StoreError> {
    let dir = projects_dir(data_dir);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("read", &dir)(e)),
    };
    let mut out: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().is_dir() && load_meta(&entry.path()).is_err())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    Ok(out)
}

/// The caller's role in a project, `None` when they are not a member.
pub fn role_of(
    data_dir: &Path,
    project_id: &str,
    account: &str,
) -> Result<Option<Role>, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    Ok(load_members(&pdir)?.get(account).copied())
}

/// The stored snapshot bytes. Export is byte-faithful: what the import
/// (after D4 redaction) stored is what a leaving project takes with it.
pub fn export_project(
    data_dir: &Path,
    project_id: &str,
    account: &str,
) -> Result<Vec<u8>, StoreError> {
    // The guard belongs at the path-join site, not only in role_of:
    // defense in depth for any future route that reaches export first.
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    let snapshot = pdir.join(SNAPSHOT_FILE);
    let bytes = std::fs::read(&snapshot).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            StoreError::NotFound(project_id.to_string())
        } else {
            io("read", &snapshot)(e)
        }
    })?;
    let _lock = lock_project(&pdir)?;
    let mut meta = load_meta(&pdir)?;
    append_event(
        &pdir,
        &mut meta,
        &AuditEvent::ok(account, "export", Some(new_op_id())),
    )?;
    Ok(bytes)
}

/// The projects an account is a member of, for `GET /v1/team/projects`.
pub fn list_projects(data_dir: &Path, account: &str) -> Result<Vec<ListedProject>, StoreError> {
    let dir = projects_dir(data_dir);
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(io("read", &dir)(e)),
    };
    for entry in entries.flatten() {
        let pdir = entry.path();
        if !pdir.is_dir() {
            continue;
        }
        let (meta, members) = match (load_meta(&pdir), load_members(&pdir)) {
            (Ok(meta), Ok(members)) => (meta, members),
            // A half-written project directory is skipped, not fatal to the
            // listing of every other project.
            _ => continue,
        };
        if let Some(&role) = members.get(account) {
            out.push(ListedProject {
                project_id: meta.project_id,
                created_by: meta.created_by,
                created_at: meta.created_at,
                role,
            });
        }
    }
    Ok(out)
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Annotator => "annotator",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s.to_ascii_lowercase().as_str() {
            "viewer" => Some(Role::Viewer),
            "annotator" => Some(Role::Annotator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

/// Why a membership change was refused (`webprobe-server member`).
#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{0} is the project's last admin; make another member admin first")]
    LastAdmin(String),
    #[error("{0} is not a member of this project")]
    NotMember(String),
}

/// A project's members and roles, by account name.
pub fn members(data_dir: &Path, project_id: &str) -> Result<BTreeMap<String, Role>, StoreError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()));
    }
    load_members(&pdir)
}

/// Every project on the server with its creator, newest first, for the
/// operator's `webprobe-server project list` (no membership filter).
pub fn all_projects(data_dir: &Path) -> Result<Vec<(String, String, u64)>, StoreError> {
    let dir = projects_dir(data_dir);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("read", &dir)(e)),
    };
    let mut out: Vec<(String, String, u64)> = entries
        .flatten()
        .filter_map(|entry| load_meta(&entry.path()).ok())
        .map(|m| (m.project_id, m.created_by, m.created_at))
        .collect();
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    Ok(out)
}

/// The operator's membership change (`member set` / `member remove`):
/// grants, changes or (with `role` None) removes `account`'s role, and
/// records who changed what in the project's audit log. A project always
/// keeps an admin: the last one is neither demoted nor removed.
///
/// Safe while the server runs (#1687): the project's file lock is held from
/// reading the member list to writing it, so a concurrent change or a
/// server audit append waits its turn. The audit record is written first
/// and `members.json` second, the log's rule: a failure in between leaves a
/// record, never an unrecorded role change.
pub fn change_member(
    data_dir: &Path,
    project_id: &str,
    operator: &str,
    account: &str,
    role: Option<Role>,
) -> Result<(), MemberError> {
    change_member_with(data_dir, project_id, operator, account, role, |path, m| {
        write_json_atomic(path, m)
    })
}

/// `change_member` with the `members.json` write passed in, so a test can
/// make that one step fail.
fn change_member_with(
    data_dir: &Path,
    project_id: &str,
    operator: &str,
    account: &str,
    role: Option<Role>,
    write_members: impl FnOnce(&Path, &Members) -> Result<(), std::io::Error>,
) -> Result<(), MemberError> {
    if !valid_project_id(project_id) {
        return Err(StoreError::NotFound(project_id.to_string()).into());
    }
    let pdir = projects_dir(data_dir).join(project_id);
    if !pdir.is_dir() {
        return Err(StoreError::NotFound(project_id.to_string()).into());
    }
    let _lock = lock_project(&pdir)?;
    let current = load_members(&pdir)?;
    let old = current.get(account).copied();
    if role.is_none() && old.is_none() {
        return Err(MemberError::NotMember(account.to_string()));
    }
    let admins = current.values().filter(|r| **r == Role::Admin).count();
    if old == Some(Role::Admin) && role != Some(Role::Admin) && admins == 1 {
        return Err(MemberError::LastAdmin(account.to_string()));
    }
    let mut next = current;
    match role {
        Some(role) => {
            next.insert(account.to_string(), role);
        }
        None => {
            next.remove(account);
        }
    }
    let label = |r: Option<Role>| r.map(|r| format!("{account}={}", r.as_str()));
    let op_id = new_op_id();
    let mut meta = load_meta(&pdir)?;
    append_event(
        &pdir,
        &mut meta,
        &AuditEvent {
            user: operator.to_string(),
            op: "member",
            op_id: Some(op_id.clone()),
            field: Some("role"),
            old: label(old),
            new: label(role),
            result: "ok",
            ..Default::default()
        },
    )?;
    let members_path = pdir.join(MEMBERS_FILE);
    let written = write_members(
        &members_path,
        &Members {
            version: META_VERSION,
            members: next,
        },
    );
    if let Err(source) = written {
        // The record above says the change was made and it was not. Say so
        // in the log too, under the same op_id; if this append fails as
        // well, the error returned below is still the operator's answer.
        let _ = append_event(
            &pdir,
            &mut meta,
            &AuditEvent {
                user: operator.to_string(),
                op: "member",
                op_id: Some(op_id),
                field: Some("role"),
                old: label(old),
                new: label(role),
                result: "rejected",
                reason: Some(format!(
                    "the member list could not be written, so the role did not change: {source}"
                )),
                ..Default::default()
            },
        );
        return Err(io("write", &members_path)(source).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_engine::project::{ProjectClientCertificate, ProjectHistory};

    #[test]
    fn the_operator_adds_changes_and_removes_a_member_and_the_audit_log_says_so() {
        let dir = std::env::temp_dir().join(format!("wp-team-member-{}", new_op_id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let (id, _) =
            create_project(&dir, "ana", ProjectData::new_project()).expect("create project");
        assert_eq!(all_projects(&dir).expect("list")[0].0, id);
        assert_eq!(members(&dir, &id).expect("members")["ana"], Role::Admin);

        change_member(&dir, &id, "(operator)", "boaz", Some(Role::Annotator)).expect("add");
        assert_eq!(
            role_of(&dir, &id, "boaz").expect("role"),
            Some(Role::Annotator)
        );
        // The last admin stays an admin.
        assert!(matches!(
            change_member(&dir, &id, "(operator)", "ana", Some(Role::Viewer)),
            Err(MemberError::LastAdmin(_))
        ));
        assert!(matches!(
            change_member(&dir, &id, "(operator)", "ana", None),
            Err(MemberError::LastAdmin(_))
        ));
        change_member(&dir, &id, "(operator)", "boaz", Some(Role::Admin)).expect("promote");
        change_member(&dir, &id, "(operator)", "ana", None).expect("remove ana");
        assert_eq!(role_of(&dir, &id, "ana").expect("role"), None);
        assert!(matches!(
            change_member(&dir, &id, "(operator)", "ana", None),
            Err(MemberError::NotMember(_))
        ));

        let page = read_audit(
            &dir,
            &id,
            &AuditQuery {
                op: Some("member".to_string()),
                limit: 10,
                ..Default::default()
            },
        )
        .expect("audit");
        let changes: Vec<(Option<&str>, Option<&str>)> = page
            .records
            .iter()
            .map(|r| (r["old"].as_str(), r["new"].as_str()))
            .collect();
        assert_eq!(
            changes,
            vec![
                (None, Some("boaz=annotator")),
                (Some("boaz=annotator"), Some("boaz=admin")),
                (Some("ana=admin"), None),
            ]
        );
        assert!(page.records.iter().all(|r| r["user"] == "(operator)"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_redacts_embedded_keys_and_names_them() {
        let mut data = ProjectData::new_project();
        data.proxy.client_certificates = vec![
            // #571: a cleartext key with no keychain reference.
            ProjectClientCertificate {
                host: "a.test".to_string(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n"
                    .to_string(),
                ..Default::default()
            },
            // A combined certificate+key PEM whose keychain reference is
            // the resolution path after import.
            ProjectClientCertificate {
                host: "b.test".to_string(),
                certificate_pem: concat!(
                    "-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n",
                    "-----BEGIN PRIVATE KEY-----\nDDD\n-----END PRIVATE KEY-----\n"
                )
                .to_string(),
                key_keychain: "keychain-ref-1".to_string(),
                ..Default::default()
            },
        ];
        data.collaborator
            .callbacks
            .push(webprobe_engine::project::callbacks::ProjectCallbacks {
                server: "oast.test".into(),
                correlation_id: "c".into(),
                secret: "s".into(),
                private_key: "k".into(),
                created: 0,
                reported: Vec::new(),
                waiting: Vec::new(),
            });
        let summary = redact_import(&mut data);
        assert!(data.collaborator.callbacks.is_empty());
        assert_eq!(
            summary.dropped_keys,
            vec!["a.test".to_string(), "b.test".to_string()]
        );
        assert!(data.proxy.client_certificates[0].key_pem.is_empty());
        assert!(!project::has_private_key(
            &data.proxy.client_certificates[1].certificate_pem
        ));
        assert!(
            data.proxy.client_certificates[1]
                .certificate_pem
                .contains("CERTIFICATE")
        );
        assert_eq!(
            data.proxy.client_certificates[1].key_keychain,
            "keychain-ref-1"
        );
    }

    #[test]
    fn import_stamps_missing_item_uuids_and_keeps_existing_ones() {
        let dir = crate::test_dir("store-identity");
        let mut data = ProjectData::new_project();
        let minted = webprobe_support::hist::HistEntry {
            item_uuid: Some("client-minted-id".to_string()),
            ..Default::default()
        };
        data.history.push(ProjectHistory::from_entry(&minted));
        data.history.push(ProjectHistory::from_entry(
            &webprobe_support::hist::HistEntry::default(),
        ));

        let (id, summary) = create_project(&dir, "ana", data).expect("create");
        assert_eq!(summary.history_items, 2);
        assert_eq!(summary.uuids_assigned, 1, "only the bare row is stamped");

        let stored = project::load(&projects_dir(&dir).join(&id).join(SNAPSHOT_FILE))
            .expect("stored snapshot loads");
        assert_eq!(
            stored.history[0].item_uuid.as_deref(),
            Some("client-minted-id"),
            "existing identities are kept as opaque values"
        );
        let stamped = stored.history[1].item_uuid.as_deref().expect("stamped");
        assert_eq!(stamped.len(), 36, "a server-minted uuid v7");
        assert_ne!(stamped, "client-minted-id");
    }

    #[test]
    fn create_list_export_round_trip() {
        let dir = crate::test_dir("store");
        let (id, summary) =
            create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        assert_eq!(summary.history_items, 0);
        assert!(valid_project_id(&id));

        assert_eq!(role_of(&dir, &id, "ana").expect("role"), Some(Role::Admin));
        assert_eq!(role_of(&dir, &id, "outsider").expect("role"), None);

        let listed = list_projects(&dir, "ana").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].project_id, id);
        assert_eq!(list_projects(&dir, "outsider").expect("list").len(), 0);

        let exported = export_project(&dir, &id, "ana").expect("export");
        let stored = std::fs::read(projects_dir(&dir).join(&id).join(SNAPSHOT_FILE)).expect("read");
        assert_eq!(
            exported, stored,
            "export is byte-faithful to the stored snapshot"
        );

        // The audit trail records both mutations, sequenced (§7).
        let audit_path = projects_dir(&dir).join(&id).join(AUDIT_FILE);
        let audit = std::fs::read_to_string(&audit_path).expect("audit");
        let lines: Vec<&str> = audit.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"op\":\"import\""));
        assert!(lines[1].contains("\"op\":\"export\""));
        assert!(lines[0].contains("\"seq\":1") && lines[1].contains("\"seq\":2"));
    }

    #[test]
    fn ids_that_are_not_server_generated_never_reach_the_disk() {
        let dir = crate::test_dir("store-ids");
        create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        for bad in [
            "../accounts",
            "..%2f",
            "ABC",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(
                matches!(role_of(&dir, bad, "ana"), Err(StoreError::NotFound(_))),
                "{bad}"
            );
            assert!(
                matches!(
                    export_project(&dir, bad, "ana"),
                    Err(StoreError::NotFound(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_crash_between_append_and_counter_write_cannot_duplicate_a_seq() {
        let dir = crate::test_dir("store-seq");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        // The import record (seq 1) is flushed; the crash rolled the
        // persisted counter back, so the log and meta disagree.
        let mut meta: ProjectMeta =
            serde_json::from_slice(&std::fs::read(pdir.join(META_FILE)).expect("meta"))
                .expect("parse");
        meta.next_audit_seq = 1;
        write_json_atomic(&pdir.join(META_FILE), &meta).expect("write");

        export_project(&dir, &id, "ana").expect("export");
        let audit = std::fs::read_to_string(pdir.join(AUDIT_FILE)).expect("audit");
        let seqs: Vec<u64> = audit
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).expect("json")["seq"]
                    .as_u64()
                    .expect("seq")
            })
            .collect();
        assert_eq!(seqs, vec![1, 2], "the counter reconciles against the log");
    }

    fn audit_records(pdir: &Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(pdir.join(AUDIT_FILE))
            .expect("audit")
            .lines()
            .map(|line| serde_json::from_str(line).expect("a whole record per line"))
            .collect()
    }

    fn seqs(records: &[serde_json::Value]) -> Vec<u64> {
        records
            .iter()
            .map(|r| r["seq"].as_u64().expect("seq"))
            .collect()
    }

    /// #1687: each `member set` is its own process with its own file
    /// handle on the lock; threads that each open the lock file stand in
    /// for them (the lock is per open file, not per process).
    #[test]
    fn concurrent_member_changes_lose_no_change_and_no_seq() {
        const WRITERS: usize = 8;
        const ROUNDS: usize = 5;
        let dir = crate::test_dir("store-member-race");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        std::thread::scope(|scope| {
            for w in 0..WRITERS {
                let (dir, id) = (&dir, &id);
                scope.spawn(move || {
                    for r in 0..ROUNDS {
                        let name = format!("user-{w}-{r}");
                        change_member(dir, id, "(operator)", &name, Some(Role::Viewer))
                            .expect("change");
                    }
                });
            }
        });
        let members = members(&dir, &id).expect("members");
        assert_eq!(members.len(), 1 + WRITERS * ROUNDS, "no change was lost");
        let records = audit_records(&projects_dir(&dir).join(&id));
        let expected: Vec<u64> = (1..=(1 + WRITERS * ROUNDS) as u64).collect();
        assert_eq!(seqs(&records), expected, "unique, consecutive, in order");
    }

    /// #1687: the server appends audit records (here through the calls its
    /// routes make) while the operator's command changes members.
    #[test]
    fn server_audit_appends_and_member_changes_share_one_sequence() {
        const EACH: usize = 20;
        let dir = crate::test_dir("store-audit-race");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        std::thread::scope(|scope| {
            let (dir, id) = (&dir, &id);
            scope.spawn(move || {
                for _ in 0..EACH {
                    let event = AuditEvent::ok("ana", "set_note", Some(new_op_id()));
                    record_audit(dir, id, event).expect("audit");
                }
            });
            scope.spawn(move || {
                for _ in 0..EACH {
                    export_project(dir, id, "ana").expect("export");
                }
            });
            scope.spawn(move || {
                for n in 0..EACH {
                    change_member(dir, id, "(operator)", &format!("m{n}"), Some(Role::Viewer))
                        .expect("change");
                }
            });
        });
        let records = audit_records(&projects_dir(&dir).join(&id));
        let expected: Vec<u64> = (1..=(1 + 3 * EACH) as u64).collect();
        assert_eq!(seqs(&records), expected, "unique, consecutive, in order");
        let count = |op: &str| records.iter().filter(|r| r["op"] == op).count();
        assert_eq!(
            (count("set_note"), count("export"), count("member")),
            (EACH, EACH, EACH)
        );
        assert_eq!(members(&dir, &id).expect("members").len(), 1 + EACH);
    }

    #[test]
    fn a_member_change_is_recorded_before_the_member_list_is_written() {
        let dir = crate::test_dir("store-member-order");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);

        // The record is on disk by the time the member list is written.
        let mut seen_at_write = Vec::new();
        change_member_with(
            &dir,
            &id,
            "(operator)",
            "boaz",
            Some(Role::Viewer),
            |path, m| {
                seen_at_write = audit_records(&pdir);
                write_json_atomic(path, m)
            },
        )
        .expect("change");
        assert_eq!(seen_at_write.len(), 2);
        assert_eq!(seen_at_write[1]["new"], "boaz=viewer");

        // A failed member-list write leaves the record, not a silent change.
        let failed = change_member_with(
            &dir,
            &id,
            "(operator)",
            "boaz",
            Some(Role::Admin),
            |_, _| Err(std::io::Error::other("disk full")),
        );
        assert!(matches!(
            failed,
            Err(MemberError::Store(StoreError::Io { .. }))
        ));
        assert_eq!(
            role_of(&dir, &id, "boaz").expect("role"),
            Some(Role::Viewer),
            "the role did not change"
        );
        let records = audit_records(&pdir);
        assert_eq!(seqs(&records), vec![1, 2, 3, 4]);
        assert_eq!(records[2]["new"], "boaz=admin");
        assert_eq!(records[2]["result"], "ok");
        // The follow-up says the change above did not land.
        assert_eq!(records[3]["result"], "rejected");
        assert_eq!(records[3]["op_id"], records[2]["op_id"]);
        assert!(
            records[3]["reason"]
                .as_str()
                .expect("reason")
                .contains("disk full")
        );
    }

    fn note(dir: &Path, id: &str, n: u64) {
        let mut event = AuditEvent::ok("ana", "set_highlight", Some(format!("op-{n}")));
        event.item_uuid = Some("item-a".to_string());
        event.new = Some(format!("colour-{n}"));
        record_audit(dir, id, event).expect("audit");
    }

    fn rewrite_line(path: &Path, index: usize, edit: impl FnOnce(&str) -> Option<String>) {
        let text = std::fs::read_to_string(path).expect("read");
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        match edit(&lines[index]) {
            Some(changed) => lines[index] = changed,
            None => {
                lines.remove(index);
            }
        }
        std::fs::write(path, lines.join("\n") + "\n").expect("write");
    }

    #[test]
    fn every_audit_record_chains_to_the_one_before_and_verify_finds_a_change() {
        let dir = crate::test_dir("store-chain");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        for n in 1..=4 {
            note(&dir, &id, n);
        }
        let text = std::fs::read_to_string(pdir.join(AUDIT_FILE)).expect("audit");
        let lines: Vec<&str> = text.lines().collect();
        let records = audit_records(&pdir);
        // The first record chains from the project's anchor, each later
        // one from the line before it.
        assert_eq!(records[0]["prev"], audit_anchor(&id));
        assert_ne!(audit_anchor(&id), audit_anchor(&"0".repeat(32)));
        for n in 1..records.len() {
            assert_eq!(
                records[n]["prev"],
                line_hash(lines[n - 1].as_bytes()),
                "{n}"
            );
        }

        let clean = verify_audit(&dir, &id, None).expect("verify");
        assert!(clean.intact(), "{clean:?}");
        assert_eq!(clean.records, 5);
        assert_eq!(clean.unchained, 0);
        assert_eq!((clean.first_seq, clean.last_seq), (Some(1), Some(5)));
        assert_eq!(clean.files, [AUDIT_FILE]);
        let head = clean.head.clone().expect("head");
        assert_eq!(head, line_hash(lines[4].as_bytes()));

        // A head kept from now is found in the log later, after it grew.
        note(&dir, &id, 5);
        let grown = verify_audit(&dir, &id, Some(&head)).expect("verify");
        assert!(grown.intact());
        assert_eq!(grown.expected_head_found, Some(true));
        assert_ne!(grown.head.as_deref(), Some(head.as_str()));
        let later_head = grown.head.expect("head");

        // One changed value in record 3: the record after it no longer
        // chains to it.
        let original = std::fs::read(pdir.join(AUDIT_FILE)).expect("read");
        rewrite_line(&pdir.join(AUDIT_FILE), 2, |line| {
            Some(line.replace("colour-2", "colour-9"))
        });
        let changed = verify_audit(&dir, &id, None).expect("verify");
        let broken = changed.broken.clone().expect("a broken link");
        assert!(!changed.intact());
        assert_eq!(
            (broken.file.as_str(), broken.line, broken.seq),
            (AUDIT_FILE, 4, Some(4))
        );
        assert!(changed.head.is_none(), "no head for a broken chain");

        // A removed record breaks the link of the one after it too.
        std::fs::write(pdir.join(AUDIT_FILE), &original).expect("restore");
        rewrite_line(&pdir.join(AUDIT_FILE), 2, |_| None);
        let removed = verify_audit(&dir, &id, None).expect("verify");
        assert_eq!(removed.broken.expect("broken").line, 3);

        // A changed first record no longer matches the anchor... of the
        // record after it; a changed anchor link is named as such.
        std::fs::write(pdir.join(AUDIT_FILE), &original).expect("restore");
        rewrite_line(&pdir.join(AUDIT_FILE), 0, |line| {
            Some(line.replace(&audit_anchor(&id), &"0".repeat(64)))
        });
        let unanchored = verify_audit(&dir, &id, None).expect("verify");
        let broken = unanchored.broken.expect("broken");
        assert_eq!(broken.line, 1);
        assert!(broken.reason.contains("anchor"), "{}", broken.reason);

        // Cutting the newest records off leaves a chain that still holds;
        // only the head kept elsewhere shows it.
        std::fs::write(pdir.join(AUDIT_FILE), &original).expect("restore");
        let text = String::from_utf8(original).expect("utf8");
        let kept: Vec<&str> = text.lines().take(4).collect();
        std::fs::write(pdir.join(AUDIT_FILE), kept.join("\n") + "\n").expect("cut");
        let cut = verify_audit(&dir, &id, Some(&later_head)).expect("verify");
        assert!(cut.broken.is_none());
        assert_eq!(cut.expected_head_found, Some(false));
        assert!(!cut.intact());
    }

    #[test]
    fn a_log_from_before_the_chain_still_reads_and_the_chain_starts_after_it() {
        let dir = crate::test_dir("store-chain-legacy");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        note(&dir, &id, 1);
        // What an older server wrote: the same records without `prev`.
        let old: Vec<String> = audit_records(&pdir)
            .into_iter()
            .map(|mut record| {
                record.as_object_mut().expect("object").remove("prev");
                record.to_string()
            })
            .collect();
        std::fs::write(pdir.join(AUDIT_FILE), old.join("\n") + "\n").expect("old log");

        note(&dir, &id, 2);
        note(&dir, &id, 3);
        let records = audit_records(&pdir);
        assert_eq!(seqs(&records), vec![1, 2, 3, 4]);
        assert!(records[1].get("prev").is_none());
        // The first new record pins the last old line.
        assert_eq!(records[2]["prev"], line_hash(old[1].as_bytes()));

        let report = verify_audit(&dir, &id, None).expect("verify");
        assert!(report.intact(), "{report:?}");
        assert_eq!((report.records, report.unchained), (4, 2));
        let page = read_audit(
            &dir,
            &id,
            &AuditQuery {
                limit: 10,
                ..Default::default()
            },
        )
        .expect("read");
        assert_eq!(page.records.len(), 4);

        // A record stripped of its hash inside the chained part is a break.
        rewrite_line(&pdir.join(AUDIT_FILE), 3, |line| {
            let mut record: serde_json::Value = serde_json::from_str(line).expect("json");
            record.as_object_mut().expect("object").remove("prev");
            Some(record.to_string())
        });
        let stripped = verify_audit(&dir, &id, None).expect("verify");
        assert_eq!(stripped.broken.expect("broken").line, 4);
    }

    #[test]
    fn a_torn_last_line_is_cut_off_before_the_next_record_chains() {
        let dir = crate::test_dir("store-chain-torn");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        // A record longer than one backwards read step.
        let mut long = AuditEvent::ok("ana", "add_comment", None);
        long.new = Some("x".repeat(40 * 1024));
        record_audit(&dir, &id, long).expect("audit");
        let whole = std::fs::read(pdir.join(AUDIT_FILE)).expect("read");
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(pdir.join(AUDIT_FILE))
                .expect("open");
            file.write_all(b"{\"seq\":3,\"ts\":1,\"user\":\"an")
                .expect("torn");
        }
        let during = verify_audit(&dir, &id, None).expect("verify");
        assert!(during.intact() && during.torn_tail, "{during:?}");
        assert_eq!(during.records, 2);

        note(&dir, &id, 1);
        let text = std::fs::read_to_string(pdir.join(AUDIT_FILE)).expect("read");
        assert!(
            text.as_bytes().starts_with(&whole),
            "the whole records stay"
        );
        let records = audit_records(&pdir);
        assert_eq!(seqs(&records), vec![1, 2, 3]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(records[2]["prev"], line_hash(lines[1].as_bytes()));
        let after = verify_audit(&dir, &id, None).expect("verify");
        assert!(after.intact() && !after.torn_tail, "{after:?}");
    }

    #[test]
    fn retention_moves_old_records_to_an_archive_the_chain_runs_through() {
        let dir = crate::test_dir("store-retention");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        let max = 3;
        let mut archives = Vec::new();
        for n in 1..=8 {
            note(&dir, &id, n);
            if let Some(name) = enforce_audit_retention(&dir, &id, max).expect("retain") {
                archives.push(name);
            }
            let live = audit_records(&pdir).len() as u64;
            assert!(live <= max, "the live log holds {live} records after {n}");
        }
        // import + 3 notes = seq 1-4 move, seq 5 is the link; then the
        // link + 3 notes = seq 5-8 move, seq 9 is the next link.
        assert_eq!(
            archives,
            ["audit-archive-1-4.jsonl", "audit-archive-5-8.jsonl"]
        );
        for name in &archives {
            assert!(pdir.join(name).is_file(), "{name} is kept");
        }
        let live = audit_records(&pdir);
        assert_eq!(live[0]["op"], AUDIT_ARCHIVE_OP);
        assert_eq!(live[0]["user"], SERVER_USER);
        assert_eq!(live[0]["archive"], "audit-archive-5-8.jsonl");
        assert_eq!(
            (live[0]["first_seq"].as_u64(), live[0]["last_seq"].as_u64()),
            (Some(5), Some(8))
        );
        let archived = std::fs::read_to_string(pdir.join(&archives[1])).expect("archive");
        assert_eq!(
            live[0]["prev"],
            line_hash(archived.lines().last().expect("last").as_bytes()),
            "the link record carries the archive's last hash"
        );

        // A read still sees every record once, in order, without a gap.
        let all = read_audit(
            &dir,
            &id,
            &AuditQuery {
                limit: usize::MAX,
                ..Default::default()
            },
        )
        .expect("read");
        let all_seqs = seqs(&all.records);
        assert_eq!(all_seqs, (1..=all_seqs.len() as u64).collect::<Vec<_>>());
        assert_eq!(all_seqs.len(), 1 + 8 + 2, "import, notes, two links");
        let paged = read_audit(
            &dir,
            &id,
            &AuditQuery {
                after: 6,
                limit: 2,
                ..Default::default()
            },
        )
        .expect("read");
        assert_eq!(seqs(&paged.records), vec![7, 8]);
        assert_eq!(paged.next, Some(8));
        let newest = read_audit(
            &dir,
            &id,
            &AuditQuery {
                limit: 3,
                newest: true,
                op: Some("set_highlight".to_string()),
                ..Default::default()
            },
        )
        .expect("read");
        assert_eq!(newest.records.len(), 3);

        // Verify follows the chain across all three files.
        let report = verify_audit(&dir, &id, None).expect("verify");
        assert!(report.intact(), "{report:?}");
        assert_eq!(
            report.files,
            [
                "audit-archive-1-4.jsonl",
                "audit-archive-5-8.jsonl",
                AUDIT_FILE
            ]
        );
        assert_eq!(report.records, 11);
        assert_eq!((report.first_seq, report.last_seq), (Some(1), Some(11)));

        // A change inside an archive is found, with the file named.
        let original = std::fs::read(pdir.join(&archives[0])).expect("read");
        rewrite_line(&pdir.join(&archives[0]), 1, |line| {
            Some(line.replace("colour-1", "colour-0"))
        });
        let broken = verify_audit(&dir, &id, None)
            .expect("verify")
            .broken
            .expect("broken");
        assert_eq!(
            (broken.file.as_str(), broken.line),
            ("audit-archive-1-4.jsonl", 3)
        );
        // A change to an archive's LAST record breaks the link record of
        // the file after it.
        std::fs::write(pdir.join(&archives[0]), &original).expect("restore");
        rewrite_line(&pdir.join(&archives[0]), 3, |line| {
            Some(line.replace("colour-3", "colour-0"))
        });
        let broken = verify_audit(&dir, &id, None)
            .expect("verify")
            .broken
            .expect("broken");
        assert_eq!(
            (broken.file.as_str(), broken.line),
            ("audit-archive-5-8.jsonl", 1)
        );
        std::fs::write(pdir.join(&archives[0]), &original).expect("restore");
        assert!(verify_audit(&dir, &id, None).expect("verify").intact());

        // An archive that is gone is reported, not skipped.
        std::fs::remove_file(pdir.join(&archives[0])).expect("remove");
        let report = verify_audit(&dir, &id, None).expect("verify");
        let broken = report.broken.expect("broken");
        assert!(
            broken.reason.contains("audit-archive-1-4.jsonl"),
            "{}",
            broken.reason
        );
        // The records still on the server stay readable.
        let rest = read_audit(
            &dir,
            &id,
            &AuditQuery {
                limit: usize::MAX,
                ..Default::default()
            },
        )
        .expect("read");
        assert_eq!(seqs(&rest.records), (5..=11).collect::<Vec<_>>());
    }

    #[test]
    fn retention_leaves_a_log_within_the_cap_alone_and_trusts_only_archive_names() {
        let dir = crate::test_dir("store-retention-names");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("create");
        let pdir = projects_dir(&dir).join(&id);
        note(&dir, &id, 1);
        assert_eq!(enforce_audit_retention(&dir, &id, 2).expect("retain"), None);
        assert_eq!(audit_records(&pdir).len(), 2);
        assert!(matches!(
            enforce_audit_retention(&dir, "../../etc", 2),
            Err(StoreError::NotFound(_))
        ));

        assert_eq!(
            archive_range_of_name("audit-archive-1-4.jsonl"),
            Some((1, 4))
        );
        for bad in [
            "audit-archive-1-4.jsonl/../../x",
            "../audit-archive-1-4.jsonl",
            "audit-archive--4.jsonl",
            "audit-archive-1-x.jsonl",
            "audit.log",
        ] {
            assert_eq!(archive_range_of_name(bad), None, "{bad}");
        }
        // A first record edited to name a file outside the pattern is not
        // followed.
        let forged = serde_json::json!({
            "seq": 1, "op": AUDIT_ARCHIVE_OP, "archive": "../../../etc/passwd"
        })
        .to_string();
        assert_eq!(linked_archive(forged.as_bytes()), None);
    }

    /// An import that fails leaves no directory, which would count towards the
    /// limit (#1787).
    #[test]
    fn a_failed_import_leaves_nothing_behind() {
        let dir = crate::test_dir("store-failed-import");
        let failed = create_project_with(&dir, "ana", ProjectData::new_project(), |path, _| {
            std::fs::write(path, b"half").expect("half a snapshot");
            Err(ProjectError::WriteTemporary {
                path: path.to_path_buf(),
                source: std::io::Error::other("disk full"),
            })
        });
        assert!(matches!(failed, Err(StoreError::Project(_))));
        let left = std::fs::read_dir(projects_dir(&dir)).expect("projects");
        assert_eq!(left.count(), 0);
        assert!(create_project(&dir, "ana", ProjectData::new_project()).is_ok());
    }

    /// Retiring makes room and keeps every file, the log that says who did it
    /// included (#1787).
    #[test]
    fn a_retired_project_moves_out_of_the_limit() {
        let dir = crate::test_dir("store-retire");
        let (id, _) = create_project(&dir, "ana", ProjectData::new_project()).expect("project");
        for n in 1..MAX_PROJECTS {
            std::fs::create_dir_all(projects_dir(&dir).join(format!("{n:032x}"))).expect("dir");
        }
        let full = || create_project(&dir, "ana", ProjectData::new_project());
        assert!(matches!(full(), Err(StoreError::Capacity(_))));

        let place = retire_project(&dir, &id, "(operator)").expect("retire");
        assert!(place.join(SNAPSHOT_FILE).is_file());
        let log = std::fs::read_to_string(place.join(AUDIT_FILE)).expect("log");
        assert!(log.contains("\"op\":\"retire\""), "{log}");
        assert!(matches!(
            role_of(&dir, &id, "ana"),
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            retire_project(&dir, &id, "(operator)"),
            Err(StoreError::NotFound(_))
        ));
        assert!(full().is_ok());

        // A directory without a project in it is named, and can go too.
        let empty = format!("{:032x}", 1);
        let named = unreadable_projects(&dir).expect("list");
        assert_eq!(named.len(), MAX_PROJECTS - 1);
        assert!(named.contains(&empty));
        assert!(retire_project(&dir, &empty, "(operator)").is_ok());
        assert!(retire_project(&dir, "../../x", "(operator)").is_err());
    }

    #[test]
    fn the_project_cap_is_enforced() {
        let dir = crate::test_dir("store-cap");
        for n in 0..MAX_PROJECTS {
            std::fs::create_dir_all(projects_dir(&dir).join(format!("{n:032x}"))).expect("dir");
        }
        assert!(matches!(
            create_project(&dir, "ana", ProjectData::new_project()),
            Err(StoreError::Capacity(MAX_PROJECTS))
        ));
    }
}
