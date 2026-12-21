//! On-disk layout of the team server (design §6): one directory per server,
//! one subdirectory per shared project. Slice 2 persists the uploaded
//! snapshot, the project meta and the membership, and appends one audit
//! record per mutation (§7: the trail never has a silent gap; the read
//! path lands in slice 4). The op log (`ops.log`) arrives with slice 3.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use webprobe_engine::project::{self, ProjectData, ProjectError};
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
    #[error("project limit reached ({0}); export or retire a project first")]
    Capacity(usize),
    #[error("the op log reached its {0} byte cap; compaction lands with slice 4")]
    LogFull(u64),
    #[error("the op payload is {0} bytes, past the 64 KiB per-op cap")]
    OpTooLarge(usize),
    #[error("no such project: {0}")]
    NotFound(String),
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
pub(crate) fn write_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), std::io::Error> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data")
        .to_string();
    let temporary = path.with_file_name(format!(
        ".{file_name}.{}-{}.tmp",
        std::process::id(),
        hex_lower(&random_bytes::<4>())
    ));
    let write = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write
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
    let path = projects_dir(data_dir).join(project_id).join(AUDIT_FILE);
    // Read line by line: a page holds at most `limit` records however long
    // the log has grown, so the whole file is never in memory at once.
    let file = match std::fs::File::open(&path) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(io("read", &path)(e)),
    };
    let lines = file
        .map(|f| std::io::BufRead::lines(std::io::BufReader::new(f)))
        .into_iter()
        .flatten();
    let field =
        |r: &serde_json::Value, k: &str| r.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let mut out = std::collections::VecDeque::new();
    let mut more = false;
    let mut dropped = false;
    for line in lines {
        let line = line.map_err(io("read", &path))?;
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
                .is_some_and(|i| field(&record, "item_uuid").as_ref() != Some(i))
        {
            continue;
        }
        if out.len() == q.limit {
            if !q.newest {
                more = true;
                break;
            }
            // Keep the newest: the oldest held makes room.
            out.pop_front();
            dropped = true;
        }
        out.push_back(record);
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

/// The last complete record's sequence, 0 for an empty or missing log.
/// Reads only the tail; a torn final line (a crash mid-append) is skipped,
/// the same recovery the op log will take in slice 3.
fn last_audit_seq(pdir: &Path) -> u64 {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(pdir.join(AUDIT_FILE)) else {
        return 0;
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if file
        .seek(SeekFrom::Start(len.saturating_sub(8192)))
        .is_err()
    {
        return 0;
    }
    let mut tail = Vec::new();
    if file.read_to_end(&mut tail).is_err() {
        return 0;
    }
    for line in tail.split(|&b| b == b'\n').rev() {
        if line.is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_slice::<serde_json::Value>(line)
            && let Some(seq) = record.get("seq").and_then(|s| s.as_u64())
        {
            return seq;
        }
    }
    0
}

/// One audit record per mutation (§7), appended at the moment the
/// operation is sequenced. Slice 2's mutations are import and export; the
/// record shape is the generic one so later ops log through the same path.
/// Retention caps land with the op log in slice 3.
///
/// The §7 invariant that wins a crash is "no silent gap" (D5): the record
/// is flushed to the log BEFORE the counter is persisted, so a crash can
/// leave the counter behind but never lose a record that acknowledged a
/// mutation. The counter then reconciles against the log (the larger of
/// the two), so that crash cannot mint a duplicate seq either.
///
/// The caller holds the project's file lock (`lock_project`) from before it
/// loaded `meta` until this returns, so no other writer, in this process or
/// in the operator's `member` command, reads the same next sequence.
fn append_event(pdir: &Path, meta: &mut ProjectMeta, event: &AuditEvent) -> Result<(), StoreError> {
    let seq = meta.next_audit_seq.max(last_audit_seq(pdir) + 1);
    let mut record = serde_json::json!({
        "seq": seq,
        "ts": now_secs(),
        "user": event.user,
        "op": event.op,
        "result": event.result,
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
    let path = pdir.join(AUDIT_FILE);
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
pub fn create_project(
    data_dir: &Path,
    account: &str,
    mut data: ProjectData,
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
    std::fs::create_dir(&pdir).map_err(io("create", &pdir))?;
    // Nobody else knows the new id yet, but the lock is the rule for every
    // audit append, so the import takes it like any other writer.
    let _lock = lock_project(&pdir)?;
    project::save_new(&pdir.join(SNAPSHOT_FILE), &data)?;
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
        project_id: id.clone(),
        created_by: account.to_string(),
        created_at: now_secs(),
        next_audit_seq: 1,
    };
    append_event(
        &pdir,
        &mut meta,
        &AuditEvent::ok(account, "import", Some(new_op_id())),
    )?;
    Ok((id, summary))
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
        let summary = redact_import(&mut data);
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
