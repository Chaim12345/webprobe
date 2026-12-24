//! The operation log and annotation state (design §5, §6): the op log is
//! the truth; annotation state is derived by replaying it. One writer of
//! record (the server, holding the project lock) gives the total order the
//! convergence guarantee rests on (§5.2).
//!
//! Record framing (§6, review finding R3): each record is a length-prefix,
//! a checksum and a JSON payload, flushed with fsync. Replay stops at and
//! discards a torn or corrupt tail, so a crash mid-append never aborts
//! recovery. The checksum is the first 4 bytes of the payload's SHA-256 -
//! `sha2` is already a dependency, so no new crate enters the graph for a
//! CRC. It catches torn writes, not adversaries; tamper evidence is the
//! hardening slice's hash chain (§7, R4).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webprobe_engine::project;
use webprobe_support::util::now_secs;

use crate::store::{Role, StoreError};

pub const OPS_LOG_FILE: &str = "ops.log";
/// Caps named by this slice (§6): a single op payload, one comment body,
/// one highlight value, one op id, and the log itself. Compaction (the
/// snapshot checkpoint that elides old ops) lands with the audit-retention
/// work in slice 4; until then a project whose log reaches the cap refuses
/// further ops with a 429 that names the cap.
pub const MAX_OP_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_COMMENT_BYTES: usize = 16 * 1024;
pub const MAX_HIGHLIGHT_BYTES: usize = 32;
pub const MAX_OP_ID_BYTES: usize = 128;
pub const MAX_OPS_LOG_BYTES: u64 = 256 * 1024 * 1024;
/// Live-feed queue depth per subscriber (§9): a client that falls this
/// many ops behind is disconnected and replays the gap with `since=` -
/// a slow reader must never back-pressure the writer of record.
pub const SSE_QUEUE_DEPTH: usize = 256;

const FRAME_HEAD: usize = 8; // u32 length + u32 checksum

/// An operation as a client POSTs it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpRequest {
    AddComment {
        item_uuid: String,
        op_id: String,
        body: String,
    },
    EditComment {
        item_uuid: String,
        op_id: String,
        comment_uuid: String,
        body: String,
    },
    DeleteComment {
        item_uuid: String,
        op_id: String,
        comment_uuid: String,
    },
    SetHighlight {
        item_uuid: String,
        op_id: String,
        highlight: Option<String>,
    },
}

impl OpRequest {
    pub fn op_id(&self) -> &str {
        match self {
            OpRequest::AddComment { op_id, .. }
            | OpRequest::EditComment { op_id, .. }
            | OpRequest::DeleteComment { op_id, .. }
            | OpRequest::SetHighlight { op_id, .. } => op_id,
        }
    }

    pub fn item_uuid(&self) -> &str {
        match self {
            OpRequest::AddComment { item_uuid, .. }
            | OpRequest::EditComment { item_uuid, .. }
            | OpRequest::DeleteComment { item_uuid, .. }
            | OpRequest::SetHighlight { item_uuid, .. } => item_uuid,
        }
    }

    /// Whether `other` asks for the same change, whatever the op ids are.
    pub fn same_change(&self, other: &OpRequest) -> bool {
        let of = |op: &OpRequest| match op {
            OpRequest::AddComment { body, .. } => (None, Some(body.clone())),
            OpRequest::EditComment {
                comment_uuid, body, ..
            } => (Some(comment_uuid.clone()), Some(body.clone())),
            OpRequest::DeleteComment { comment_uuid, .. } => (Some(comment_uuid.clone()), None),
            OpRequest::SetHighlight { highlight, .. } => (None, highlight.clone()),
        };
        self.name() == other.name()
            && self.item_uuid() == other.item_uuid()
            && of(self) == of(other)
    }

    pub fn name(&self) -> &'static str {
        match self {
            OpRequest::AddComment { .. } => "add_comment",
            OpRequest::EditComment { .. } => "edit_comment",
            OpRequest::DeleteComment { .. } => "delete_comment",
            OpRequest::SetHighlight { .. } => "set_highlight",
        }
    }
}

/// The sequenced form: `add_comment` carries the server-minted
/// `comment_uuid` (the server owns identity, §4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LogOp {
    AddComment {
        item_uuid: String,
        comment_uuid: String,
        body: String,
    },
    EditComment {
        item_uuid: String,
        comment_uuid: String,
        body: String,
    },
    DeleteComment {
        item_uuid: String,
        comment_uuid: String,
    },
    SetHighlight {
        item_uuid: String,
        highlight: Option<String>,
    },
    /// History items a member added after the upload (see `history`). The
    /// op carries the identities only; the items themselves are in
    /// `history.log` under this op's sequence. From this sequence on the
    /// items exist and can be annotated.
    HistoryAdded { item_uuids: Vec<String> },
}

/// One sequenced record: the op-log payload, the SSE event and the
/// idempotent-retry answer (§5.2, R2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpRecord {
    pub seq: u64,
    pub ts: u64,
    pub user: String,
    pub op_id: String,
    #[serde(flatten)]
    pub op: LogOp,
}

/// A comment object (§5.1): authored, ordered by server sequence,
/// tombstoned - never removed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Comment {
    pub comment_uuid: String,
    pub author: String,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<u64>,
    pub body: String,
    pub deleted: bool,
}

/// The annotation state of one item (§5.1): one highlight (the single
/// last-writer-wins field, as in Burp) and an ordered comment list.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Annotation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlight: Option<String>,
    // `default`: the field is left out when empty, so it must also be
    // optional to read. Without it an item with a highlight and no
    // comment made every attach fail to parse.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<Comment>,
}

/// What an applied op changes, for the audit record (§7's old/new).
#[derive(Debug, Default)]
pub struct AuditFields {
    pub item_uuid: Option<String>,
    pub comment_uuid: Option<String>,
    pub field: Option<&'static str>,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// A rejected mutation attempt (R5: audit-logged like any attempt).
#[derive(Debug)]
pub struct Rejection {
    pub status: u16,
    pub reason: String,
    // Boxed to keep the Err variant small (clippy::result_large_err);
    // field access auto-derefs at every use site.
    pub audit: Box<AuditFields>,
}

fn reject(status: u16, reason: &str, audit: AuditFields) -> Rejection {
    Rejection {
        status,
        reason: reason.to_string(),
        audit: Box::new(audit),
    }
}

/// Per-project runtime state, derived from the snapshot plus the op log.
#[derive(Default)]
pub struct ProjectRuntime {
    pub seq: u64,
    pub items: BTreeSet<String>,
    pub annotations: BTreeMap<String, Annotation>,
    /// The op log in memory, in seq order (#1376 item 1): the live feed's
    /// backlog comes from here, not from a re-read of the log file.
    /// Bounded by the op-log cap; compaction (slice 4) trims it with the
    /// file.
    pub log: Vec<OpRecord>,
    /// Idempotency index (R2): a retry returns the sequenced op instead of
    /// applying twice. It maps an op id to its seq in `log` (#1376 item 2),
    /// so it holds no second copy of the records and shrinks with the log.
    pub op_ids: HashMap<String, u64>,
    /// Live-feed subscribers (§9): each SSE connection holds a bounded
    /// queue; an overflow drops the subscriber, whose client reconnects
    /// with `since=` and replays (R2).
    pub subscribers: Vec<std::sync::mpsc::SyncSender<OpRecord>>,
    /// Where each `history_added` op's items sit in `history.log`, by op
    /// sequence. Server side only: a client's copy is empty.
    pub history_batches: BTreeMap<u64, crate::history::BatchLocation>,
}

impl ProjectRuntime {
    pub fn subscribe(&mut self) -> std::sync::mpsc::Receiver<OpRecord> {
        let (tx, rx) = std::sync::mpsc::sync_channel(SSE_QUEUE_DEPTH);
        self.subscribers.push(tx);
        rx
    }

    /// The sequenced record an op id was committed as, for an idempotent
    /// retry.
    pub fn record_for_op_id(&self, op_id: &str) -> Option<&OpRecord> {
        let seq = *self.op_ids.get(op_id)?;
        self.log
            .binary_search_by_key(&seq, |record| record.seq)
            .ok()
            .map(|index| &self.log[index])
    }

    /// The record sequenced at `seq`, while the log still holds it.
    pub fn record_for_seq(&self, seq: u64) -> Option<&OpRecord> {
        self.log
            .binary_search_by_key(&seq, |record| record.seq)
            .ok()
            .map(|index| &self.log[index])
    }

    /// Every op after `since`, or None when that range is no longer held
    /// (compacted; the client resyncs from a snapshot).
    pub fn backlog_since(&self, since: u64) -> Option<Vec<OpRecord>> {
        let oldest = self.log.first().map(|record| record.seq).unwrap_or(1);
        if since > 0 && since < oldest.saturating_sub(1) {
            return None;
        }
        let start = self.log.partition_point(|record| record.seq <= since);
        Some(self.log[start..].to_vec())
    }

    /// A subscriber-free copy of the sequenced state: the seed for a
    /// client that renders it while its feed thread owns the one live
    /// session (R2). Attaching twice - once for the state and once for
    /// the feed - loses every op sequenced between the two attaches, so
    /// the desktop attaches once and splits this way.
    pub fn state_clone(&self) -> Self {
        ProjectRuntime {
            seq: self.seq,
            items: self.items.clone(),
            annotations: self.annotations.clone(),
            // op_ids points into the log (#1376 item 2), so the copy keeps
            // the log with it.
            log: self.log.clone(),
            op_ids: self.op_ids.clone(),
            subscribers: Vec::new(),
            history_batches: self.history_batches.clone(),
        }
    }
}

/// Fold one sequenced record into the state (replay and live commit share
/// this; the log is the truth, so replay does not re-validate).
fn fold(runtime: &mut ProjectRuntime, record: &OpRecord) {
    runtime.seq = runtime.seq.max(record.seq);
    match &record.op {
        LogOp::AddComment {
            item_uuid,
            comment_uuid,
            body,
        } => {
            let annotation = runtime.annotations.entry(item_uuid.clone()).or_default();
            // Idempotent: a client-side fold can see the same record
            // twice (its own POST response, then the live feed), and
            // comment_uuid identity makes the second a no-op.
            if !annotation
                .comments
                .iter()
                .any(|c| c.comment_uuid == *comment_uuid)
            {
                annotation.comments.push(Comment {
                    comment_uuid: comment_uuid.clone(),
                    author: record.user.clone(),
                    created_at: record.ts,
                    edited_at: None,
                    body: body.clone(),
                    deleted: false,
                });
            }
        }
        LogOp::EditComment {
            item_uuid,
            comment_uuid,
            body,
        } => {
            if let Some(comment) = runtime.annotations.get_mut(item_uuid).and_then(|a| {
                a.comments
                    .iter_mut()
                    .find(|c| c.comment_uuid == *comment_uuid)
            }) && !comment.deleted
            {
                comment.body = body.clone();
                comment.edited_at = Some(record.ts);
            }
        }
        LogOp::DeleteComment {
            item_uuid,
            comment_uuid,
        } => {
            if let Some(comment) = runtime.annotations.get_mut(item_uuid).and_then(|a| {
                a.comments
                    .iter_mut()
                    .find(|c| c.comment_uuid == *comment_uuid)
            }) {
                comment.deleted = true;
            }
        }
        LogOp::SetHighlight {
            item_uuid,
            highlight,
        } => {
            runtime
                .annotations
                .entry(item_uuid.clone())
                .or_default()
                .highlight = highlight.clone();
        }
        LogOp::HistoryAdded { item_uuids } => {
            runtime.items.extend(item_uuids.iter().cloned());
        }
    }
    runtime.op_ids.insert(record.op_id.clone(), record.seq);
    if runtime.log.last().is_none_or(|last| last.seq < record.seq) {
        runtime.log.push(record.clone());
    }
}

/// Load a project's runtime: the item identities from the stored snapshot
/// (import stamped every row, D1), then the op log replayed over it.
pub fn load_runtime(pdir: &Path) -> Result<ProjectRuntime, StoreError> {
    let data = project::load(&pdir.join(crate::store::SNAPSHOT_FILE))?;
    let items = data
        .history
        .iter()
        .filter_map(|row| row.item_uuid.clone())
        .chain(data.logger.iter().filter_map(|row| row.item_uuid.clone()))
        .collect();
    let mut runtime = ProjectRuntime {
        items,
        ..Default::default()
    };
    let mut history_ops = BTreeSet::new();
    for record in replay_ops(pdir)? {
        if matches!(record.op, LogOp::HistoryAdded { .. }) {
            history_ops.insert(record.seq);
        }
        fold(&mut runtime, &record);
    }
    runtime.history_batches = crate::history::index_log(pdir, &history_ops)?;
    Ok(runtime)
}

/// Frame and append one record, fsynced before the call returns (§6).
/// Refuses once the log reaches the named cap. After an error the log is
/// as it was, except for [`StoreError::Unfinished`].
pub fn append_op(pdir: &Path, record: &OpRecord) -> Result<(), StoreError> {
    let payload = serde_json::to_vec(record).map_err(|source| StoreError::Parse {
        path: pdir.join(OPS_LOG_FILE),
        source,
    })?;
    // The framer enforces its own cap: validate caps the fields, but the
    // record also carries user and op_id, and replay rejects an oversize
    // frame - so an oversize write here would poison every future replay.
    if payload.len() > MAX_OP_PAYLOAD_BYTES {
        return Err(StoreError::OpTooLarge(payload.len()));
    }
    let path = pdir.join(OPS_LOG_FILE);
    let current = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if current + (FRAME_HEAD + payload.len()) as u64 > MAX_OPS_LOG_BYTES {
        return Err(StoreError::LogFull(MAX_OPS_LOG_BYTES));
    }
    let mut frame = Vec::with_capacity(FRAME_HEAD + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&Sha256::digest(&payload)[..4]);
    frame.extend_from_slice(&payload);
    crate::store::append_whole(&path, |file| file.write_all(&frame)).map(|_| ())
}

/// The payload of the frame at `offset`, when a whole frame with the right
/// checksum starts there.
fn frame_at(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let rest = bytes.get(offset..)?;
    let (head, rest) = rest.split_at_checked(FRAME_HEAD)?;
    let len = u32::from_le_bytes(head[..4].try_into().expect("4")) as usize;
    if len > MAX_OP_PAYLOAD_BYTES {
        return None;
    }
    let payload = rest.get(..len)?;
    (Sha256::digest(payload)[..4] == head[4..]).then_some(payload)
}

/// The records of a log and the end of the last one, or the offset of a
/// whole frame whose operation this version does not know.
///
/// Bytes that are no frame are passed over when whole frames follow them:
/// earlier versions could leave half a frame behind a failed write and
/// append after it, and those later ops were accepted (#1784).
fn parse_ops(bytes: &[u8]) -> Result<(Vec<OpRecord>, usize), usize> {
    let mut records = Vec::new();
    let mut end = 0;
    while let Some((offset, payload)) =
        (end..bytes.len()).find_map(|offset| Some((offset, frame_at(bytes, offset)?)))
    {
        records.push(serde_json::from_slice(payload).map_err(|_| offset)?);
        end = offset + FRAME_HEAD + payload.len();
    }
    Ok((records, end))
}

/// Replay the log: every complete record in order. A torn or corrupt tail
/// (a crash mid-append) is truncated away, so recovery never aborts (R3).
/// An operation this version does not know is no such tail: the project is
/// refused and the log stays as it is, since a newer server wrote it.
/// Only called with the registry lock held (load_runtime), where a torn
/// tail is a crash remnant, never an in-flight append.
pub fn replay_ops(pdir: &Path) -> Result<Vec<OpRecord>, StoreError> {
    let path = pdir.join(OPS_LOG_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(crate::store::io("read", &path)(e)),
    };
    let (records, end) = parse_ops(&bytes).map_err(|offset| StoreError::UnknownOp {
        path: path.clone(),
        offset,
    })?;
    if end < bytes.len() {
        // Discard the torn tail so the next append starts clean.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(crate::store::io("open", &path))?;
        file.set_len(end as u64)
            .map_err(crate::store::io("truncate", &path))?;
        file.sync_data().map_err(crate::store::io("sync", &path))?;
    }
    Ok(records)
}

/// Validate an op against the state (pure; nothing mutates). The idempotent
/// retry check belongs to the caller and runs first (R2: a retried op
/// returns its sequenced copy even when the op would now be rejected).
pub fn validate(
    runtime: &ProjectRuntime,
    role: Role,
    user: &str,
    request: &OpRequest,
) -> Result<(LogOp, AuditFields), Rejection> {
    let base = AuditFields {
        item_uuid: Some(request.item_uuid().to_string()),
        ..Default::default()
    };
    if !runtime.items.contains(request.item_uuid()) {
        return Err(reject(404, "no such item in this project", base));
    }
    let may_touch = |comment: &Comment| comment.author == user || role == Role::Admin;
    match request {
        OpRequest::AddComment { body, .. } => {
            if body.len() > MAX_COMMENT_BYTES {
                return Err(reject(400, "comment exceeds the 16 KiB cap", base));
            }
            let comment_uuid = webprobe_support::ids::new_item_uuid();
            let op = LogOp::AddComment {
                item_uuid: request.item_uuid().to_string(),
                comment_uuid: comment_uuid.clone(),
                body: body.clone(),
            };
            let audit = AuditFields {
                comment_uuid: Some(comment_uuid),
                field: Some("comment"),
                new: Some(body.clone()),
                ..base
            };
            Ok((op, audit))
        }
        OpRequest::EditComment {
            comment_uuid, body, ..
        } => {
            let Some(comment) = find_comment(runtime, request.item_uuid(), comment_uuid) else {
                return Err(reject(404, "no such comment on this item", base));
            };
            let audit = AuditFields {
                comment_uuid: Some(comment_uuid.clone()),
                field: Some("comment"),
                old: Some(comment.body.clone()),
                ..base
            };
            // Tombstone wins (R5): no edit after a delete, no resurrection.
            if comment.deleted {
                return Err(reject(409, "the comment is deleted; tombstone wins", audit));
            }
            if !may_touch(comment) {
                return Err(reject(
                    403,
                    "only the author or an admin may edit a comment",
                    audit,
                ));
            }
            if body.len() > MAX_COMMENT_BYTES {
                return Err(reject(400, "comment exceeds the 16 KiB cap", audit));
            }
            let mut audit = audit;
            audit.new = Some(body.clone());
            Ok((
                LogOp::EditComment {
                    item_uuid: request.item_uuid().to_string(),
                    comment_uuid: comment_uuid.clone(),
                    body: body.clone(),
                },
                audit,
            ))
        }
        OpRequest::DeleteComment { comment_uuid, .. } => {
            let Some(comment) = find_comment(runtime, request.item_uuid(), comment_uuid) else {
                return Err(reject(404, "no such comment on this item", base));
            };
            let audit = AuditFields {
                comment_uuid: Some(comment_uuid.clone()),
                field: Some("comment"),
                old: Some(comment.body.clone()),
                ..base
            };
            if comment.deleted {
                return Err(reject(409, "the comment is already deleted", audit));
            }
            if !may_touch(comment) {
                return Err(reject(
                    403,
                    "only the author or an admin may delete a comment",
                    audit,
                ));
            }
            Ok((
                LogOp::DeleteComment {
                    item_uuid: request.item_uuid().to_string(),
                    comment_uuid: comment_uuid.clone(),
                },
                audit,
            ))
        }
        OpRequest::SetHighlight { highlight, .. } => {
            if highlight
                .as_ref()
                .is_some_and(|h| h.len() > MAX_HIGHLIGHT_BYTES)
            {
                return Err(reject(400, "highlight exceeds the 32 byte cap", base));
            }
            let old = runtime
                .annotations
                .get(request.item_uuid())
                .and_then(|a| a.highlight.clone());
            Ok((
                LogOp::SetHighlight {
                    item_uuid: request.item_uuid().to_string(),
                    highlight: highlight.clone(),
                },
                AuditFields {
                    field: Some("highlight"),
                    old,
                    new: highlight.clone(),
                    ..base
                },
            ))
        }
    }
}

fn find_comment<'a>(
    runtime: &'a ProjectRuntime,
    item_uuid: &str,
    comment_uuid: &str,
) -> Option<&'a Comment> {
    runtime
        .annotations
        .get(item_uuid)?
        .comments
        .iter()
        .find(|c| c.comment_uuid == comment_uuid)
}

/// Build the sequenced record for a validated op (§5.2: assign the
/// sequence, then append to the log, then apply).
pub fn sequence(runtime: &ProjectRuntime, user: &str, op_id: &str, op: LogOp) -> OpRecord {
    OpRecord {
        seq: runtime.seq + 1,
        ts: now_secs(),
        user: user.to_string(),
        op_id: op_id.to_string(),
        op,
    }
}

/// Fold an appended record into the state (call only after append_op
/// fsynced: the log is written before the state moves) and broadcast it
/// to the live feed. A full or dead subscriber queue drops that
/// subscriber: its client reconnects with `since=` and replays (R2).
pub fn commit(runtime: &mut ProjectRuntime, record: &OpRecord) {
    fold(runtime, record);
    runtime
        .subscribers
        .retain(|tx| tx.try_send(record.clone()).is_ok());
}

pub fn ops_log_path(pdir: &Path) -> PathBuf {
    pdir.join(OPS_LOG_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime_with_item() -> ProjectRuntime {
        ProjectRuntime {
            items: BTreeSet::from(["item-1".to_string()]),
            ..Default::default()
        }
    }

    fn add(body: &str) -> OpRequest {
        OpRequest::AddComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            body: body.to_string(),
        }
    }

    fn apply_one(
        runtime: &mut ProjectRuntime,
        role: Role,
        user: &str,
        request: &OpRequest,
    ) -> OpRecord {
        let (op, _audit) = validate(runtime, role, user, request).expect("valid");
        let record = sequence(runtime, user, request.op_id(), op);
        commit(runtime, &record);
        record
    }

    #[test]
    fn an_annotation_with_only_a_highlight_round_trips() {
        let annotation = Annotation {
            highlight: Some("red".to_string()),
            comments: Vec::new(),
        };
        let json = serde_json::to_string(&annotation).expect("json");
        assert_eq!(json, r#"{"highlight":"red"}"#);
        assert_eq!(
            serde_json::from_str::<Annotation>(&json).expect("parse"),
            annotation
        );
    }

    #[test]
    fn a_history_op_makes_its_items_known_and_round_trips() {
        let mut runtime = runtime_with_item();
        let record = OpRecord {
            seq: 1,
            ts: 5,
            user: "ana".to_string(),
            op_id: "push-1".to_string(),
            op: LogOp::HistoryAdded {
                item_uuids: vec!["new-1".to_string(), "new-2".to_string()],
            },
        };
        let json = serde_json::to_string(&record).expect("json");
        assert!(json.contains(r#""op":"history_added""#), "{json}");
        assert_eq!(
            serde_json::from_str::<OpRecord>(&json).expect("parse"),
            record
        );
        commit(&mut runtime, &record);
        assert_eq!(runtime.seq, 1);
        assert!(runtime.items.contains("new-1") && runtime.items.contains("new-2"));
        assert_eq!(runtime.record_for_op_id("push-1"), Some(&record));
        assert_eq!(runtime.record_for_seq(1), Some(&record));
        // The new item takes annotations from here on.
        let highlight = OpRequest::SetHighlight {
            item_uuid: "new-2".to_string(),
            op_id: "h-1".to_string(),
            highlight: Some("red".to_string()),
        };
        assert!(validate(&runtime, Role::Annotator, "bo", &highlight).is_ok());
    }

    #[test]
    fn the_log_round_trips_and_a_torn_tail_is_discarded() {
        let dir = crate::test_dir("ops-log");
        let mut runtime = runtime_with_item();
        let first = apply_one(&mut runtime, Role::Admin, "ana", &add("one"));
        let second = apply_one(&mut runtime, Role::Admin, "ana", &add("two"));
        append_op(&dir, &first).expect("append");
        append_op(&dir, &second).expect("append");
        assert_eq!(replay_ops(&dir).expect("replay"), vec![first, second]);

        // A crash mid-append leaves a partial frame; replay stops at it and
        // truncates, so the next append starts clean (R3).
        let path = ops_log_path(&dir);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.write_all(&[9u8, 0, 0, 0, 1, 2]).expect("torn");
        drop(file);
        let good_len = std::fs::metadata(&path).expect("meta").len() - 6;
        let replayed = replay_ops(&dir).expect("replay");
        assert_eq!(replayed.len(), 2);
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), good_len);

        // A corrupted payload fails its checksum the same way.
        let third = apply_one(&mut runtime, Role::Admin, "ana", &add("three"));
        append_op(&dir, &third).expect("append");
        let mut bytes = std::fs::read(&path).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).expect("write");
        assert_eq!(replay_ops(&dir).expect("replay").len(), 2);
    }

    /// A disk that is full halfway through a frame, and then is not (#1784).
    #[test]
    fn a_failed_append_does_not_cost_the_ops_after_it() {
        let dir = crate::test_dir("ops-half-write");
        let path = ops_log_path(&dir);
        let mut runtime = runtime_with_item();
        let first = apply_one(&mut runtime, Role::Admin, "ana", &add("one"));
        let second = apply_one(&mut runtime, Role::Admin, "ana", &add("two"));
        append_op(&dir, &first).expect("append");
        let good_len = std::fs::metadata(&path).expect("meta").len();
        let half = [200u8, 0, 0, 0, 1, 2, 3, 4, b'{', b'"'];
        let failed = crate::store::append_whole(&path, |file| {
            file.write_all(&half)?;
            Err(std::io::ErrorKind::StorageFull.into())
        });
        assert!(
            matches!(failed, Err(StoreError::Io { .. })),
            "{failed:?}: the file was cut back"
        );
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), good_len);
        append_op(&dir, &second).expect("append");
        let both = vec![first, second];
        assert_eq!(replay_ops(&dir).expect("replay"), both);

        // A log that an earlier version left with half a frame in it, and
        // accepted ops after that.
        let whole = std::fs::read(&path).expect("read");
        let (one, two) = whole.split_at(good_len as usize);
        std::fs::write(&path, [one, &half, two].concat()).expect("write");
        assert_eq!(replay_ops(&dir).expect("replay"), both);
    }

    /// An older server must not cut a newer server's log at the first
    /// operation it does not know (#1784).
    #[test]
    fn an_unknown_op_is_refused_and_the_log_is_left_alone() {
        let dir = crate::test_dir("ops-unknown");
        let path = ops_log_path(&dir);
        append_op(&dir, &highlight_record(1)).expect("append");
        let known_len = std::fs::metadata(&path).expect("meta").len() as usize;
        let payload = br#"{"seq":2,"ts":1,"user":"ana","op_id":"op-2","op":"from_the_future"}"#;
        let mut bytes = std::fs::read(&path).expect("read");
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&Sha256::digest(payload)[..4]);
        bytes.extend_from_slice(payload);
        std::fs::write(&path, &bytes).expect("write");

        match replay_ops(&dir) {
            Err(StoreError::UnknownOp { offset, .. }) => assert_eq!(offset, known_len),
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&path).expect("read"), bytes);
    }

    #[test]
    fn add_edit_delete_and_tombstone_wins() {
        let mut runtime = runtime_with_item();
        let added = apply_one(&mut runtime, Role::Annotator, "ana", &add("first draft"));
        let LogOp::AddComment { comment_uuid, .. } = &added.op else {
            panic!("add_comment");
        };
        let comment_uuid = comment_uuid.clone();

        // The author edits.
        let edit = OpRequest::EditComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.clone(),
            body: "final".to_string(),
        };
        apply_one(&mut runtime, Role::Annotator, "ana", &edit);
        let annotation = &runtime.annotations["item-1"];
        assert_eq!(annotation.comments[0].body, "final");
        assert!(annotation.comments[0].edited_at.is_some());

        // Another annotator may not edit or delete it; an admin may.
        let stranger_edit = OpRequest::EditComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.clone(),
            body: "hijack".to_string(),
        };
        let rejection =
            validate(&runtime, Role::Annotator, "bo", &stranger_edit).expect_err("not the author");
        assert_eq!(rejection.status, 403);

        let delete = OpRequest::DeleteComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.clone(),
        };
        assert_eq!(
            validate(&runtime, Role::Annotator, "bo", &delete)
                .expect_err("not the author")
                .status,
            403
        );
        apply_one(&mut runtime, Role::Admin, "root", &delete);
        assert!(runtime.annotations["item-1"].comments[0].deleted);

        // R5: a later edit is rejected, and re-deleting is rejected.
        let after_delete = OpRequest::EditComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.clone(),
            body: "resurrect".to_string(),
        };
        let rejection =
            validate(&runtime, Role::Admin, "root", &after_delete).expect_err("tombstone wins");
        assert_eq!(rejection.status, 409);
        let again = OpRequest::DeleteComment {
            item_uuid: "item-1".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid,
        };
        assert_eq!(
            validate(&runtime, Role::Admin, "root", &again)
                .expect_err("already deleted")
                .status,
            409
        );
    }

    #[test]
    fn highlight_is_last_writer_wins_and_unknown_items_are_rejected() {
        let mut runtime = runtime_with_item();
        apply_one(
            &mut runtime,
            Role::Annotator,
            "ana",
            &OpRequest::SetHighlight {
                item_uuid: "item-1".to_string(),
                op_id: webprobe_support::ids::new_item_uuid(),
                highlight: Some("red".to_string()),
            },
        );
        apply_one(
            &mut runtime,
            Role::Annotator,
            "bo",
            &OpRequest::SetHighlight {
                item_uuid: "item-1".to_string(),
                op_id: webprobe_support::ids::new_item_uuid(),
                highlight: Some("blue".to_string()),
            },
        );
        assert_eq!(
            runtime.annotations["item-1"].highlight.as_deref(),
            Some("blue")
        );

        let ghost = OpRequest::SetHighlight {
            item_uuid: "no-such-item".to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            highlight: None,
        };
        assert_eq!(
            validate(&runtime, Role::Annotator, "ana", &ghost)
                .expect_err("unknown item")
                .status,
            404
        );
    }

    #[test]
    fn a_retry_with_the_same_op_id_returns_the_sequenced_op() {
        let mut runtime = runtime_with_item();
        let request = add("once");
        let record = apply_one(&mut runtime, Role::Annotator, "ana", &request);
        // The caller checks the idempotency index before validating.
        let replayed = runtime.record_for_op_id(request.op_id()).expect("indexed");
        assert_eq!(*replayed, record);
        assert_eq!(runtime.annotations["item-1"].comments.len(), 1);
    }

    #[test]
    fn the_backlog_and_retries_come_from_the_in_memory_log() {
        let mut runtime = runtime_with_item();
        let first = apply_one(&mut runtime, Role::Annotator, "ana", &add("one"));
        let second = apply_one(&mut runtime, Role::Annotator, "ana", &add("two"));
        assert_eq!(
            runtime.backlog_since(0),
            Some(vec![first.clone(), second.clone()])
        );
        assert_eq!(runtime.backlog_since(first.seq), Some(vec![second.clone()]));
        assert_eq!(runtime.backlog_since(second.seq), Some(Vec::new()));
        assert_eq!(runtime.record_for_op_id(&second.op_id), Some(&second));
        assert_eq!(runtime.op_ids.len(), runtime.log.len());
        // A log that starts after since + 1 no longer holds the gap: the
        // client must resync.
        let mut compacted = ProjectRuntime::default();
        compacted.log.push(OpRecord {
            seq: 5,
            ..second.clone()
        });
        assert_eq!(compacted.backlog_since(2), None);
        assert_eq!(compacted.backlog_since(4).map(|ops| ops.len()), Some(1));
    }

    fn highlight_record(seq: u64) -> OpRecord {
        OpRecord {
            seq,
            ts: seq,
            user: "ana".to_string(),
            op_id: format!("op-{seq}"),
            op: LogOp::SetHighlight {
                item_uuid: "item-1".to_string(),
                highlight: None,
            },
        }
    }

    #[test]
    fn folding_the_same_record_twice_changes_nothing() {
        let mut runtime = runtime_with_item();
        let record = apply_one(&mut runtime, Role::Annotator, "ana", &add("once"));
        let before = runtime.annotations.clone();
        commit(&mut runtime, &record);
        assert_eq!(runtime.annotations, before);
    }

    #[test]
    fn an_oversize_op_is_rejected_before_it_can_poison_the_log() {
        let dir = crate::test_dir("ops-oversize");
        // Past the per-op payload cap: validate caps the body/highlight/
        // op_id fields, but the record also carries user and item names,
        // and replay rejects an oversize frame - so the framer must.
        let mut record = highlight_record(1);
        record.op = LogOp::SetHighlight {
            item_uuid: "x".repeat(MAX_OP_PAYLOAD_BYTES),
            highlight: None,
        };
        assert!(matches!(
            append_op(&dir, &record),
            Err(StoreError::OpTooLarge(_))
        ));
        // Nothing was written, so replay stays clean.
        assert!(replay_ops(&dir).expect("replay").is_empty());
    }

    #[test]
    fn subscribers_receive_committed_ops_and_slow_ones_are_dropped() {
        let mut runtime = runtime_with_item();
        let live = runtime.subscribe();
        commit(&mut runtime, &highlight_record(1));
        assert_eq!(
            live.recv_timeout(std::time::Duration::from_secs(1))
                .expect("a committed op reaches the live feed"),
            highlight_record(1)
        );

        // A subscriber more than SSE_QUEUE_DEPTH ops behind is dropped
        // (§9); its client reconnects with since= and replays the gap.
        let _slow = runtime.subscribe();
        for seq in 2..=(SSE_QUEUE_DEPTH + 2) as u64 {
            commit(&mut runtime, &highlight_record(seq));
        }
        assert!(
            runtime.subscribers.is_empty(),
            "both queues overflowed, so both subscribers were dropped"
        );
        // Broadcasting with no subscribers is not an error.
        commit(&mut runtime, &highlight_record(SSE_QUEUE_DEPTH as u64 + 3));
    }
}
