//! Shared history: traffic a member records after the upload reaches the
//! other members (the live history ingest the design left for after
//! phase 1, §6 D5). Append-only: there is no delete.
//!
//! A member posts a batch of items; the server drops the ones it already
//! holds (by `item_uuid`), sequences the rest as ONE op (`history_added`,
//! which carries only the item identities) and stores the items themselves
//! in a sibling log, `history.log`.
//!
//! Why a sibling log and not the op log: the op log is held whole in
//! memory (`ProjectRuntime::log` is the live feed's backlog and the
//! idempotency index) and each of its records is capped at 64 KiB. Message
//! bodies are megabytes. Keeping them in the op log would put every body
//! ever shared in the server's memory and would raise the per-record cap
//! for comments too. So the op log stays light, it still gives the one
//! total order (an item exists from the sequence of its `history_added`
//! op), and the bodies are read from `history.log` only when a feed or a
//! page needs them.
//!
//! `history.log` framing: a 16-byte head (payload length, checksum, the op
//! sequence of the batch) and the batch as JSON. The sequence is in the
//! head so that loading a project indexes the file by seeking from head to
//! head, without reading a body. The batch is written and flushed BEFORE
//! its op, so an op never names items the server does not hold. That
//! leaves one way to a batch no op names: the op could not be written
//! after the batch was. When the server is still running it takes the
//! batch back out at once (`discard_batch`); after a crash the batch is
//! the last frame of the file, and the next load removes it.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webprobe_engine::project::ProjectHistory;
use webprobe_support::hist::{HistSource, Timing};

use crate::store::{StoreError, append_whole, io};

pub const HISTORY_LOG_FILE: &str = "history.log";

/// Caps on one `POST .../history` (design §6: explicit caps, named here).
/// A batch past any of them is refused whole with 413 and a message that
/// names the cap; the client sends smaller batches.
pub const MAX_HISTORY_BATCH_ITEMS: usize = 100;
/// One item: its request and response bytes plus its text fields.
pub const MAX_HISTORY_ITEM_BYTES: usize = 4 * 1024 * 1024;
/// All items of one batch together. As base64 in JSON this is about
/// 22 MiB, well inside the server's 64 MiB request cap.
pub const MAX_HISTORY_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// `history.log` itself. Past it the project refuses more history with a
/// 429 that names the cap (the op log's rule).
pub const MAX_HISTORY_LOG_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// An item identity: what the desktop mints is 36 bytes.
pub const MAX_ITEM_UUID_BYTES: usize = 64;
/// Short text fields (method, status, source tool).
const MAX_SHORT_FIELD_BYTES: usize = 64;
const MAX_HOST_BYTES: usize = 255;
/// The request target. Long enough for any real URL; it also bounds how
/// far JSON escaping can grow a stored batch.
const MAX_PATH_BYTES: usize = 64 * 1024;
/// `GET .../history`: items per page, and the default.
pub const HISTORY_PAGE_MAX_ITEMS: usize = 500;
pub const HISTORY_PAGE_DEFAULT_ITEMS: usize = 100;

/// u32 payload length, 4 checksum bytes, u64 op sequence.
const FRAME_HEAD: usize = 16;
/// The largest payload a frame may state: a full batch as base64 JSON with
/// room for its text fields. A head that states more is not a frame.
const MAX_FRAME_PAYLOAD: usize = MAX_HISTORY_BATCH_BYTES / 3 * 4 + 4 * 1024 * 1024;

mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&webprobe_support::util::b64_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        // The error names the problem, never the bytes.
        webprobe_support::util::b64_decode(&text)
            .map_err(|_| serde::de::Error::custom("a message is not valid base64"))
    }
}

mod b64_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_str(&webprobe_support::util::b64_encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            Some(text) => webprobe_support::util::b64_decode(&text)
                .map(Some)
                .map_err(|_| serde::de::Error::custom("a message is not valid base64")),
            None => Ok(None),
        }
    }
}

fn proxy_source() -> String {
    HistSource::Proxy.key().to_string()
}

/// One history item on the wire and in `history.log`. Message bytes are
/// exact (base64 in JSON as `request_b64` / `response_b64`).
///
/// Not carried: the note and highlight (those are annotations and travel
/// as annotation ops on the item's `item_uuid`), and the "original"
/// messages from before match-and-replace.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HistoryItem {
    /// The item's identity, minted by the client that recorded it. The
    /// server keeps the first item it sees under an identity and drops
    /// later ones.
    pub item_uuid: String,
    /// When the item was recorded, Unix seconds.
    #[serde(default)]
    pub timestamp: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    /// Path and query, as in the request line.
    #[serde(default)]
    pub path: String,
    /// The response status as the history table shows it; empty without a
    /// response.
    #[serde(default)]
    pub status: String,
    #[serde(rename = "request_b64", with = "b64")]
    pub request: Vec<u8>,
    #[serde(
        rename = "response_b64",
        with = "b64_opt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response: Option<Vec<u8>>,
    /// The tool the item came from: `proxy`, `scanner`, `crawler`.
    #[serde(default = "proxy_source")]
    pub source: String,
    /// Send time in epoch milliseconds and the nanoseconds to the first
    /// and last response byte, when they were measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_nanos: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_nanos: Option<u64>,
    /// The resolved address and the proxy listener port, when known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub listener_port: u16,
    /// The request was edited in the proxy before it was sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edited: bool,
}

fn is_zero(port: &u16) -> bool {
    *port == 0
}

impl HistoryItem {
    /// The item for a history row as a project stores it. `None` for a row
    /// without an `item_uuid`: mint one on the row first
    /// (`webprobe_support::ids::new_item_uuid`), so the row and the shared
    /// item keep the same identity.
    pub fn from_project_history(row: &ProjectHistory) -> Option<HistoryItem> {
        let item_uuid = row.item_uuid.clone()?;
        Some(HistoryItem {
            item_uuid,
            timestamp: row.timestamp,
            method: row.method.clone(),
            host: row.host.clone(),
            port: row.port,
            tls: row.https,
            path: row.path.clone(),
            status: row.status.clone(),
            request: row.request.to_vec(),
            response: row.response.as_ref().map(|body| body.to_vec()),
            source: row.source.key().to_string(),
            sent_ms: row.timing.map(|t| t.sent_ms),
            start_nanos: row.timing.and_then(|t| t.start_nanos),
            end_nanos: row.timing.and_then(|t| t.end_nanos),
            ip: row.ip.clone(),
            listener_port: row.listener_port,
            edited: row.edited,
        })
    }

    /// The item for a live history entry; `None` without an `item_uuid`
    /// (see [`HistoryItem::from_project_history`]).
    pub fn from_entry(entry: &webprobe_support::hist::HistEntry) -> Option<HistoryItem> {
        HistoryItem::from_project_history(&ProjectHistory::from_entry(entry))
    }

    /// The history row for this item, under the row id the receiver gives
    /// it (row ids are local to each history table; `item_uuid` is the
    /// shared identity). A source this build does not know becomes
    /// `HistSource::Other`.
    pub fn to_project_history(&self, id: u64) -> ProjectHistory {
        ProjectHistory {
            id,
            timestamp: self.timestamp,
            method: self.method.clone(),
            host: self.host.clone(),
            port: self.port,
            https: self.tls,
            path: self.path.clone(),
            status: self.status.clone(),
            request: self.request.clone().into(),
            response: self.response.clone().map(Into::into),
            note: None,
            highlight: None,
            item_uuid: Some(self.item_uuid.clone()),
            edited: self.edited,
            ip: self.ip.clone(),
            listener_port: self.listener_port,
            original_request: None,
            original_response: None,
            timing: self.sent_ms.map(|sent_ms| Timing {
                sent_ms,
                start_nanos: self.start_nanos,
                end_nanos: self.end_nanos,
                connection: 0,
            }),
            source: HistSource::parse(&self.source).unwrap_or(HistSource::Other),
            derived: None,
        }
    }

    /// The live history entry for this item, under the receiver's row id.
    pub fn to_entry(&self, id: u64) -> webprobe_support::hist::HistEntry {
        self.to_project_history(id).to_entry()
    }

    /// `scheme://host[:port]path`, the port left out when it is the
    /// scheme's default.
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            format!("{scheme}://{}{}", self.host, self.path)
        } else {
            format!("{scheme}://{}:{}{}", self.host, self.port, self.path)
        }
    }

    /// What the item counts as against the byte caps: its message bytes
    /// and its text fields.
    pub fn byte_size(&self) -> usize {
        self.request.len()
            + self.response.as_ref().map_or(0, Vec::len)
            + self.item_uuid.len()
            + self.method.len()
            + self.host.len()
            + self.path.len()
            + self.status.len()
            + self.source.len()
            + self.ip.len()
    }
}

/// The body of `POST /v1/team/projects/{id}/history`.
#[derive(Debug, Serialize, Deserialize)]
pub struct HistoryPush {
    /// The idempotency key of the batch (R2): a retry with the same id
    /// returns the op the first attempt was sequenced as.
    pub op_id: String,
    pub items: Vec<HistoryItem>,
}

/// One accepted batch: the op sequence it was added at, who added it, and
/// the items. This is a `history.log` record, the data of the feed's
/// `history` event and an entry of a `GET .../history` page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryBatch {
    pub seq: u64,
    pub ts: u64,
    pub user: String,
    pub items: Vec<HistoryItem>,
}

/// Why a batch is refused whole.
#[derive(Debug, PartialEq)]
pub struct HistoryRejection {
    /// 400 for a malformed item, 413 for a cap.
    pub status: u16,
    pub reason: String,
}

fn refuse(status: u16, reason: String) -> HistoryRejection {
    HistoryRejection { status, reason }
}

/// An identity is 1 to 64 visible ASCII characters without a comma, so it
/// is safe in a log line, a list and a query string.
pub fn valid_item_uuid(uuid: &str) -> bool {
    !uuid.is_empty()
        && uuid.len() <= MAX_ITEM_UUID_BYTES
        && uuid.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// Check a batch against the caps and the field rules. Pure: nothing is
/// stored. Reasons name items by identity and sizes by number; they never
/// quote message bytes.
pub fn validate_batch(items: &[HistoryItem]) -> Result<(), HistoryRejection> {
    if items.is_empty() {
        return Err(refuse(400, "the batch holds no items".to_string()));
    }
    if items.len() > MAX_HISTORY_BATCH_ITEMS {
        return Err(refuse(
            413,
            format!(
                "the batch holds {} items, past the cap of {MAX_HISTORY_BATCH_ITEMS} items per \
                 batch; send smaller batches",
                items.len()
            ),
        ));
    }
    let mut total = 0usize;
    for (index, item) in items.iter().enumerate() {
        if !valid_item_uuid(&item.item_uuid) {
            return Err(refuse(
                400,
                format!(
                    "item {index} has no usable item_uuid (1 to {MAX_ITEM_UUID_BYTES} visible \
                     ASCII characters, no comma)"
                ),
            ));
        }
        let uuid = &item.item_uuid;
        if item.method.is_empty() || item.method.len() > MAX_SHORT_FIELD_BYTES {
            return Err(refuse(
                400,
                format!("item {uuid}: the method must be 1 to {MAX_SHORT_FIELD_BYTES} bytes"),
            ));
        }
        if item.host.is_empty() || item.host.len() > MAX_HOST_BYTES {
            return Err(refuse(
                400,
                format!("item {uuid}: the host must be 1 to {MAX_HOST_BYTES} bytes"),
            ));
        }
        if item.path.len() > MAX_PATH_BYTES {
            return Err(refuse(
                400,
                format!("item {uuid}: the path is past {MAX_PATH_BYTES} bytes"),
            ));
        }
        if item.status.len() > MAX_SHORT_FIELD_BYTES
            || item.source.len() > MAX_SHORT_FIELD_BYTES
            || item.ip.len() > MAX_SHORT_FIELD_BYTES
        {
            return Err(refuse(
                400,
                format!(
                    "item {uuid}: status, source and ip are at most {MAX_SHORT_FIELD_BYTES} bytes \
                     each"
                ),
            ));
        }
        let size = item.byte_size();
        if size > MAX_HISTORY_ITEM_BYTES {
            return Err(refuse(
                413,
                format!(
                    "item {uuid} is {size} bytes, past the cap of {MAX_HISTORY_ITEM_BYTES} bytes \
                     per item"
                ),
            ));
        }
        total += size;
    }
    if total > MAX_HISTORY_BATCH_BYTES {
        return Err(refuse(
            413,
            format!(
                "the batch is {total} bytes, past the cap of {MAX_HISTORY_BATCH_BYTES} bytes per \
                 batch; send smaller batches"
            ),
        ));
    }
    Ok(())
}

/// Split a batch into the items the project does not hold yet and the
/// identities it does (in the project already, or earlier in this batch).
/// The first item under an identity wins (D5: shared history is
/// append-only, so an item is never replaced).
pub fn split_new(
    known: &std::collections::BTreeSet<String>,
    items: Vec<HistoryItem>,
) -> (Vec<HistoryItem>, Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    let mut fresh = Vec::new();
    let mut duplicates = Vec::new();
    for item in items {
        if known.contains(&item.item_uuid) || !seen.insert(item.item_uuid.clone()) {
            duplicates.push(item.item_uuid);
        } else {
            fresh.push(item);
        }
    }
    (fresh, duplicates)
}

/// Where one batch's payload sits in `history.log`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BatchLocation {
    pub offset: u64,
    pub len: u32,
}

fn checksum(seq: u64, payload: &[u8]) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Frame and append one batch, flushed before the call returns. Called
/// before the batch's op is appended to the op log (see the module text).
/// After an error the file is as it was, except for
/// [`StoreError::Unfinished`].
pub fn append_batch(pdir: &Path, batch: &HistoryBatch) -> Result<BatchLocation, StoreError> {
    let path = pdir.join(HISTORY_LOG_FILE);
    let payload = serde_json::to_vec(batch).map_err(|source| StoreError::Parse {
        path: path.clone(),
        source,
    })?;
    let current = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(StoreError::HistoryBatchTooLarge(payload.len()));
    }
    if current + (FRAME_HEAD + payload.len()) as u64 > MAX_HISTORY_LOG_BYTES {
        return Err(StoreError::HistoryFull(MAX_HISTORY_LOG_BYTES));
    }
    let mut head = [0u8; FRAME_HEAD];
    head[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    head[4..8].copy_from_slice(&checksum(batch.seq, &payload));
    head[8..].copy_from_slice(&batch.seq.to_le_bytes());
    let start = append_whole(&path, |file| {
        file.write_all(&head)?;
        file.write_all(&payload)
    })?;
    Ok(BatchLocation {
        offset: start + FRAME_HEAD as u64,
        len: payload.len() as u32,
    })
}

/// Take back the batch just appended at `location`, the last frame of the
/// file: its op could not be written, so nothing names it. The caller
/// holds the registry lock, as for the append.
pub fn discard_batch(pdir: &Path, location: BatchLocation) -> Result<(), StoreError> {
    let path = pdir.join(HISTORY_LOG_FILE);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(io("open", &path))?;
    file.set_len(location.offset - FRAME_HEAD as u64)
        .map_err(io("truncate", &path))?;
    file.sync_data().map_err(io("sync", &path))
}

/// Index `history.log` for a project being loaded: where the batch of each
/// `history_added` op sits. `history_ops` holds the sequences of those ops
/// from the replayed op log. Reads only the frame heads, plus the last
/// frame's payload to check it. Two things are cut off the end so the next
/// append starts clean: a torn final frame (a crash mid-append), and a
/// whole final frame that no op names (a crash after the batch was written
/// and before its op was).
///
/// Earlier versions could leave half a frame behind a failed write and
/// append after it (#1784). When an op names a batch that the walk from head
/// to head did not reach, the rest of the file is searched for it.
pub fn index_log(
    pdir: &Path,
    history_ops: &std::collections::BTreeSet<u64>,
) -> Result<BTreeMap<u64, BatchLocation>, StoreError> {
    let path = pdir.join(HISTORY_LOG_FILE);
    let mut index = BTreeMap::new();
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(index),
        Err(e) => return Err(io("open", &path)(e)),
    };
    let len = file.metadata().map_err(io("read", &path))?.len();
    let mut offset = 0u64;
    let mut frames: Vec<(u64, BatchLocation)> = Vec::new();
    loop {
        offset = walk_frames(&mut file, &path, offset, len, &mut frames)?;
        // Appends are whole frames in order, so only the last can be torn.
        // Where a half frame was walked over, the ones after it are not
        // frames either.
        while let Some((seq, location)) = frames.last().copied()
            && read_payload(&mut file, &path, seq, location).is_err()
        {
            frames.pop();
            offset = location.offset - FRAME_HEAD as u64;
        }
        let reached = frames.last().map(|(seq, _)| *seq);
        let missing: std::collections::BTreeSet<u64> = history_ops
            .iter()
            .copied()
            .filter(|seq| reached.is_none_or(|reached| *seq > reached))
            .collect();
        if offset >= len || missing.is_empty() {
            break;
        }
        match find_frame(&mut file, &path, offset + 1, len, &missing)? {
            Some(next) => offset = next,
            None => break,
        }
    }
    if let Some((seq, location)) = frames.last().copied()
        && !history_ops.contains(&seq)
    {
        frames.pop();
        offset = location.offset - FRAME_HEAD as u64;
    }
    if offset < len {
        file.set_len(offset).map_err(io("truncate", &path))?;
        file.sync_data().map_err(io("sync", &path))?;
    }
    for (seq, location) in frames {
        if history_ops.contains(&seq) {
            index.insert(seq, location);
        }
    }
    Ok(index)
}

/// Go from frame head to frame head, starting at `offset`, and add what they
/// state to `frames`. Returns where that ends: at the end of the file, or at
/// the first head that cannot be one.
fn walk_frames(
    file: &mut std::fs::File,
    path: &Path,
    mut offset: u64,
    len: u64,
    frames: &mut Vec<(u64, BatchLocation)>,
) -> Result<u64, StoreError> {
    while offset + FRAME_HEAD as u64 <= len {
        let mut head = [0u8; FRAME_HEAD];
        file.seek(SeekFrom::Start(offset))
            .map_err(io("read", path))?;
        file.read_exact(&mut head).map_err(io("read", path))?;
        let Some((seq, location)) = stated_frame(&head, offset, len) else {
            break;
        };
        frames.push((seq, location));
        offset = location.offset + u64::from(location.len);
    }
    Ok(offset)
}

/// The frame that a head at `offset` states, when it fits in the file.
fn stated_frame(head: &[u8], offset: u64, len: u64) -> Option<(u64, BatchLocation)> {
    let payload_len = u32::from_le_bytes(head[..4].try_into().expect("4"));
    let seq = u64::from_le_bytes(head[8..FRAME_HEAD].try_into().expect("8"));
    let location = BatchLocation {
        offset: offset + FRAME_HEAD as u64,
        len: payload_len,
    };
    let fits = payload_len as usize <= MAX_FRAME_PAYLOAD
        && location.offset + u64::from(payload_len) <= len;
    fits.then_some((seq, location))
}

/// The first whole frame at or after `from` that holds the batch of one of
/// the ops in `seqs`.
fn find_frame(
    file: &mut std::fs::File,
    path: &Path,
    from: u64,
    len: u64,
    seqs: &std::collections::BTreeSet<u64>,
) -> Result<Option<u64>, StoreError> {
    const STEP: u64 = 1024 * 1024;
    let mut start = from;
    let mut chunk = Vec::new();
    while start + FRAME_HEAD as u64 <= len {
        chunk.clear();
        file.seek(SeekFrom::Start(start))
            .map_err(io("read", path))?;
        // Every head that starts within this step is whole in the chunk.
        Read::by_ref(file)
            .take(STEP + FRAME_HEAD as u64 - 1)
            .read_to_end(&mut chunk)
            .map_err(io("read", path))?;
        for (at, head) in chunk.windows(FRAME_HEAD).enumerate() {
            let offset = start + at as u64;
            if let Some((seq, location)) = stated_frame(head, offset, len)
                && seqs.contains(&seq)
                && read_payload(file, path, seq, location).is_ok()
            {
                return Ok(Some(offset));
            }
        }
        start += STEP;
    }
    Ok(None)
}

fn read_payload(
    file: &mut std::fs::File,
    path: &Path,
    seq: u64,
    location: BatchLocation,
) -> Result<Vec<u8>, StoreError> {
    let mut head = [0u8; FRAME_HEAD];
    file.seek(SeekFrom::Start(location.offset - FRAME_HEAD as u64))
        .map_err(io("read", path))?;
    file.read_exact(&mut head).map_err(io("read", path))?;
    let mut payload = vec![0u8; location.len as usize];
    file.read_exact(&mut payload).map_err(io("read", path))?;
    let stated_len = u32::from_le_bytes(head[..4].try_into().expect("4"));
    let stated_seq = u64::from_le_bytes(head[8..].try_into().expect("8"));
    if stated_len != location.len || stated_seq != seq || head[4..8] != checksum(seq, &payload) {
        return Err(StoreError::HistoryDamaged(seq));
    }
    Ok(payload)
}

/// The stored JSON of one batch (a [`HistoryBatch`] on one line), checked
/// against its checksum. The feed and the page endpoint send these bytes
/// as they are, without a parse.
pub fn read_batch_json(
    pdir: &Path,
    seq: u64,
    location: BatchLocation,
) -> Result<Vec<u8>, StoreError> {
    let path = pdir.join(HISTORY_LOG_FILE);
    let mut file = std::fs::File::open(&path).map_err(io("open", &path))?;
    read_payload(&mut file, &path, seq, location)
}

/// One batch, parsed.
pub fn read_batch(
    pdir: &Path,
    seq: u64,
    location: BatchLocation,
) -> Result<HistoryBatch, StoreError> {
    let path = pdir.join(HISTORY_LOG_FILE);
    let payload = read_batch_json(pdir, seq, location)?;
    serde_json::from_slice(&payload).map_err(|source| StoreError::Parse { path, source })
}

/// The project document with the shared history merged in, for export:
/// the stored snapshot, then every added item as a history row, in the
/// order the items were sequenced, with row ids that continue after the
/// snapshot's highest. The result is the document written again by the
/// project format's own writer, so it opens like any project file; it is
/// not byte-identical to the uploaded text (a project without added
/// history is exported as stored, byte for byte).
pub fn merged_snapshot(
    pdir: &Path,
    batches: &BTreeMap<u64, BatchLocation>,
) -> Result<Vec<u8>, StoreError> {
    let mut data = webprobe_engine::project::load(&pdir.join(crate::store::SNAPSHOT_FILE))?;
    let mut next_id = data.history.iter().map(|row| row.id).max().unwrap_or(0) + 1;
    for (&seq, &location) in batches {
        for item in read_batch(pdir, seq, location)?.items {
            data.history.push(item.to_project_history(next_id));
            next_id += 1;
        }
    }
    // The project writer writes to a path; it has no in-memory form. The
    // file is made beside the snapshot under a name no request can ask
    // for, and removed once read.
    let scratch = pdir.join(format!(
        ".export-{}-{}.tmp",
        std::process::id(),
        crate::hex_lower(&crate::random_bytes::<8>())
    ));
    let written = webprobe_engine::project::save_new(&scratch, &data)
        .map_err(StoreError::from)
        .and_then(|()| std::fs::read(&scratch).map_err(io("read", &scratch)));
    let _ = webprobe_support::files::remove(&scratch);
    written
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn item(uuid: &str, request: &[u8], response: Option<&[u8]>) -> HistoryItem {
        HistoryItem {
            item_uuid: uuid.to_string(),
            timestamp: 1_700_000_000,
            method: "GET".to_string(),
            host: "a.test".to_string(),
            port: 443,
            tls: true,
            path: "/x?y=1".to_string(),
            status: "200".to_string(),
            request: request.to_vec(),
            response: response.map(<[u8]>::to_vec),
            source: "scanner".to_string(),
            sent_ms: Some(1_700_000_000_123),
            start_nanos: Some(5),
            end_nanos: None,
            ..Default::default()
        }
    }

    #[test]
    fn an_item_round_trips_through_json_with_exact_bytes() {
        let binary = [0u8, 159, 146, 150, 255, b'\n'];
        let original = item("u-1", b"GET /x HTTP/1.1\r\n\r\n", Some(&binary));
        let json = serde_json::to_string(&original).expect("json");
        assert!(json.contains("\"request_b64\""), "{json}");
        assert!(json.contains("\"response_b64\""), "{json}");
        let back: HistoryItem = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, original);
        assert_eq!(back.url(), "https://a.test/x?y=1");

        // Without a response the field is absent, and absent parses.
        let no_response = item("u-2", b"GET / HTTP/1.1\r\n\r\n", None);
        let json = serde_json::to_string(&no_response).expect("json");
        assert!(!json.contains("response_b64"), "{json}");
        assert_eq!(
            serde_json::from_str::<HistoryItem>(&json).expect("parse"),
            no_response
        );

        // The least a client may send: the optional fields default.
        let minimal: HistoryItem = serde_json::from_str(
            r#"{"item_uuid":"u-3","method":"GET","host":"a.test","port":80,"request_b64":""}"#,
        )
        .expect("minimal");
        assert_eq!(minimal.source, "proxy");
        assert_eq!(minimal.url(), "http://a.test");

        // Bad base64 is a parse error that does not echo the text.
        let bad = serde_json::from_str::<HistoryItem>(
            r#"{"item_uuid":"u","method":"GET","host":"h","port":1,"request_b64":"!!secret!!"}"#,
        )
        .expect_err("bad base64");
        assert!(!bad.to_string().contains("secret"), "{bad}");
    }

    #[test]
    fn an_item_converts_to_a_history_row_and_back() {
        let original = item(
            "u-1",
            b"POST /x HTTP/1.1\r\n\r\nbody",
            Some(b"HTTP/1.1 200 OK\r\n\r\n"),
        );
        let row = original.to_project_history(41);
        assert_eq!(row.id, 41);
        assert_eq!(row.item_uuid.as_deref(), Some("u-1"));
        assert_eq!(row.source, HistSource::Scanner);
        assert!(row.https);
        assert_eq!(&row.request[..], &original.request[..]);
        assert_eq!(
            HistoryItem::from_project_history(&row).expect("has a uuid"),
            original
        );
        let entry = original.to_entry(7);
        assert_eq!(entry.id, 7);
        assert_eq!(HistoryItem::from_entry(&entry).expect("uuid"), original);

        // A row without an identity has nothing to share under.
        let mut anonymous = row;
        anonymous.item_uuid = None;
        assert!(HistoryItem::from_project_history(&anonymous).is_none());
        // A source this build does not know is kept apart from the proxy.
        let mut odd = original;
        odd.source = "some-new-tool".to_string();
        assert_eq!(odd.to_project_history(1).source, HistSource::Other);
    }

    #[test]
    fn the_caps_refuse_a_batch_with_413_and_say_which_cap() {
        assert_eq!(validate_batch(&[]).expect_err("empty").status, 400);
        let ok = item("u-1", b"GET / HTTP/1.1\r\n\r\n", None);
        assert!(validate_batch(std::slice::from_ref(&ok)).is_ok());

        let many: Vec<HistoryItem> = (0..=MAX_HISTORY_BATCH_ITEMS)
            .map(|i| item(&format!("u-{i}"), b"x", None))
            .collect();
        let refused = validate_batch(&many).expect_err("too many");
        assert_eq!(refused.status, 413);
        assert!(
            refused.reason.contains("100 items per batch"),
            "{refused:?}"
        );

        let big = item("u-big", &vec![b'A'; MAX_HISTORY_ITEM_BYTES + 1], None);
        let refused = validate_batch(std::slice::from_ref(&big)).expect_err("big item");
        assert_eq!(refused.status, 413);
        assert!(refused.reason.contains("u-big"), "{refused:?}");
        assert!(refused.reason.contains("per item"), "{refused:?}");
        assert!(!refused.reason.contains("AAAA"), "no body in the reason");

        let chunk = vec![b'B'; MAX_HISTORY_ITEM_BYTES - 1024];
        let heavy: Vec<HistoryItem> = (0..5)
            .map(|i| item(&format!("u-{i}"), &chunk, None))
            .collect();
        let refused = validate_batch(&heavy).expect_err("big batch");
        assert_eq!(refused.status, 413);
        assert!(refused.reason.contains("per batch"), "{refused:?}");

        for bad_uuid in ["", "has space", "has,comma", &"x".repeat(65), "tab\there"] {
            let refused = validate_batch(&[item(bad_uuid, b"x", None)]).expect_err("bad identity");
            assert_eq!(refused.status, 400, "{bad_uuid:?}");
        }
        let mut no_host = ok.clone();
        no_host.host.clear();
        assert_eq!(validate_batch(&[no_host]).expect_err("host").status, 400);
    }

    #[test]
    fn known_and_repeated_identities_are_dropped_and_the_first_wins() {
        let known = std::collections::BTreeSet::from(["old".to_string()]);
        let (fresh, duplicates) = split_new(
            &known,
            vec![
                item("old", b"1", None),
                item("new", b"first", None),
                item("new", b"second", None),
                item("other", b"3", None),
            ],
        );
        assert_eq!(
            fresh
                .iter()
                .map(|i| i.item_uuid.as_str())
                .collect::<Vec<_>>(),
            ["new", "other"]
        );
        assert_eq!(fresh[0].request, b"first");
        assert_eq!(duplicates, ["old", "new"]);
    }

    fn batch(seq: u64, uuid: &str) -> HistoryBatch {
        HistoryBatch {
            seq,
            ts: seq,
            user: "ana".to_string(),
            items: vec![item(uuid, b"GET / HTTP/1.1\r\n\r\n", Some(&[0, 255, 7]))],
        }
    }

    #[test]
    fn the_log_indexes_by_op_sequence_and_drops_a_torn_or_unnamed_tail() {
        let dir = crate::test_dir("history-log");
        let path = dir.join(HISTORY_LOG_FILE);
        let first = batch(2, "u-1");
        let at_first = append_batch(&dir, &first).expect("append");
        assert_eq!(read_batch(&dir, 2, at_first).expect("read"), first);
        let after_first = std::fs::metadata(&path).expect("meta").len();

        // A crash after a batch was written and before its op was: the
        // batch is the last frame and no op names it. The load removes it.
        append_batch(&dir, &batch(3, "u-orphan")).expect("append");
        let only_first = std::collections::BTreeSet::from([2u64]);
        let index = index_log(&dir, &only_first).expect("index");
        assert_eq!(index.len(), 1);
        assert_eq!(index[&2], at_first);
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), after_first);

        // The sequence the lost op would have had goes to the next batch.
        let second = batch(3, "u-2");
        let at_second = append_batch(&dir, &second).expect("append");
        let ops = std::collections::BTreeSet::from([2u64, 3]);
        let index = index_log(&dir, &ops).expect("index");
        assert_eq!(index.len(), 2);
        assert_eq!(index[&3], at_second);
        assert_eq!(read_batch(&dir, 3, index[&3]).expect("read"), second);
        let whole = std::fs::metadata(&path).expect("meta").len();

        // A batch whose op could not be written is taken back at once.
        let undone = append_batch(&dir, &batch(4, "u-undone")).expect("append");
        discard_batch(&dir, undone).expect("discard");
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), whole);

        // A crash mid-append leaves part of a frame: it is cut off, the
        // complete batches stay, and the next append lands cleanly.
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("open");
            let mut head = [0u8; FRAME_HEAD];
            head[..4].copy_from_slice(&500u32.to_le_bytes());
            file.write_all(&head).expect("head");
            file.write_all(b"partial").expect("partial");
        }
        assert_eq!(index_log(&dir, &ops).expect("index").len(), 2);
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), whole);

        // A disk that is full halfway through a batch leaves nothing behind.
        let failed = append_whole(&path, |file| {
            file.write_all(&[9, 0, 0, 0])?;
            Err(std::io::ErrorKind::StorageFull.into())
        });
        assert!(matches!(failed, Err(StoreError::Io { .. })), "{failed:?}");
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), whole);

        // A read of a location whose bytes changed fails its checksum.
        let bytes = std::fs::read(&path).expect("read");
        let mut flipped = bytes.clone();
        flipped[at_first.offset as usize + 4] ^= 0xff;
        std::fs::write(&path, &flipped).expect("write");
        assert!(matches!(
            read_batch(&dir, 2, at_first),
            Err(StoreError::HistoryDamaged(2))
        ));

        // A last frame of the right length with the wrong bytes is torn too.
        let mut damaged = bytes;
        let last = damaged.len() - 3;
        damaged[last] ^= 0xff;
        std::fs::write(&path, &damaged).expect("write");
        let index = index_log(&dir, &ops).expect("index");
        assert_eq!(index.len(), 1, "the damaged last batch is dropped");
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), after_first);
    }

    /// Half a batch in the middle of the file, as an earlier version left it
    /// after a failed write, hides none of the batches after it (#1784).
    #[test]
    fn batches_after_half_a_frame_are_found() {
        let dir = crate::test_dir("history-half-frame");
        let path = dir.join(HISTORY_LOG_FILE);
        append_batch(&dir, &batch(2, "u-1")).expect("append");
        let first_len = std::fs::metadata(&path).expect("meta").len() as usize;
        for seq in [3, 4, 6] {
            append_batch(&dir, &batch(seq, &format!("u-{seq}"))).expect("append");
        }
        let whole = std::fs::read(&path).expect("read");
        let (one, rest) = whole.split_at(first_len);
        let ops = std::collections::BTreeSet::from([2u64, 3, 4, 6]);
        // The failed write had the sequence the next batch then got. Cut
        // inside the head, right after it and inside the payload, and with
        // a stated length that ends inside and past the file.
        for (cut, stated) in [(7, 90u32), (FRAME_HEAD, 90), (60, 200), (60, 1_000_000)] {
            let mut half = vec![b'x'; 60];
            half[..4].copy_from_slice(&stated.to_le_bytes());
            half[8..FRAME_HEAD].copy_from_slice(&3u64.to_le_bytes());
            half.truncate(cut);
            let damaged = [one, &half, rest].concat();
            std::fs::write(&path, &damaged).expect("write");

            let index = index_log(&dir, &ops).expect("index");
            assert_eq!(index.len(), 4, "cut {cut} stated {stated}");
            for (&seq, &location) in &index {
                assert_eq!(read_batch(&dir, seq, location).expect("read").seq, seq);
            }
            assert_eq!(std::fs::read(&path).expect("read"), damaged);
        }
    }
}
