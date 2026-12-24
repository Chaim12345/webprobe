//! What a project file holds that could not be read when it was opened
//! (#1838): a history row that is damaged, a message that does not unpack. The
//! project opens without it, and the next save writes the rows of the session,
//! which would delete it for good. So it is kept as it was found, in a table of
//! its own, until the user removes it: a later build may be able to read it,
//! and it can be sent for diagnosis.
//!
//! It travels with the project as every other list does, so a save to another
//! file takes it along. A build that does not know the table leaves it alone.

use super::ProjectError;
use crate::net::{Shared, tool_slot};
use base64::Engine as _;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use webprobe_support::body::{Body, Packed, store_slice};
use webprobe_support::files;
use webprobe_support::sync::Mutex;

/// The tables things are found in.
const ROWS: &str = "history";
const MESSAGES: &str = "body";

const TABLE: &str = "CREATE TABLE IF NOT EXISTS unreadable(id INTEGER PRIMARY KEY,
     source TEXT NOT NULL, key TEXT NOT NULL, item INTEGER, reason TEXT NOT NULL,
     found INTEGER NOT NULL, codec INTEGER, raw_len INTEGER, data BLOB);";

/// One thing that could not be read, or a message that belongs to one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// Made up when it was found.
    pub id: i64,
    /// The table it was in.
    pub source: String,
    /// Its key there: the number of a row, the hash of a message as history
    /// rows write it.
    pub key: String,
    /// The number of its history item, when that could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<u64>,
    pub reason: String,
    /// Unix seconds.
    pub found: u64,
    /// How `data` is compressed and how long it is unpacked, as the file said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_len: Option<i64>,
    /// The bytes as they were in the file. None when it held none any more.
    #[serde(default, with = "base64_bytes")]
    pub data: Option<Body>,
}

/// JSON has no bytes, and these are seldom text.
mod base64_bytes {
    use super::{Body, store_slice};
    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer, de::Error as _};
    use webprobe_support::util::{b64_decode, b64_encode};

    pub fn serialize<S: Serializer>(data: &Option<Body>, s: S) -> Result<S::Ok, S::Error> {
        data.as_ref().map(|bytes| b64_encode(bytes)).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Body>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        let bytes = text.map(|text| b64_decode(&text)).transpose();
        Ok(bytes.map_err(D::Error::custom)?.map(|b| store_slice(&b)))
    }
}

impl Kept {
    fn new(source: &str, key: String, item: Option<u64>, reason: String) -> Self {
        Kept {
            id: (rand::random::<u64>() >> 1).cast_signed(),
            source: source.into(),
            key,
            item,
            reason,
            found: webprobe_support::util::now_secs(),
            codec: None,
            raw_len: None,
            data: None,
        }
    }

    /// The history row `key`, whose bytes are `row`; none when only its place
    /// in the order was left. `item` is its number when the key says it.
    pub(super) fn row(key: i64, item: Option<u64>, row: Option<&[u8]>, reason: String) -> Self {
        let item = item.or_else(|| row.and_then(item_number));
        Kept {
            data: row.map(store_slice),
            ..Self::new(ROWS, key.to_string(), item, reason)
        }
    }

    /// The message with the hash `hash`; `found` is none when the file has no
    /// such message.
    pub(super) fn message(
        hash: &[u8; 32],
        item: Option<u64>,
        found: Option<Packed>,
        reason: String,
    ) -> Self {
        let key = base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash);
        let mut kept = Self::new(MESSAGES, key, item, reason);
        if let Some(packed) = found {
            kept.codec = Some(packed.codec);
            kept.raw_len = Some(packed.raw_len);
            kept.data = Some(store_slice(&packed.data));
        }
        kept
    }
}

/// The item's number in a row that is no JSON any more. In a string of the row
/// the quotes would be escaped, so this is the field.
fn item_number(row: &[u8]) -> Option<u64> {
    const FIELD: &[u8] = b"\"id\":";
    let at = row.windows(FIELD.len()).position(|part| part == FIELD)?;
    let rest = &row[at + FIELD.len()..];
    let end = rest.iter().position(|b| !b.is_ascii_digit())?;
    std::str::from_utf8(&rest[..end]).ok()?.parse().ok()
}

fn has_table(conn: &Connection) -> Result<bool, rusqlite::Error> {
    conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'unreadable'")?
        .exists([])
}

/// Make the table hold `kept`, in the transaction of a save. What it has
/// already is not written again, and a project without any gets no table.
pub(super) fn write(conn: &Connection, kept: &[Kept]) -> Result<(), rusqlite::Error> {
    if kept.is_empty() && !has_table(conn)? {
        return Ok(());
    }
    conn.execute_batch(TABLE)?;
    let held: Vec<i64> = conn
        .prepare("SELECT id FROM unreadable")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut put = conn.prepare(
        "INSERT INTO unreadable(id, source, key, item, reason, found, codec, raw_len, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    for one in kept.iter().filter(|one| !held.contains(&one.id)) {
        put.execute(params![
            one.id,
            one.source,
            one.key,
            one.item.map(u64::cast_signed),
            one.reason,
            one.found.cast_signed(),
            one.codec,
            one.raw_len,
            one.data.as_deref(),
        ])?;
    }
    let mut delete = conn.prepare("DELETE FROM unreadable WHERE id = ?1")?;
    for id in held {
        if !kept.iter().any(|one| one.id == id) {
            delete.execute([id])?;
        }
    }
    Ok(())
}

/// What the table holds, oldest first.
pub(super) fn read(conn: &Connection) -> Result<Vec<Kept>, rusqlite::Error> {
    if !has_table(conn)? {
        return Ok(Vec::new());
    }
    conn.prepare(
        "SELECT id, source, key, item, reason, found, codec, raw_len, data
         FROM unreadable ORDER BY found, id",
    )?
    .query_map([], |row| {
        Ok(Kept {
            id: row.get(0)?,
            source: row.get(1)?,
            key: row.get(2)?,
            item: row.get::<_, Option<i64>>(3)?.map(i64::cast_unsigned),
            reason: row.get(4)?,
            found: row.get::<_, i64>(5)?.cast_unsigned(),
            codec: row.get(6)?,
            raw_len: row.get(7)?,
            data: row
                .get::<_, Option<Vec<u8>>>(8)?
                .map(|bytes| store_slice(&bytes)),
        })
    })?
    .collect()
}

/// Write `kept` to a new SQLite file with that one table, for diagnosis. A
/// file that is there is not replaced: it may be the project.
pub fn export(path: &Path, kept: &[Kept]) -> Result<(), ProjectError> {
    let temporary = super::temporary_path(path)?;
    let made = (|| {
        let err = |source| ProjectError::Database {
            path: temporary.clone(),
            source,
        };
        let conn = Connection::open(&temporary).map_err(err)?;
        // It is captured traffic, as private as the project.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let private = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&temporary, private).map_err(|source| {
                ProjectError::CreateTemporary {
                    path: temporary.clone(),
                    source,
                }
            })?;
        }
        write(&conn, kept).map_err(err)?;
        conn.close().map_err(|(_, source)| err(source))?;
        files::place(&temporary, path).map_err(|source| ProjectError::Replace {
            path: path.to_path_buf(),
            source,
        })
    })();
    let _ = files::remove(&temporary);
    made
}

/// "1 history item and 2 messages"; `None` when nothing is kept.
pub fn summary(kept: &[Kept]) -> Option<String> {
    let rows = kept.iter().filter(|one| one.source == ROWS).count();
    counted(rows, kept.len() - rows)
}

/// The same of `items` and `messages`.
pub(super) fn counted(items: usize, messages: usize) -> Option<String> {
    let some = |n: usize, what: &str| match n {
        0 => None,
        1 => Some(format!("1 {what}")),
        n => Some(format!("{n} {what}s")),
    };
    let parts = [some(items, "history item"), some(messages, "message")];
    let parts: Vec<String> = parts.into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" and "))
}

#[derive(Default)]
struct KeptState {
    kept: Mutex<Arc<Vec<Kept>>>,
}

tool_slot!(
    /// What the session's project could not read, as a tool-state slot of
    /// `Shared`.
    KeptSlot(KeptState)
);

/// What is kept with the session's project.
pub fn of(shared: &Shared) -> Arc<Vec<Kept>> {
    let slot: KeptSlot = shared.tool_state.get_or_insert();
    let kept = slot.kept.lock().clone();
    kept
}

/// Put a project's in force (a project being opened), or none: the next save
/// then deletes them from the file.
pub fn replace(shared: &Shared, kept: Vec<Kept>) {
    let slot: KeptSlot = shared.tool_state.get_or_insert();
    *slot.kept.lock() = Arc::new(kept);
}
