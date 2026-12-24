//! Opening a database that has no index this build can use (DL-6): an earlier
//! build saved it. The index is worked out from the file, and the messages stay
//! where they are, as when the index is there.
//!
//! What a table shows of an item partly comes from its messages: the title, the
//! cookies, the types. Every message is read once for that, in the order they
//! are stored. Before, they were all copied to the temporary files in that
//! order and read again from there in the order of the items: with a million
//! items, more than memory holds, that was a read from the disk for each.

use super::filed::{Pass, look_up};
use super::{
    BATCH_BYTES, BodyHash, Inflater, Names, StoredRow, par_map, par_map_all, parse_row, raw,
};
use crate::project::DerivedFields;
use crate::project::kept::Kept;
use std::collections::HashMap;
use std::sync::Arc;
use webprobe_session::history::index::{Chunk, ROWS, Strings, Types};
use webprobe_session::history::{Stored, encode_records};
use webprobe_support::body::{Body, store_all};
use webprobe_support::hist::HistEntry;

/// How many blocks of items are put together at a time.
const BLOCKS: usize = 64;

/// What tables show of an item that is in one of its messages.
#[derive(Clone, Default)]
struct OfRequest {
    params: bool,
    extension: String,
}

#[derive(Clone, Default)]
struct OfResponse {
    length: usize,
    mime: u16,
    content_type: String,
    title: String,
    cookies: String,
}

enum Facts {
    Request(Box<OfRequest>),
    Response(Box<OfResponse>),
}

impl OfRequest {
    fn of(message: Body) -> Self {
        let e = HistEntry {
            req_raw: message,
            ..Default::default()
        };
        let (params, extension, ..) = crate::net::derive_history_fields(&e);
        OfRequest { params, extension }
    }
}

impl OfResponse {
    fn of(message: Body) -> Self {
        let e = HistEntry {
            resp_raw: Some(message),
            ..Default::default()
        };
        let (.., title, cookies) = crate::net::derive_history_fields(&e);
        OfResponse {
            length: e.resp_raw.as_ref().map_or(0, |body| body.len()),
            mime: e.mime_code(),
            content_type: e.content_type(),
            title,
            cookies,
        }
    }
}

/// The facts by the start of the message's hash, which is enough to tell
/// millions apart.
#[derive(Default)]
struct Known {
    facts: HashMap<[u8; 16], Facts>,
    /// Messages that are the other kind than they look.
    odd: HashMap<[u8; 16], Facts>,
}

fn short(hash: &BodyHash) -> [u8; 16] {
    let mut start = [0; 16];
    start.copy_from_slice(&hash.0[..16]);
    start
}

impl Known {
    /// Read every message of the file once.
    fn read(conn: &rusqlite::Connection) -> Result<Self, rusqlite::Error> {
        let mut known = Known::default();
        let mut pass = Pass::over_all(conn, 1)?.pop();
        loop {
            let rows = pass.as_mut().map(|pass| pass.next(conn, BATCH_BYTES));
            let rows = rows.transpose()?.unwrap_or_default();
            if rows.is_empty() {
                return Ok(known);
            }
            let found = par_map(rows, Inflater::new, |inflater, (hash, packed)| {
                // A damaged one tells nothing here; the check reports it.
                let message = Body::from(inflater.unpack_all(packed).unwrap_or_default());
                let facts = if message.starts_with(b"HTTP/") {
                    Facts::Response(Box::new(OfResponse::of(message)))
                } else {
                    Facts::Request(Box::new(OfRequest::of(message)))
                };
                (short(&BodyHash(hash)), facts)
            });
            known.facts.extend(found);
        }
    }

    fn request(&self, hash: &BodyHash) -> Option<&OfRequest> {
        let key = short(hash);
        [&self.facts, &self.odd]
            .into_iter()
            .find_map(|facts| match facts.get(&key)? {
                Facts::Request(facts) => Some(&**facts),
                Facts::Response(_) => None,
            })
    }

    fn response(&self, hash: &BodyHash) -> Option<&OfResponse> {
        let key = short(hash);
        [&self.facts, &self.odd]
            .into_iter()
            .find_map(|facts| match facts.get(&key)? {
                Facts::Response(facts) => Some(&**facts),
                Facts::Request(_) => None,
            })
    }

    /// Have the facts of an item whose messages do not look like what they
    /// are: a response without a status line.
    fn complete(
        &mut self,
        conn: &rusqlite::Connection,
        [request, response, ..]: &Names,
    ) -> Result<(), rusqlite::Error> {
        let read = |hash: &BodyHash| -> Result<Body, rusqlite::Error> {
            let packed = look_up(conn, &hash.0)?;
            let bytes = packed.and_then(|packed| Inflater::new().unpack_all(packed).ok());
            Ok(bytes.unwrap_or_default().into())
        };
        if let Some(hash) = request
            && self.request(hash).is_none()
        {
            let facts = OfRequest::of(read(hash)?);
            let facts = Facts::Request(Box::new(facts));
            self.odd.insert(short(hash), facts);
        }
        if let Some(hash) = response
            && self.response(hash).is_none()
        {
            let facts = OfResponse::of(read(hash)?);
            let facts = Facts::Response(Box::new(facts));
            self.odd.insert(short(hash), facts);
        }
        Ok(())
    }

    /// The item of `row` as the index and its records list it.
    fn listed(&self, row: StoredRow, empty: &BodyHash) -> (HistEntry, Types, [Stored; 4]) {
        let names = row.hashes();
        let of_request = names[0].and_then(|hash| self.request(&hash));
        let of_request = of_request.cloned().unwrap_or_default();
        let of_response = names[1].and_then(|hash| self.response(&hash));
        let of_response = of_response.cloned().unwrap_or_default();
        let mut item = row.item;
        // Only whether they are there is asked of them below.
        item.response = names[1].map(|_| Body::default());
        let types = Types::known(of_response.mime, of_response.content_type.clone());
        item.derived = Some(Arc::new(DerivedFields {
            params: of_request.params,
            extension: of_request.extension,
            title: of_response.title,
            cookies: of_response.cookies,
            mime: of_response.mime,
            content_type: of_response.content_type,
            resp_len: of_response.length,
            mark: 0,
        }));
        let mut e = item.to_entry();
        e.resp_len = of_response.length;
        let stored = names.map(|name| match name {
            None => Stored::Absent,
            Some(hash) if hash == *empty => Stored::Empty,
            Some(hash) => Stored::As(hash.0),
        });
        (e, types, stored)
    }
}

/// The records of the `count` items from place `start` on, made from their rows
/// and messages: what the file has of them is damaged. `None` when the rows
/// are too.
pub(super) fn records(
    conn: &rusqlite::Connection,
    start: usize,
    count: usize,
) -> Result<Option<Body>, rusqlite::Error> {
    let mut some = conn.prepare(
        "SELECT h.row FROM history_order o JOIN history h ON h.key = o.key
         WHERE o.seq >= ?1 AND o.seq < ?2 ORDER BY o.seq",
    )?;
    let range = [start as i64, (start + count) as i64];
    let rows: Vec<Vec<u8>> = some
        .query_map(range, |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let read: Option<Vec<StoredRow>> = (rows.iter())
        .map(|bytes| serde_json::from_slice(bytes).ok())
        .collect();
    let Some(read) = read.filter(|read| read.len() == count) else {
        return Ok(None);
    };
    let empty = BodyHash::of(&[]);
    let mut known = Known::default();
    let mut listed = Vec::with_capacity(count);
    for row in read {
        known.complete(conn, &row.hashes())?;
        let (e, _, stored) = known.listed(row, &empty);
        listed.push((e, stored));
    }
    let records = encode_records(listed.iter().map(|(e, stored)| (e, *stored)));
    Ok(Some(store_all(&records)))
}

/// What [`list`] made of a file.
pub(super) struct Found {
    /// The lines and the records of each block, as they would be stored.
    pub blocks: Vec<(Chunk, Body)>,
    /// The rows of the items that are not in them: damaged, or gone.
    pub left_out: Vec<Kept>,
}

/// The items of the file in their order. `None` when they are not listed by
/// their ids: the project is then read whole. A row that cannot be read is
/// left out and handed over: one of a million must not keep the project closed
/// (#1838).
pub(super) fn list(conn: &rusqlite::Connection) -> Result<Option<Found>, rusqlite::Error> {
    let empty = BodyHash::of(&[]);
    let mut known = Known::read(conn)?;
    // An empty message has no row.
    let none = Facts::Request(Box::default());
    known.facts.insert(short(&empty), none);
    let none = Facts::Response(Box::default());
    known.odd.insert(short(&empty), none);

    let strings = Arc::new(Strings::default());
    let mut all = conn.prepare(
        "SELECT o.seq, o.key, h.row FROM history_order o
         LEFT JOIN history h ON h.key = o.key ORDER BY o.seq",
    )?;
    let mut found = all.query([])?;
    let mut parts = Vec::new();
    let mut left_out = Vec::new();
    let mut at = 0i64;
    loop {
        let mut rows: Vec<(i64, Option<Vec<u8>>)> = Vec::new();
        while rows.len() < BLOCKS * ROWS
            && let Some(row) = found.next()?
        {
            if row.get::<_, i64>(0)? != at {
                return Ok(None);
            }
            at += 1;
            rows.push((row.get(1)?, raw(row.get_ref(2)?)));
        }
        if rows.is_empty() {
            return Ok(Some(Found {
                blocks: parts,
                left_out,
            }));
        }
        let read = par_map(
            rows,
            || (),
            |(), (key, bytes)| (key, parse_row::<StoredRow>(key, bytes.as_deref())),
        );
        let mut sound = Vec::with_capacity(read.len());
        for (key, row) in read {
            match row {
                Ok(row) if row.item.id.cast_signed() != key => return Ok(None),
                Ok(row) => sound.push(row),
                // Listed by their numbers, so the key is the number.
                Err(kept) => left_out.push(Kept {
                    item: Some(key.cast_unsigned()),
                    ..*kept
                }),
            }
        }
        let mut read = sound;
        for row in &read {
            known.complete(conn, &row.hashes())?;
        }
        let mut blocks = Vec::new();
        while !read.is_empty() {
            let rest = read.split_off(read.len().min(ROWS));
            blocks.push(std::mem::replace(&mut read, rest));
        }
        parts.extend(par_map_all(blocks, |block| {
            let mut chunk = Chunk::new(strings.clone());
            let mut listed = Vec::with_capacity(block.len());
            for row in block {
                let (e, types, stored) = known.listed(row, &empty);
                chunk.push_with(&e, &types);
                listed.push((e, stored));
            }
            let records = encode_records(listed.iter().map(|(e, stored)| (e, *stored)));
            (chunk, store_all(&records))
        }));
    }
}
