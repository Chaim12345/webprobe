//! The dictionaries of a project file (format 5): what its messages and its
//! rows have in common, so that a message of 200 bytes is not stored with all
//! that every other one has too.
//!
//! A dictionary is made once for each kind, from a sample of the project, when
//! it has enough items ([`ENOUGH`]). It is never replaced: what is packed with
//! it is not readable without it. The file has two copies of it, and what is
//! packed names it by its hash.
//!
//! It holds pieces of the messages it was made from. So neither it nor what is
//! packed with it goes into another file: [`super::filed::look_up`] unpacks
//! what it gives away, and a save to another file makes its own.

use super::WRONG_LENGTH;
use std::borrow::Cow;
use std::sync::Arc;
use webprobe_support::sync::Mutex;
use zstd_safe::{CCtx, CDict, DCtx, DDict};

pub(super) const TABLE: &str = "CREATE TABLE IF NOT EXISTS dictionary(kind TEXT NOT NULL,
     copy INTEGER NOT NULL, name BLOB NOT NULL, data BLOB NOT NULL, PRIMARY KEY(kind, copy));";
const MESSAGES: &str = "messages";
const ROWS: &str = "rows";
const COPIES: i64 = 2;

/// A project with fewer items has no dictionaries: they would take more room
/// than they save, and say little about what comes later.
pub(super) const ENOUGH: usize = 1_000;
/// What is shorter is not worth packing. What is longer has enough in common
/// with itself; and nothing longer is unpacked, whatever a file says.
pub(super) const LEAST: usize = 64;
pub(super) const MOST: usize = 128 << 10;

const MESSAGES_BYTES: usize = 32 << 10;
const ROWS_BYTES: usize = 16 << 10;
/// How much of a project a dictionary is made from. From eight times as much it
/// takes four times as long and the messages come out less than a hundredth
/// shorter.
const SAMPLE_BYTES: usize = 512 << 10;
const SAMPLE_ITEMS: usize = 3_000;
/// How much of one message.
const PIECE: usize = 16 << 10;
const LEVEL: i32 = 3;

/// The first byte of a packed row. That of any other row is a brace.
const PACKED_ROW: u8 = 1;

/// The first bytes of the SHA-256 of a dictionary.
type Name = [u8; 8];

pub(super) struct Dictionary {
    name: Name,
    pack: CDict<'static>,
    unpack: DDict<'static>,
}

fn name_of(data: &[u8]) -> Name {
    use sha2::Digest as _;
    let mut name = Name::default();
    let len = name.len();
    name.copy_from_slice(&sha2::Sha256::digest(data)[..len]);
    name
}

/// The dictionaries of the files this process read or wrote.
static KNOWN: Mutex<Vec<Arc<Dictionary>>> = Mutex::new(Vec::new());

fn known(name: &Name) -> Option<Arc<Dictionary>> {
    KNOWN.lock().iter().find(|d| d.name == *name).cloned()
}

/// Whether what `data` is packed with is at hand.
pub(super) fn is_known(data: &[u8]) -> bool {
    data.first_chunk().is_some_and(|name| known(name).is_some())
}

fn add(data: &[u8]) -> Option<Arc<Dictionary>> {
    let name = name_of(data);
    if let Some(dictionary) = known(&name) {
        return Some(dictionary);
    }
    let made = Arc::new(Dictionary {
        name,
        pack: CDict::try_create(data, LEVEL)?,
        unpack: DDict::try_create(data)?,
    });
    KNOWN.lock().push(made.clone());
    Some(made)
}

/// Forget those of a file, as a process that has not read it yet.
#[cfg(test)]
pub(super) fn forget(path: &std::path::Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut names = conn.prepare("SELECT name FROM dictionary").unwrap();
    let names: Vec<Name> = (names.query_map([], |r| r.get(0)).unwrap())
        .collect::<Result<_, _>>()
        .unwrap();
    KNOWN.lock().retain(|d| !names.contains(&d.name));
}

/// The dictionaries of one file; none before it has enough items.
#[derive(Clone, Default)]
pub(super) struct Dictionaries {
    pub(super) messages: Option<Arc<Dictionary>>,
    pub(super) rows: Option<Arc<Dictionary>>,
}

/// Those of the file `conn` reads, which are known from then on. One whose
/// copies are both damaged is left out.
pub(super) fn load(conn: &rusqlite::Connection) -> Result<Dictionaries, rusqlite::Error> {
    let mut found = Dictionaries::default();
    if !conn.table_exists(None, "dictionary")? {
        return Ok(found);
    }
    let mut names = conn.prepare("SELECT rowid, kind, name FROM dictionary ORDER BY copy")?;
    let mut data = conn.prepare("SELECT data FROM dictionary WHERE rowid = ?1")?;
    let mut rows = names.query([])?;
    while let Some(row) = rows.next()? {
        let slot = match row.get_ref(1)?.as_bytes().unwrap_or_default() {
            kind if kind == MESSAGES.as_bytes() => &mut found.messages,
            kind if kind == ROWS.as_bytes() => &mut found.rows,
            _ => continue,
        };
        let Ok(name) = row.get::<_, Name>(2) else {
            continue;
        };
        if slot.is_some() {
            continue;
        }
        *slot = known(&name);
        if slot.is_none()
            && let Ok(data) = data.query_row([row.get::<_, i64>(0)?], |r| r.get::<_, Vec<u8>>(0))
            && name_of(&data) == name
        {
            *slot = add(&data);
        }
    }
    Ok(found)
}

/// Whether a file has a dictionary of either kind, be it a damaged one.
fn has_any(conn: &rusqlite::Connection) -> Result<bool, rusqlite::Error> {
    conn.prepare("SELECT 1 FROM dictionary LIMIT 1")?.exists([])
}

/// The dictionaries of the file a save writes, which are made now when it has
/// none and `count` items are enough. `item` gives the row and the messages of
/// one of them.
pub(super) fn for_save(
    conn: &rusqlite::Connection,
    count: usize,
    item: impl Fn(usize) -> Option<(Vec<u8>, Vec<webprobe_support::body::Body>)>,
) -> Result<Dictionaries, rusqlite::Error> {
    conn.execute_batch(TABLE)?;
    let found = load(conn)?;
    if count < ENOUGH || has_any(conn)? {
        return Ok(found);
    }
    // Made from few items that are all alike, one can fail. It is tried again
    // when there are twice as many.
    const TRIED: &str = "dictionary_tried";
    let tried = super::meta_value(conn, TRIED)?
        .and_then(|n| String::from_utf8(n).ok()?.parse::<usize>().ok());
    if tried.is_some_and(|tried| count / 2 < tried) {
        return Ok(found);
    }
    let (mut messages, mut rows) = (Sample::default(), Sample::default());
    // All over the project, wherever the sample is full.
    let step = if count.is_multiple_of(7919) {
        7907
    } else {
        7919
    };
    for n in 0..count.min(SAMPLE_ITEMS) {
        if messages.is_full() && rows.is_full() {
            break;
        }
        let Some((row, bodies)) = item(n * step % count) else {
            continue;
        };
        rows.add(&row);
        bodies.iter().for_each(|body| messages.add(body));
    }
    let mut put = conn.prepare(
        "INSERT OR REPLACE INTO dictionary(kind, copy, name, data) VALUES (?1, ?2, ?3, ?4)",
    )?;
    // Side by side: each takes a tenth of a second.
    let samples = vec![(messages, MESSAGES_BYTES), (rows, ROWS_BYTES)];
    let mut trained = super::par_map_all(samples, |(sample, size)| sample.dictionary(size));
    let (rows, messages) = (trained.pop().flatten(), trained.pop().flatten());
    let mut write = |kind, data: Option<Vec<u8>>| -> Result<_, rusqlite::Error> {
        let Some(data) = data else {
            return Ok(None);
        };
        let Some(made) = add(&data) else {
            return Ok(None);
        };
        for copy in 0..COPIES {
            put.execute(rusqlite::params![kind, copy, made.name, data])?;
        }
        Ok(Some(made))
    };
    let made = Dictionaries {
        messages: write(MESSAGES, messages)?,
        rows: write(ROWS, rows)?,
    };
    if made.messages.is_none() && made.rows.is_none() {
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)",
            rusqlite::params![TRIED, count.to_string().into_bytes()],
        )?;
    }
    Ok(made)
}

/// Pieces of a project, one after the other.
#[derive(Default)]
struct Sample {
    bytes: Vec<u8>,
    sizes: Vec<usize>,
}

impl Sample {
    fn is_full(&self) -> bool {
        self.bytes.len() >= SAMPLE_BYTES
    }

    fn add(&mut self, piece: &[u8]) {
        let piece = &piece[..piece.len().min(PIECE)];
        if !self.is_full() && !piece.is_empty() {
            self.bytes.extend_from_slice(piece);
            self.sizes.push(piece.len());
        }
    }

    /// A dictionary of at most `size` bytes; `None` when the sample has nothing
    /// to make one from.
    fn dictionary(&self, size: usize) -> Option<Vec<u8>> {
        let mut data = vec![0; size];
        let len = zstd_safe::train_from_buffer(&mut data[..], &self.bytes, &self.sizes).ok()?;
        data.truncate(len);
        // Its number, which zstd would repeat in all that is packed. It is
        // named by its hash here; 0 is none.
        data.get_mut(4..8)?.fill(0);
        Some(data)
    }
}

/// Packs with one dictionary.
pub(super) struct Packer {
    context: CCtx<'static>,
    with: Arc<Dictionary>,
}

impl Packer {
    pub(super) fn new(with: Option<&Arc<Dictionary>>) -> Option<Self> {
        Some(Packer {
            with: with?.clone(),
            context: CCtx::try_create()?,
        })
    }

    /// `bytes` after `start`, the dictionary's name and packed; `None` when that
    /// saves less than a tenth.
    fn after(&mut self, start: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        if !(LEAST..=MOST).contains(&bytes.len()) {
            return None;
        }
        let mut out = vec![0; bytes.len() - bytes.len().div_ceil(10)];
        let head = [start, &self.with.name].concat();
        let (front, room) = out.split_at_mut_checked(head.len())?;
        front.copy_from_slice(&head);
        let packed = self
            .context
            .compress_using_cdict(room, bytes, &self.with.pack);
        out.truncate(head.len() + packed.ok()?);
        out.shrink_to_fit();
        Some(out)
    }

    pub(super) fn message(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        self.after(&[], bytes)
    }

    pub(super) fn row(&mut self, row: &[u8]) -> Option<Vec<u8>> {
        self.after(&[PACKED_ROW], row)
    }
}

/// Unpacks with any dictionary that is known.
#[derive(Default)]
pub(super) struct Unpacker {
    context: Option<DCtx<'static>>,
    last: Option<Arc<Dictionary>>,
}

impl Unpacker {
    /// Unpack `data` into `out`, which has the length it is to have.
    pub(super) fn unpack(&mut self, data: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
        const LOST: &str = "the dictionary it is packed with is damaged or missing";
        let (name, frame) = data.split_first_chunk::<8>().ok_or(WRONG_LENGTH)?;
        if self.last.as_ref().is_none_or(|last| last.name != *name) {
            self.last = Some(known(name).ok_or(LOST)?);
        }
        let with = self.last.as_ref().ok_or(LOST)?;
        if self.context.is_none() {
            self.context = DCtx::try_create();
        }
        let context = self.context.as_mut().ok_or("there is no memory for it")?;
        match context.decompress_using_ddict(out, frame, &with.unpack) {
            Ok(len) if len == out.len() => Ok(()),
            Ok(_) => Err(WRONG_LENGTH),
            Err(_) => Err("it does not decompress"),
        }
    }
}

/// `data` unpacked, which is `len` bytes long, for who unpacks one now and
/// then or from any thread.
pub(super) fn unpacked(data: &[u8], len: usize) -> Result<Vec<u8>, &'static str> {
    // As many as were ever at work at once; each is some 100 KB.
    static IDLE: Mutex<Vec<Unpacker>> = Mutex::new(Vec::new());
    let len = Some(len).filter(|len| *len <= MOST).ok_or(WRONG_LENGTH)?;
    let mut out = vec![0; len];
    let mut unpacker = IDLE.lock().pop().unwrap_or_default();
    let done = unpacker.unpack(data, &mut out);
    IDLE.lock().push(unpacker);
    done.map(|()| out)
}

/// The JSON of a stored row, packed or not.
pub(super) fn unpack_row(row: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    let Some((&PACKED_ROW, data)) = row.split_first() else {
        return Ok(Cow::Borrowed(row));
    };
    let frame = data.get(8..).ok_or(WRONG_LENGTH)?;
    let len = zstd_safe::get_frame_content_size(frame).map_err(|_| "it does not decompress")?;
    let len = len.and_then(|len| usize::try_from(len).ok());
    unpacked(data, len.ok_or(WRONG_LENGTH)?).map(Cow::Owned)
}
