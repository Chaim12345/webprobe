//! Message bytes that cost a pointer to clone, and the on-disk store that keeps
//! Proxy history out of RAM (N-06).
//!
//! A [`Body`] is either inline (`Arc<[u8]>`) or a range of a memory-mapped
//! segment file. Proxy history moves every body it keeps into the store
//! ([`spill`]), so an unbounded history costs file-backed pages the kernel can
//! drop and reread, not anonymous memory; and the many places that copy
//! history (site map, reports, scans, project save) copy handles, not bytes.
//!
//! Segments are append-only files under the cache directory, mapped and then
//! unlinked at once: the mapping keeps them alive for the process, and nothing
//! is left on disk after it exits, even after a crash. The project file
//! remains the only durable copy (it is written from these handles).
//! Measured before this change (debug build): 20k items with 4 KB bodies held
//! 95 MB, and a save took 4.3 s on the UI thread.

use crate::sync::Mutex;
use std::collections::HashSet;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// Bytes of one message. Derefs to `[u8]`.
#[derive(Clone)]
pub struct Body(Repr);

#[derive(Clone)]
enum Repr {
    Inline(Arc<[u8]>),
    Stored {
        seg: Arc<Segment>,
        /// Segments are [`SEGMENT`] long, and a body longer than that starts
        /// its own, so an offset fits (#1696: a history row has four bodies).
        off: u32,
        len: usize,
    },
    /// In a project file, read when the bytes are first asked for.
    Filed(Arc<Filed>),
}

/// The SHA-256 of a message, which is what a project file finds it by.
pub type BodyHash = [u8; 32];

/// A message in a project file: its hash, and for an error the item it
/// belongs to and which of the item's four messages it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named {
    pub hash: BodyHash,
    pub item: u64,
    pub part: u8,
}

/// Why a message of a project file cannot be read, in words for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreadable(pub String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreadable {}

/// The messages of a project file (DL-6). Whoever reads one waits for the
/// disk, so the UI thread asks [`Body::is_at_hand`] first.
pub trait Bodies: Send + Sync {
    /// Read a message. An error has been reported to the user when this
    /// returns; the text is for a caller that has to stop because of it.
    fn read(&self, named: &Named) -> Result<Body, Unreadable>;
    /// [`Self::read`], and remember the message for a while: it is shown,
    /// and will be asked for again.
    fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable>;
    /// The records of block `n` of the project's items: titles, notes, the
    /// names of their messages. Read from the file when they are not in yet.
    fn records(&self, n: usize) -> Result<&Body, Unreadable>;
    /// Whether [`Self::records`] returns without reading.
    fn has_records(&self, n: usize) -> bool;
    /// A message as it is stored, unchecked, from any file that has it but
    /// `except` (without symbolic links), which is being written. `None` when
    /// none has it.
    fn packed(&self, hash: &BodyHash, except: &Path) -> Result<Option<Packed>, Unreadable>;
    /// A message that is remembered, or `Some(None)` for one that cannot be
    /// read. Reads nothing.
    fn at_hand(&self, hash: &BodyHash) -> Option<Option<Body>>;
    /// The hashes of the messages `test` accepts: all of them are read in
    /// the order they are stored, which for a whole history is far quicker
    /// than one at a time. `progress` is told what part of them is done, from 0
    /// to 1. `None` when `stopped`, which is asked before each message, or
    /// when they cannot be read.
    fn matching(
        &self,
        test: &(dyn Fn(&[u8]) -> bool + Sync),
        stopped: &(dyn Fn() -> bool + Sync),
        progress: &(dyn Fn(f64) + Sync),
    ) -> Option<HashSet<BodyHash>>;
}

/// A message as a project file has it, for a copy to another one.
pub struct Packed {
    /// How the bytes are compressed, in the numbers of the file format.
    pub codec: i64,
    pub raw_len: i64,
    pub data: Vec<u8>,
}

struct Filed {
    bodies: Arc<dyn Bodies>,
    named: Named,
    /// The message once read; `None` in it when that failed.
    bytes: OnceLock<Option<Body>>,
}

impl Filed {
    fn bytes(&self) -> &[u8] {
        let read = || self.bodies.read(&self.named).ok();
        (self.bytes.get_or_init(read).as_deref()).unwrap_or_default()
    }
}

/// Messages that may still be in a project file.
impl Body {
    /// The message `named` of a project file, which is not read yet.
    pub fn filed(bodies: Arc<dyn Bodies>, named: Named) -> Body {
        Body(Repr::Filed(Arc::new(Filed {
            bodies,
            named,
            bytes: OnceLock::new(),
        })))
    }

    /// Which message of a project file this is, and where that is read.
    pub fn filed_as(&self) -> Option<(&Named, &Arc<dyn Bodies>)> {
        match &self.0 {
            Repr::Filed(filed) => Some((&filed.named, &filed.bodies)),
            _ => None,
        }
    }

    /// This body for someone who keeps it long: of one in a project file only
    /// where it is, not the bytes read so far.
    pub fn unread(&self) -> Body {
        match self.filed_as() {
            Some((named, bodies)) => Body::filed(bodies.clone(), *named),
            None => self.clone(),
        }
    }

    /// Whether the bytes can be had without reading a project file.
    pub fn is_at_hand(&self) -> bool {
        let Repr::Filed(filed) = &self.0 else {
            return true;
        };
        filed.bytes.get().is_some()
            || filed
                .bodies
                .at_hand(&filed.named.hash)
                .is_some_and(|body| filed.bytes.set(body).is_ok())
    }

    /// Read the bytes now, so that they are at hand afterwards, here and for
    /// other handles to the same message.
    pub fn read_ahead(&self) {
        if let Repr::Filed(filed) = &self.0 {
            let read = || filed.bodies.read_ahead(&filed.named).ok();
            filed.bytes.get_or_init(read);
        }
    }

    /// The bytes, or why they cannot be read: for a writer, which must not
    /// take a message that is not there for an empty one.
    pub fn checked(&self) -> Result<&[u8], Unreadable> {
        let Repr::Filed(filed) = &self.0 else {
            return Ok(self);
        };
        if filed.bytes.get().is_none() {
            let body = filed.bodies.read(&filed.named)?;
            let _ = filed.bytes.set(Some(body));
        }
        let read = filed.bytes.get().and_then(Option::as_deref);
        read.ok_or_else(|| Unreadable("a message of the project file could not be read".into()))
    }

    /// Give `h` what tells these bytes from others, without reading them when
    /// they are in a file. Two handles to the same bytes may differ in it.
    pub fn identify(&self, h: &mut impl std::hash::Hasher) {
        use std::hash::Hash as _;
        match (&self.0, self.stored_key()) {
            (Repr::Filed(filed), _) => (2u8, filed.named.hash).hash(h),
            // A stored body is never rewritten and its key is never used
            // again, so the key names its content.
            (_, Some(key)) => (1u8, key).hash(h),
            _ => (0u8, &self[..]).hash(h),
        }
    }

    /// Whether these are the same bytes at the same place. Reads nothing.
    pub fn same_place(&self, other: &Body) -> bool {
        match (self.filed_as(), other.filed_as()) {
            (Some((a, _)), Some((b, _))) => a.hash == b.hash,
            (None, None) => {
                std::ptr::eq(self.as_ptr(), other.as_ptr()) && self.len() == other.len()
            }
            _ => false,
        }
    }
}

impl Body {
    /// True when the bytes live in the on-disk store.
    pub fn is_stored(&self) -> bool {
        matches!(self.0, Repr::Stored { .. })
    }

    /// The address and length of bytes in the on-disk store, `None` for
    /// inline bytes. Segments are append-only and stay mapped while a body
    /// in them is held, so two bodies held at the same time with the same
    /// range hold the same bytes. To remember a body that may be dropped
    /// meanwhile, use [`Self::stored_key`].
    pub fn stored_identity(&self) -> Option<(usize, usize)> {
        match &self.0 {
            Repr::Inline(_) => None,
            Repr::Stored { seg, off, len } => {
                Some((seg.map.as_ptr() as usize + *off as usize, *len))
            }
            // Once read, by the bytes, which handles to the same message share
            // while the project file remembers it.
            Repr::Filed(filed) => match &filed.bytes.get()?.as_ref()?.0 {
                Repr::Inline(bytes) => Some((bytes.as_ptr() as usize, bytes.len())),
                _ => filed.bytes.get()?.as_ref()?.stored_identity(),
            },
        }
    }
}

impl Body {
    /// Names bytes in the on-disk store for the life of the process: the
    /// number of their segment, their place in it and their length. A
    /// segment that is gone can leave its address to another one, but its
    /// number is not given out again.
    pub fn stored_key(&self) -> Option<(u64, u32, usize)> {
        match &self.0 {
            Repr::Inline(_) | Repr::Filed(_) => None,
            Repr::Stored { seg, off, len } => Some((seg.number, *off, *len)),
        }
    }
}

impl Body {
    /// `len` bytes of this body from `from` on, or what there is of them. Of
    /// a stored body nothing is copied: the part is in the store too.
    pub fn part(&self, from: usize, len: usize) -> Body {
        let end = from.saturating_add(len).min(self.len());
        let from = from.min(end);
        if from == end {
            return Body::default();
        }
        if let Repr::Stored { seg, off, .. } = &self.0
            && let Some(off) = u32::try_from(from).ok().and_then(|n| off.checked_add(n))
        {
            let (seg, len) = (seg.clone(), end - from);
            return Body(Repr::Stored { seg, off, len });
        }
        Body::from(&self[from..end])
    }
}

impl Deref for Body {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline(a) => a,
            // SAFETY: [off, off + len) was written before this Body was
            // created and is never written again (segments are append-only);
            // the Arc keeps the mapping alive.
            Repr::Stored { seg, off, len } => unsafe {
                std::slice::from_raw_parts(seg.map.as_ptr().add(*off as usize), *len)
            },
            Repr::Filed(filed) => filed.bytes(),
        }
    }
}

impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Default for Body {
    fn default() -> Self {
        Body(Repr::Inline(Arc::from(&[][..])))
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not read to be printed.
        if let Repr::Filed(filed) = &self.0 {
            return write!(f, "Body({:?}, in a project file)", filed.named);
        }
        write!(
            f,
            "Body({} bytes{})",
            self.len(),
            if self.is_stored() { ", stored" } else { "" }
        )
    }
}

impl PartialEq for Body {
    fn eq(&self, other: &Body) -> bool {
        **self == **other
    }
}
impl Eq for Body {}
impl PartialEq<[u8]> for Body {
    fn eq(&self, other: &[u8]) -> bool {
        **self == *other
    }
}
impl PartialEq<Vec<u8>> for Body {
    fn eq(&self, other: &Vec<u8>) -> bool {
        **self == other[..]
    }
}
impl PartialEq<Body> for Vec<u8> {
    fn eq(&self, other: &Body) -> bool {
        self[..] == **other
    }
}
impl PartialEq<Body> for [u8] {
    fn eq(&self, other: &Body) -> bool {
        *self == **other
    }
}
impl PartialEq<str> for Body {
    fn eq(&self, other: &str) -> bool {
        **self == *other.as_bytes()
    }
}
impl PartialEq<&str> for Body {
    fn eq(&self, other: &&str) -> bool {
        **self == *other.as_bytes()
    }
}

impl From<Vec<u8>> for Body {
    fn from(v: Vec<u8>) -> Self {
        Body(Repr::Inline(Arc::from(v)))
    }
}
/// The same bytes, not a copy of them.
impl From<Arc<[u8]>> for Body {
    fn from(v: Arc<[u8]>) -> Self {
        Body(Repr::Inline(v))
    }
}
impl From<&[u8]> for Body {
    fn from(v: &[u8]) -> Self {
        Body(Repr::Inline(Arc::from(v)))
    }
}
impl<const N: usize> From<&[u8; N]> for Body {
    fn from(v: &[u8; N]) -> Self {
        Body(Repr::Inline(Arc::from(&v[..])))
    }
}
impl From<String> for Body {
    fn from(v: String) -> Self {
        v.into_bytes().into()
    }
}
impl From<&str> for Body {
    fn from(v: &str) -> Self {
        v.as_bytes().into()
    }
}
impl From<&Body> for Body {
    fn from(v: &Body) -> Self {
        v.clone()
    }
}

/// One mapped segment file (already unlinked). Bytes are written with
/// `pwrite` through `file`, so a full disk is an error; writing through the
/// mapping into a sparse file would raise SIGBUS instead. Reads use the map.
struct Segment {
    map: memmap2::MmapRaw,
    file: std::fs::File,
    /// Its own among all segments of this process ([`Body::stored_key`]).
    number: u64,
}

impl Segment {
    fn new(map: memmap2::MmapRaw, file: std::fs::File) -> Arc<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Arc::new(Segment { map, file, number })
    }
}

/// Bodies smaller than this stay inline: a handle costs about as much.
const MIN_SPILL: usize = 256;
/// Segment size; a larger body gets a segment of its own size.
const SEGMENT: usize = 64 << 20;

struct Store {
    dir: Option<PathBuf>,
    current: Option<(Arc<Segment>, usize, usize)>,
    next: u64,
    /// After a failure, bodies stay inline until this time; then the store
    /// is tried again (a full disk may have been cleared).
    retry_at: Option<std::time::Instant>,
}

fn store() -> &'static Mutex<Store> {
    static S: OnceLock<Mutex<Store>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(Store {
            dir: store_dir(),
            current: None,
            next: 0,
            retry_at: None,
        })
    })
}

/// How many bodies were put into the store so far. While it stands still,
/// nothing is being recorded.
pub fn writes() -> u64 {
    WRITES.load(std::sync::atomic::Ordering::Relaxed)
}

static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static CHOSEN_DIR: OnceLock<PathBuf> = OnceLock::new();

/// The directory the user chose for temporary files (Settings > Suite >
/// Temporary files location). It applies to a store not yet made, so the
/// app sets it at start, before any body is recorded; later calls do
/// nothing.
pub fn set_store_dir(dir: PathBuf) {
    let _ = CHOSEN_DIR.set(dir);
}

/// Where the store puts its files: `WEBPROBE_BODY_DIR`, else the chosen
/// directory, else the default.
fn pick_dir(
    env: Option<PathBuf>,
    chosen: Option<PathBuf>,
    default: Option<PathBuf>,
) -> Option<PathBuf> {
    env.or(chosen).or(default)
}

/// The default: `$XDG_CACHE_HOME/webprobe`, else
/// `~/.cache/webprobe`; on Windows `%LOCALAPPDATA%\webprobe\cache`. Not the
/// temp dir: `/tmp` is often tmpfs, which is RAM.
fn store_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let default = if cfg!(windows) {
        env("LOCALAPPDATA").map(|d| d.join("webprobe").join("cache"))
    } else {
        env("XDG_CACHE_HOME")
            .map(|d| d.join("webprobe"))
            .or_else(|| env("HOME").map(|d| d.join(".cache").join("webprobe")))
    };
    pick_dir(env("WEBPROBE_BODY_DIR"), CHOSEN_DIR.get().cloned(), default)
}

impl Store {
    fn segment(&mut self, need: usize) -> std::io::Result<(Arc<Segment>, usize)> {
        if let Some((seg, used, cap)) = &self.current
            && cap - used >= need
        {
            return Ok((seg.clone(), *used));
        }
        let dir = self
            .dir
            .clone()
            .ok_or_else(|| std::io::Error::other("no body store directory"))?;
        std::fs::create_dir_all(&dir)?;
        let cap = need.max(SEGMENT);
        let path = dir.join(format!("bodies-{}-{}", std::process::id(), self.next));
        self.next += 1;
        let file = private_temp_options().open(&path)?;
        let mapped = file.set_len(cap as u64).and_then(|()| {
            memmap2::MmapOptions::new()
                .len(cap)
                .map_raw_read_only(&file)
        });
        // Unlinked at once: the mapping and the handle keep the data for this
        // process and nothing outlives it.
        let _ = std::fs::remove_file(&path);
        let seg = Segment::new(mapped?, file);
        self.current = Some((seg.clone(), 0, cap));
        Ok((seg, 0))
    }
}

/// A private, already-unlinked file in the body store's directory, for
/// bytes whose final size is not known yet (a streaming response being
/// recorded). `None` when there is no store directory.
pub fn scratch_file() -> Option<std::fs::File> {
    let dir = store().lock().dir.clone()?;
    std::fs::create_dir_all(&dir).ok()?;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = dir.join(format!(
        "stream-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let file = private_temp_options().open(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    Some(file)
}

/// How a store file is opened: new, read-write, private to this user from
/// the first moment (traffic is sensitive), and gone with the process. On
/// Unix the caller unlinks it at once; Windows cannot remove an open file,
/// so it is opened delete-on-close and shared for deletion instead.
fn private_temp_options() -> std::fs::OpenOptions {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE.
        opts.share_mode(0x1 | 0x2 | 0x4);
        // FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE.
        opts.attributes(0x100);
        opts.custom_flags(0x0400_0000);
    }
    opts
}

impl Body {
    /// The first `len` bytes of `file` (written through it), mapped: the
    /// bytes stay file-backed, not in anonymous memory.
    pub fn from_file(file: std::fs::File, len: usize) -> std::io::Result<Body> {
        if len == 0 {
            return Ok(Body::default());
        }
        let map = memmap2::MmapOptions::new()
            .len(len)
            .map_raw_read_only(&file)?;
        let seg = Segment::new(map, file);
        Ok(Body(Repr::Stored { seg, off: 0, len }))
    }
}

/// `body` moved into the on-disk store (a clone when it is small, already
/// stored, or the store is unavailable; the first failure is logged and
/// later bodies stay inline).
///
/// The store lock is held only to reserve the byte range; the bytes are
/// written after it is released (#1695), so connection threads recording
/// history at once do not write their bodies one after the other. That is
/// sound because nothing can read a reserved range before its `Body`
/// exists:
/// * a range is handed out once (`used` moves past it under the lock, and
///   is never moved back, not even when the write fails), so no other
///   writer touches it;
/// * the only readers of a segment are `Body` values (`Deref`,
///   `stored_identity`), each confined to its own range, and the `Body` of
///   this range is created below, after the write returned;
/// * the writer holds its own `Arc<Segment>`: a segment replaced as
///   `current` meanwhile (full, or dropped after another writer's failure)
///   stays open and mapped until this write and every `Body` in it are
///   gone. Its path was unlinked when it was created, so no later
///   `remove_file` or new segment (a fresh `next` number) can reach it.
pub fn spill(body: &Body) -> Body {
    spill_in(store(), body)
}

fn spill_in(store: &Mutex<Store>, body: &Body) -> Body {
    // Whoever spills a body keeps it, perhaps longer than its project is open.
    if body.filed_as().is_some() {
        return spill_in(store, &Body::from(&body[..]));
    }
    if body.is_stored() || body.len() < MIN_SPILL {
        return body.clone();
    }
    stash(store, body).unwrap_or_else(|| body.clone())
}

/// `bytes` as a [`Body`] in the on-disk store, copied once: no heap copy is
/// made first, as [`spill`] would need. For bytes read out of another mapped
/// file. Inline when small or when the store is unavailable.
pub fn store_slice(bytes: &[u8]) -> Body {
    if bytes.len() < MIN_SPILL {
        return Body::from(bytes);
    }
    stash(store(), bytes).unwrap_or_else(|| Body::from(bytes))
}

/// `bytes` in the on-disk store however few they are: for a caller that keeps
/// one handle to many small things. In memory when the store is unavailable.
pub fn store_all(bytes: &[u8]) -> Body {
    if bytes.is_empty() {
        return Body::default();
    }
    stash(store(), bytes).unwrap_or_else(|| Body::from(bytes))
}

/// Write `body` to the store; None when it could not be.
fn stash(store: &Mutex<Store>, body: &[u8]) -> Option<Body> {
    WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let len = body.len();
    let reserved = {
        let mut st = store.lock();
        // A failed store is left alone for a minute; the first attempt
        // after that is a retry, which alone may clear the failure.
        let retry = st.retry_at.is_some();
        if st.retry_at.is_some_and(|t| std::time::Instant::now() < t) {
            return None;
        }
        match st.segment(len) {
            Ok((seg, off)) => {
                if let Some((_, used, _)) = &mut st.current {
                    *used = off + len;
                }
                Ok((seg, off, retry))
            }
            Err(e) => {
                st.failed(None);
                Err(e)
            }
        }
    };
    let Ok((seg, off, retry)) = reserved else {
        return None;
    };
    let at = u32::try_from(off).ok()?;
    #[cfg(not(test))]
    let written = write_at(&seg, off, body);
    #[cfg(test)]
    let written = tests::while_writing(body).and_then(|()| write_at(&seg, off, body));
    match written {
        Ok(()) => {
            if retry {
                store.lock().retry_at = None;
            }
            Some(Body(Repr::Stored { seg, off: at, len }))
        }
        Err(_e) => {
            store.lock().failed(Some(&seg));
            None
        }
    }
}

impl Store {
    /// A segment could not be created, or a write into `seg` failed: log
    /// the first failure, back off for a minute and start a fresh segment
    /// next time. The segment in use is kept when the failed write went
    /// into an older one.
    fn failed(&mut self, seg: Option<&Arc<Segment>>) {
        if self.retry_at.is_none() {
            tracing::warn!(target: "webprobe", event_code = "body.store.failed", "Body store failed; keeping history in memory temporarily");
        }
        if seg.is_none_or(|seg| {
            self.current
                .as_ref()
                .is_some_and(|(current, _, _)| Arc::ptr_eq(current, seg))
        }) {
            self.current = None;
        }
        self.retry_at = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    }
}

/// Write `body` at `off` of the segment with `pwrite`: [off, off + len) was
/// reserved for this write alone and is inside the file; no reader can see
/// it until the Body is returned (see [`spill`]).
#[cfg(unix)]
fn write_at(seg: &Segment, off: usize, body: &[u8]) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(&seg.file, body, off as u64)
}

#[cfg(windows)]
fn write_at(seg: &Segment, mut off: usize, mut body: &[u8]) -> std::io::Result<()> {
    while !body.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(&seg.file, body, off as u64)?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        off += n;
        body = &body[n..];
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_at(_seg: &Segment, _off: usize, _body: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::other("no body store on this platform"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chosen_directory_replaces_the_default_and_the_environment_wins() {
        let p = |s: &str| Some(PathBuf::from(s));
        assert_eq!(pick_dir(None, p("/chosen"), p("/default")), p("/chosen"));
        assert_eq!(pick_dir(None, None, p("/default")), p("/default"));
        assert_eq!(pick_dir(p("/env"), p("/chosen"), p("/default")), p("/env"));
    }

    #[test]
    fn spilled_bodies_read_back_exactly_and_small_ones_stay_inline() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let b = spill(&Body::from(big.clone()));
        if store_dir().is_some() {
            assert!(b.is_stored());
        }
        assert_eq!(b, big);
        let again = spill(&b);
        assert_eq!(again, big, "spilling a stored body is a clone");
        let small = spill(&Body::from("GET / HTTP/1.1\r\n\r\n"));
        assert!(!small.is_stored());
        assert_eq!(small, "GET / HTTP/1.1\r\n\r\n");
        // A body larger than a segment gets a segment of its own.
        let huge = vec![7u8; SEGMENT + 1];
        assert_eq!(&spill(&Body::from(huge.clone()))[..], &huge[..]);
        assert_eq!(
            &b[..],
            &big[..],
            "earlier bodies are unaffected by new segments"
        );
    }

    #[test]
    fn a_part_of_a_body_is_the_bytes_there() {
        let bytes: Vec<u8> = (0..200u8).collect();
        for body in [Body::from(bytes.clone()), store_all(&bytes)] {
            assert_eq!(body.part(10, 5), bytes[10..15]);
            assert_eq!(body.part(190, 50), bytes[190..]);
            assert_eq!(body.part(0, 200), bytes);
            assert!(body.part(200, 1).is_empty() && body.part(500, usize::MAX).is_empty());
            assert_eq!(body.part(20, 100).part(1, 2), bytes[21..23]);
            assert_eq!(body.part(1, 9).is_stored(), body.is_stored());
        }
        if store_dir().is_some() {
            assert!(store_all(b"few").is_stored());
        }
    }

    /// Two messages of a project, one of which is damaged.
    struct Two(std::sync::atomic::AtomicUsize);

    impl Bodies for Two {
        fn read(&self, named: &Named) -> Result<Body, Unreadable> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match named.hash[0] {
                1 => Ok("hello".into()),
                _ => Err(Unreadable("damaged".into())),
            }
        }
        fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable> {
            self.read(named)
        }
        fn records(&self, _: usize) -> Result<&Body, Unreadable> {
            Err(Unreadable("none".into()))
        }
        fn has_records(&self, _: usize) -> bool {
            true
        }
        fn packed(&self, _: &BodyHash, _: &Path) -> Result<Option<Packed>, Unreadable> {
            Ok(None)
        }
        fn at_hand(&self, _: &BodyHash) -> Option<Option<Body>> {
            None
        }
        fn matching(
            &self,
            _: &(dyn Fn(&[u8]) -> bool + Sync),
            _: &(dyn Fn() -> bool + Sync),
            _: &(dyn Fn(f64) + Sync),
        ) -> Option<HashSet<BodyHash>> {
            None
        }
    }

    #[test]
    fn a_body_in_a_project_file_is_read_once_and_only_when_asked_for() {
        let two = Arc::new(Two(Default::default()));
        let reads = || two.0.load(std::sync::atomic::Ordering::Relaxed);
        let named = |n: u8| Named {
            hash: [n; 32],
            item: 7,
            part: 1,
        };
        let body = Body::filed(two.clone(), named(1));
        let mut h = std::hash::DefaultHasher::new();
        body.identify(&mut h);
        assert!(body.same_place(&body.unread()) && !body.is_at_hand());
        assert!(format!("{body:?}").contains("project file"));
        assert!(body.stored_key().is_none() && body.stored_identity().is_none());
        assert_eq!(reads(), 0);
        assert_eq!((&body[..], body.clone().len()), (&b"hello"[..], 5));
        assert!(body.is_at_hand() && body.stored_identity().is_some());
        assert_eq!(body.part(1, 2), "el");
        assert_eq!(reads(), 1);
        assert!(!body.unread().is_at_hand());
        assert!(spill(&body).filed_as().is_none(), "a copy of its own");

        // For a reader it is empty, for a writer an error, before and after.
        let bad = Body::filed(two.clone(), named(2));
        assert!(bad.checked().is_err() && bad.is_empty() && bad.checked().is_err());
        assert_eq!(body.checked(), Ok(&b"hello"[..]));
    }

    /// A segment made after another one went may be mapped at its address;
    /// the key still tells their bodies apart.
    #[test]
    fn the_key_of_a_dropped_body_is_not_used_again() {
        let dir = store_dir().unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut seen = std::collections::HashSet::new();
        for n in 0..8u8 {
            let path = dir.join(format!("key-test-{}-{n}", std::process::id()));
            std::fs::write(&path, [n; 4096]).unwrap();
            let body = Body::from_file(std::fs::File::open(&path).unwrap(), 4096).unwrap();
            assert_eq!(body.stored_key(), body.clone().stored_key());
            assert!(seen.insert(body.stored_key().unwrap()), "body {n}");
            drop(body);
            std::fs::remove_file(&path).unwrap();
        }
        assert_eq!(Body::from("inline").stored_key(), None);
    }

    /// Marks the body whose write [`while_writing`] interrupts.
    const NESTED: &[u8] = b"#1695 spill while another write is in progress";
    /// Marks the body whose write [`while_writing`] fails.
    const FAILING: &[u8] = b"#1695 this write fails";
    static NESTED_RESULT: Mutex<Option<Body>> = Mutex::new(None);

    /// Called by `spill` between reserving a range and writing it. For
    /// the [`NESTED`] body it spills another one, which needs the store
    /// lock; for the [`FAILING`] body the write fails.
    pub(super) fn while_writing(body: &[u8]) -> std::io::Result<()> {
        if body.starts_with(NESTED) {
            let inner = spill(&Body::from(vec![0xA5u8; 4096]));
            *NESTED_RESULT.lock() = Some(inner);
        }
        if body.starts_with(FAILING) {
            return Err(std::io::Error::other("test: the write failed"));
        }
        Ok(())
    }

    fn marked(mark: &[u8], len: usize) -> Vec<u8> {
        let mut bytes = mark.to_vec();
        bytes.resize(len, 0x5A);
        bytes
    }

    /// #1695: the store lock is not held while a body is written. A second
    /// spill started in the middle of the first one's write completes (with
    /// the lock held across the write it would wait for ever), and the two
    /// bodies get separate ranges.
    #[test]
    fn spill_writes_outside_the_store_lock() {
        let outer_bytes = marked(NESTED, 2048);
        let outer = spill(&Body::from(outer_bytes.clone()));
        let inner = NESTED_RESULT
            .lock()
            .take()
            .expect("the write hook ran and its spill returned");
        assert_eq!(outer, outer_bytes);
        assert_eq!(inner, vec![0xA5u8; 4096]);
        if let (Some((a, a_len)), Some((b, b_len))) =
            (outer.stored_identity(), inner.stored_identity())
        {
            assert!(a + a_len <= b || b + b_len <= a, "ranges overlap");
        } else {
            assert!(store_dir().is_none(), "both bodies are stored");
        }
    }

    /// A history row holds four of these, so their size is most of the row's
    /// (#1696): no larger than a `Vec`, and `Option` adds nothing.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_body_handle_takes_24_bytes() {
        assert_eq!(std::mem::size_of::<Body>(), 24);
        assert_eq!(std::mem::size_of::<Option<Body>>(), 24);
    }

    /// A write that fails after its range was reserved, on a store of its
    /// own: the body stays inline, later bodies stay inline until the back
    /// off ends, the retry then stores again in a fresh segment, and the
    /// bodies stored before are unaffected.
    #[test]
    fn failed_write_backs_off_and_the_retry_recovers() {
        if store_dir().is_none() {
            return;
        }
        let store = Mutex::new(Store {
            dir: store_dir(),
            current: None,
            next: 1 << 40,
            retry_at: None,
        });
        let first = spill_in(&store, &Body::from(vec![1u8; 1000]));
        assert!(first.is_stored());
        let failing = marked(FAILING, 1000);
        let failed = spill_in(&store, &Body::from(failing.clone()));
        assert!(!failed.is_stored());
        assert_eq!(failed, failing);
        {
            let st = store.lock();
            assert!(st.retry_at.is_some() && st.current.is_none());
        }
        let during = spill_in(&store, &Body::from(vec![2u8; 1000]));
        assert!(!during.is_stored(), "backing off");
        assert_eq!(during, vec![2u8; 1000]);
        // The back off is over: the next spill is the retry.
        store.lock().retry_at = Some(std::time::Instant::now());
        let retried = spill_in(&store, &Body::from(vec![3u8; 1000]));
        assert!(retried.is_stored());
        assert_eq!(retried, vec![3u8; 1000]);
        assert!(store.lock().retry_at.is_none(), "the retry cleared it");
        assert_eq!(first, vec![1u8; 1000]);
        let (a, b) = (
            first.stored_identity().unwrap(),
            retried.stored_identity().unwrap(),
        );
        assert!(a.0 + a.1 <= b.0 || b.0 + b.1 <= a.0, "ranges overlap");
        // A retry that fails keeps the store backed off.
        store.lock().retry_at = Some(std::time::Instant::now());
        assert!(!spill_in(&store, &Body::from(failing)).is_stored());
        assert!(store.lock().retry_at.is_some());
    }

    #[test]
    fn concurrent_spills_do_not_overlap() {
        let handles: Vec<_> = (0..8u8)
            .map(|t| {
                std::thread::spawn(move || {
                    (0..200)
                        .map(|i| (t, i, spill(&Body::from(vec![t ^ (i as u8); 300 + i]))))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for h in handles {
            for (t, i, b) in h.join().unwrap() {
                assert_eq!(b.len(), 300 + i);
                assert!(b.iter().all(|&x| x == t ^ (i as u8)));
            }
        }
    }

    /// #1695 timing, printed and not asserted: eight threads spilling 1 KB
    /// and 64 KB bodies at once. `cargo test -p webprobe-support --lib
    /// spill_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing loop, run by hand"]
    fn spill_timing_eight_threads() {
        for (size, count) in [(1024usize, 20_000usize), (64 * 1024, 500)] {
            let mut best = std::time::Duration::MAX;
            for _ in 0..5 {
                let start = std::sync::Arc::new(std::sync::Barrier::new(9));
                let handles: Vec<_> = (0..8u8)
                    .map(|t| {
                        let start = start.clone();
                        std::thread::spawn(move || {
                            let body = Body::from(vec![t; size]);
                            start.wait();
                            for _ in 0..count {
                                std::hint::black_box(spill(&body));
                            }
                        })
                    })
                    .collect();
                start.wait();
                let t = std::time::Instant::now();
                for h in handles {
                    h.join().unwrap();
                }
                best = best.min(t.elapsed());
            }
            println!(
                "spill, 8 threads x {count} bodies of {size} bytes: best of 5 rounds {best:?} ({:?} per body)",
                best / (8 * count as u32)
            );
        }
    }
}
