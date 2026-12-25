//! Reads the entries of a zip from front to back, without a file to seek
//! in: the CVE List comes as a zip in a zip, 700 MB that unpack to 3.8 GB,
//! and goes through a few buffers.

use std::io::{BufRead, Read};

/// What of an archive may be read in all, so that a crafted one ends.
const MOST: u64 = 64 << 30;

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("the archive is damaged or was cut off ({0})")]
    Damaged(&'static str),
    #[error("the archive has a form that is not read here ({0})")]
    Form(&'static str),
    #[error("the archive could not be read: {0}")]
    Read(std::io::Error),
}

/// A read that fails for want of bytes, or on bytes that do not unpack, is
/// the archive's fault; any other the disk's or the network's.
impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        use std::io::ErrorKind::{InvalidData, InvalidInput, UnexpectedEof};
        match e.kind() {
            UnexpectedEof => ArchiveError::Damaged("it ends too early"),
            InvalidData | InvalidInput => ArchiveError::Damaged("an entry does not unpack"),
            _ => ArchiveError::Read(e),
        }
    }
}

/// Called with the name and the unpacked bytes of each entry. What it does
/// not read is skipped.
pub type Visit<'a> = dyn FnMut(&str, &mut dyn Read) -> std::io::Result<()> + 'a;

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;

/// Go through the entries of the zip `input`, and of the one zip in it.
/// Every entry's checksum is compared, and the list of entries at the end
/// has to be there: an archive that was cut off is not taken for a short one.
pub fn walk(input: &mut dyn BufRead, visit: &mut Visit<'_>) -> Result<(), ArchiveError> {
    walk_up_to(input, visit, MOST)
}

pub(super) fn walk_up_to(
    input: &mut dyn BufRead,
    visit: &mut Visit<'_>,
    mut left: u64,
) -> Result<(), ArchiveError> {
    entries(input, visit, true, &mut left)
}

fn entries(
    input: &mut dyn BufRead,
    visit: &mut Visit<'_>,
    outer: bool,
    left: &mut u64,
) -> Result<(), ArchiveError> {
    loop {
        match u32::from_le_bytes(take(input)?) {
            LOCAL => entry(input, visit, outer, left)?,
            CENTRAL | END => {
                std::io::copy(input, &mut std::io::sink())?;
                return Ok(());
            }
            _ => return Err(ArchiveError::Damaged("no entry where one should be")),
        }
    }
}

fn take<const N: usize>(input: &mut dyn BufRead) -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn entry(
    input: &mut dyn BufRead,
    visit: &mut Visit<'_>,
    outer: bool,
    left: &mut u64,
) -> Result<(), ArchiveError> {
    let head: [u8; 26] = take(input)?;
    let short = |at: usize| u16::from_le_bytes([head[at], head[at + 1]]);
    let long = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let (flags, method) = (short(2), short(4));
    let mut crc = long(10);
    let mut packed = u64::from(long(14));
    let mut name = vec![0; usize::from(short(22))];
    input.read_exact(&mut name)?;
    let name = String::from_utf8_lossy(&name).into_owned();
    let mut extra = vec![0; usize::from(short(24))];
    input.read_exact(&mut extra)?;
    let big = big_sizes(&extra);
    if let (true, Some(sizes)) = (packed == u64::from(u32::MAX), &big) {
        packed = sizes.get(8..16).map_or(packed, |b| {
            u64::from_le_bytes(b.try_into().unwrap_or_default())
        });
    }
    if flags & 1 != 0 {
        return Err(ArchiveError::Form("it is encrypted"));
    }
    // The size and the checksum come after the entry, not before it.
    let after = flags & 8 != 0;
    let mut limited = input.take(if after { u64::MAX } else { packed });
    let sum = match method {
        8 => {
            // Over a `BufRead` it takes no byte more than are its own.
            let unpacked = flate2::bufread::DeflateDecoder::new(&mut limited);
            contents(unpacked, &name, visit, outer, left)?
        }
        0 if !after => contents(&mut limited, &name, visit, outer, left)?,
        _ => return Err(ArchiveError::Form("an unknown compression")),
    };
    if after {
        let mut first = u32::from_le_bytes(take(input)?);
        if first == DESCRIPTOR {
            first = u32::from_le_bytes(take(input)?);
        }
        crc = first;
        if big.is_some() {
            take::<16>(input)?;
        } else {
            take::<8>(input)?;
        }
    } else {
        std::io::copy(&mut limited, &mut std::io::sink())?;
    }
    if sum != crc {
        return Err(ArchiveError::Damaged("a checksum is wrong"));
    }
    Ok(())
}

/// The sizes a zip of more than 4 GB keeps in an extra field.
fn big_sizes(mut extra: &[u8]) -> Option<Vec<u8>> {
    while let [a, b, c, d, rest @ ..] = extra {
        let len = usize::from(u16::from_le_bytes([*c, *d]));
        let field = rest.get(..len)?;
        if u16::from_le_bytes([*a, *b]) == 1 {
            return Some(field.to_vec());
        }
        extra = &rest[len..];
    }
    None
}

/// Hand an entry on; its checksum.
fn contents(
    unpacked: impl Read,
    name: &str,
    visit: &mut Visit<'_>,
    outer: bool,
    left: &mut u64,
) -> Result<u32, ArchiveError> {
    let most = left.saturating_add(1);
    let mut summed = Summed {
        inner: unpacked.take(most),
        crc: flate2::Crc::new(),
    };
    if outer && name.to_ascii_lowercase().ends_with(".zip") {
        let mut inner = std::io::BufReader::with_capacity(1 << 18, &mut summed);
        // The inner archive's own bytes count again as its entries unpack.
        entries(&mut inner, visit, false, left)?;
    } else {
        visit(name, &mut summed)?;
    }
    std::io::copy(&mut summed, &mut std::io::sink())?;
    let size = most - summed.inner.limit();
    if size == most {
        return Err(ArchiveError::Form("it unpacks to too much"));
    }
    *left = left.saturating_sub(size);
    Ok(summed.crc.sum())
}

struct Summed<R> {
    inner: R,
    crc: flate2::Crc,
}

impl<R: Read> Read for Summed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        Ok(n)
    }
}
