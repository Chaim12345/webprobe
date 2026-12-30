//! Payload sets that are worked out one payload at a time, so that a brute
//! forcer or a long word list does not have to be in memory as a list before
//! the first request goes out.

use std::sync::Arc;

use crate::byte_text;
use crate::numbers::{Dec, NumberFormat};

/// The largest payload file read.
const MAX_FILE_BYTES: u64 = 1 << 30;

/// A payload set known by its settings: payload `i` is made when it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counted {
    /// Every combination of `alphabet` from `min` to `max` characters, the
    /// shortest first and the first character fastest.
    Brute {
        alphabet: Arc<[char]>,
        min: usize,
        max: usize,
    },
    /// `count` numbers from `from` by `step`.
    Numbers {
        from: Dec,
        step: Dec,
        count: usize,
        format: NumberFormat,
    },
    /// Empty payloads: this many, or until the attack is stopped.
    Null(Option<usize>),
    /// The lines of a file.
    Lines(Arc<Lines>),
}

/// How many payloads a set has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    Of(usize),
    /// They go on until the attack is stopped.
    Endless,
    /// More than can be counted.
    TooMany,
}

impl std::fmt::Display for Size {
    /// As the Payloads panel shows a count.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Size::Of(n) => n.fmt(f),
            Size::Endless => f.write_str("unlimited"),
            Size::TooMany => f.write_str("too many"),
        }
    }
}

impl Counted {
    pub fn size(&self) -> Size {
        match self {
            Counted::Brute { alphabet, min, max } => (*min..=*max)
                .try_fold(0usize, |total, len| {
                    total.checked_add(alphabet.len().checked_pow(u32::try_from(len).ok()?)?)
                })
                .map_or(Size::TooMany, Size::Of),
            Counted::Numbers { count, .. } => Size::Of(*count),
            Counted::Null(count) => count.map_or(Size::Endless, Size::Of),
            Counted::Lines(lines) => Size::Of(lines.starts.len()),
        }
    }

    /// Payload `i`; `None` past the end.
    pub fn get(&self, mut i: usize) -> Option<String> {
        match self {
            Counted::Brute { alphabet, min, max } => {
                let n = alphabet.len();
                for len in *min..=*max {
                    // A block too large to count is larger than any index.
                    let block = u32::try_from(len).ok().and_then(|l| n.checked_pow(l));
                    if let Some(block) = block
                        && i >= block
                    {
                        i -= block;
                        continue;
                    }
                    let mut out = String::with_capacity(len);
                    for _ in 0..len {
                        out.push(alphabet[i % n]);
                        i /= n;
                    }
                    return Some(out);
                }
                None
            }
            Counted::Numbers {
                from,
                step,
                count,
                format,
            } => (i < *count)
                .then(|| from.plus_times(*step, i))
                .flatten()
                .map(|v| format.write(v)),
            Counted::Null(count) => count.is_none_or(|n| i < n).then(String::new),
            Counted::Lines(lines) => lines.get(i),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = String> + '_ {
        (0..).map_while(|i| self.get(i))
    }
}

/// A payload file that cannot be used (it is not an empty set).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot read the payload file {path}: {reason}")]
pub struct PayloadFileError {
    path: String,
    reason: String,
}

/// A payload file in memory as it is on disk, and where its lines start.
/// An empty line is an empty payload, such as a blank password; the end of the
/// last line starts no other. A line does not have to be UTF-8 (many password
/// lists are not): what is not is sent as the bytes the file has.
#[derive(PartialEq, Eq)]
pub struct Lines {
    bytes: Vec<u8>,
    starts: Vec<u32>,
}

impl std::fmt::Debug for Lines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lines({})", self.starts.len())
    }
}

impl Lines {
    pub fn new(bytes: Vec<u8>) -> Self {
        let mut starts = Vec::new();
        let mut at = 0;
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            if let Ok(start) = u32::try_from(at) {
                starts.push(start);
            }
            at += line.len();
        }
        Lines { bytes, starts }
    }

    pub fn read(path: &str) -> Result<Self, PayloadFileError> {
        use std::io::Read;
        let failed = |reason: String| PayloadFileError {
            path: path.to_string(),
            reason,
        };
        let file = std::fs::File::open(path).map_err(|e| failed(e.to_string()))?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| failed(e.to_string()))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(failed("it is larger than 1 GB".into()));
        }
        Ok(Self::new(bytes))
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    fn get(&self, i: usize) -> Option<String> {
        let rest = &self.bytes[*self.starts.get(i)? as usize..];
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .map_or(rest.len(), |p| p + 1);
        Some(byte_text::from_wire(text_of(&rest[..end])))
    }
}

/// A line without its ending.
fn text_of(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_list_is_read_line_by_line_with_its_own_bytes() {
        let lines = Lines::new(b"one\r\n\n two \n\r\ncaf\xe9\nd\xc3\xa9j\xe0\nlast".to_vec());
        let all = Counted::Lines(Arc::new(lines));
        assert_eq!(all.size(), Size::Of(7));
        let wire: Vec<Vec<u8>> = all
            .iter()
            .map(|p| byte_text::to_bytes(&p).into_owned())
            .collect();
        assert_eq!(
            wire,
            [
                &b"one"[..],
                b"",
                b" two ",
                b"",
                b"caf\xe9",
                b"d\xc3\xa9j\xe0",
                b"last"
            ]
        );
        assert_eq!(all.iter().next().as_deref(), Some("one"));
    }

    #[test]
    fn a_file_that_cannot_be_read_says_why() {
        let error = Lines::read("/no/such/list.txt").unwrap_err().to_string();
        assert!(error.contains("/no/such/list.txt"), "{error}");
        assert!(!error.contains("is empty"), "{error}");
    }
}
