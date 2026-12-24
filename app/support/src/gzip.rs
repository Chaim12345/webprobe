//! Reading gzip data with all its members (#1818).
//!
//! RFC 1952 allows several members one after another, as `cat a.gz b.gz` and
//! bgzip make them; together they are one text. `flate2` has a reader for one
//! member, and one for all that fails when anything else follows. Servers do
//! pad, and browsers do not mind, so neither is right alone.

use std::io::Read;

/// How a member begins: the two magic bytes and "deflate", the only method.
const MEMBER: [u8; 3] = [0x1f, 0x8b, 0x08];

/// What there is in gzip data.
#[derive(Debug, PartialEq, Eq)]
pub struct Gunzipped {
    pub data: Vec<u8>,
    /// A member after the first ends early or is damaged. `data` goes as far
    /// as it could be read, and must not pass for the whole.
    pub cut: bool,
}

/// Why nothing was read.
#[derive(Debug)]
pub enum GunzipError {
    /// The first member is not gzip, ends early or is damaged.
    Damaged(std::io::Error),
    /// There is more than the limit: a small message can be a huge text.
    TooLarge,
}

/// Read every member of `gzip`, `limit` bytes of text at most. What follows
/// the last member and does not begin like another one (padding, junk) is
/// ignored.
pub fn gunzip(gzip: &[u8], limit: usize) -> Result<Gunzipped, GunzipError> {
    let mut data = Vec::new();
    let mut rest = gzip;
    let mut first = true;
    loop {
        let mut member = flate2::bufread::GzDecoder::new(rest);
        // One byte more than there is room for tells "too large" from "fits".
        let room = (limit - data.len()) as u64 + 1;
        let read = member.by_ref().take(room).read_to_end(&mut data);
        if data.len() > limit {
            return Err(GunzipError::TooLarge);
        }
        match read {
            Ok(_) => rest = member.into_inner(),
            Err(e) if first => return Err(GunzipError::Damaged(e)),
            Err(_) => return Ok(Gunzipped { data, cut: true }),
        }
        first = false;
        // Fewer than three bytes that begin like a member are one cut off.
        let begin = rest.len().min(MEMBER.len());
        if begin == 0 || rest[..begin] != MEMBER[..begin] {
            return Ok(Gunzipped { data, cut: false });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn member(text: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(text).unwrap();
        gz.finish().unwrap()
    }

    fn read(gzip: &[u8]) -> (Vec<u8>, bool) {
        let read = gunzip(gzip, 1000).unwrap();
        (read.data, read.cut)
    }

    #[test]
    fn every_member_is_read() {
        let all = [member(b"one, "), member(b""), member(b"two")].concat();
        assert_eq!(read(&all), (b"one, two".to_vec(), false));
    }

    #[test]
    fn what_is_not_a_member_ends_the_data_without_an_error() {
        for tail in [
            &[0u8; 512][..],
            b"\r\n",
            b"junk behind it",
            // Like gzip, but with a method there is none of.
            b"\x1f\x8b\x07\0\0\0\0\0\0\0",
        ] {
            let one = [&member(b"one")[..], tail].concat();
            assert_eq!(read(&one), (b"one".to_vec(), false), "{tail:?}");
        }
    }

    #[test]
    fn a_later_member_that_ends_early_gives_what_there_is_and_says_so() {
        let (one, two) = (member(b"one"), member(&[b'x'; 300]));
        for kept in 1..two.len() {
            let (data, cut) = read(&[&one[..], &two[..kept]].concat());
            assert!(cut, "{kept} bytes of the second");
            assert!(data.starts_with(b"one") && data.len() <= 303);
        }
        let mut damaged = [&one[..], &two].concat();
        let checksum = damaged.len() - 8;
        damaged[checksum] ^= 1;
        assert!(read(&damaged).1);
    }

    #[test]
    fn without_a_whole_first_member_there_is_nothing() {
        let one = member(b"one");
        for bad in [&b""[..], b"not gzip", &one[..one.len() - 4]] {
            assert!(matches!(gunzip(bad, 1000), Err(GunzipError::Damaged(_))));
        }
    }

    #[test]
    fn the_limit_is_for_all_members_together() {
        let two = [member(&[b'x'; 6]), member(&[b'x'; 4])].concat();
        assert_eq!(gunzip(&two, 10).unwrap().data.len(), 10);
        assert!(matches!(gunzip(&two, 9), Err(GunzipError::TooLarge)));
        // The first one reaches it exactly.
        assert!(matches!(gunzip(&two, 6), Err(GunzipError::TooLarge)));
    }
}
