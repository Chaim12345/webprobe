//! HPACK header blocks (RFC 7541), read with limits. Both ends of a
//! connection use it: the client for responses, the server for requests.

/// Our HPACK dynamic table limit (SETTINGS_HEADER_TABLE_SIZE, default).
pub const HEADER_TABLE_SIZE: usize = 4096;

/// Why an HPACK header block is refused (RFC 7541).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HpackError {
    #[error("hpack: truncated integer")]
    TruncatedInteger,
    #[error("hpack: integer too large")]
    IntegerTooLarge,
    #[error("hpack: truncated string")]
    TruncatedString,
    #[error("hpack: dynamic table size update after a field")]
    SizeUpdateAfterField,
    #[error("hpack: dynamic table size update above SETTINGS_HEADER_TABLE_SIZE")]
    SizeUpdateTooLarge,
    #[error("malformed header block")]
    Malformed,
    #[error("{0}")]
    Decoder(String),
}

/// A header field, as it was on the wire.
pub(crate) type Field = (Vec<u8>, Vec<u8>);

/// The fields of one header block; `None` when they come to more than `limit`
/// bytes, counted as SETTINGS_MAX_HEADER_LIST_SIZE counts them. A field of
/// thousands of bytes can take one byte in the block, so they are counted
/// before they are kept. A block that is too long is still read to its end:
/// the dynamic table stays in step with the peer's.
pub(crate) fn decode_block(
    dec: &mut hpack::Decoder<'static>,
    block: &[u8],
    limit: usize,
) -> Result<Option<Vec<Field>>, HpackError> {
    check_hpack_block(block)?;
    let mut fields: Vec<Field> = Vec::new();
    let mut size = 0usize;
    // hpack 0.3 panics on some truncated encodings; a hostile peer must not
    // take the thread down.
    let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dec.decode_with_cb(block, |name, value| {
            size = size.saturating_add(name.len() + value.len() + 32);
            if size <= limit {
                fields.push((name.into_owned(), value.into_owned()));
            }
        })
    }));
    match decoded {
        Ok(Ok(())) => Ok((size <= limit).then_some(fields)),
        Ok(Err(e)) => Err(HpackError::Decoder(format!("{e:?}"))),
        Err(_) => Err(HpackError::Malformed),
    }
}

/// HPACK size updates may only lower the dynamic table to at most what we
/// advertised (RFC 7541 §4.2, §6.3); the decoder itself accepts any size,
/// so the block is walked first. Also rejects truncated representations
/// (the decoder would panic on some).
fn check_hpack_block(block: &[u8]) -> Result<(), HpackError> {
    fn int(b: &[u8], i: &mut usize, prefix: u8) -> Result<usize, HpackError> {
        let first = *b.get(*i).ok_or(HpackError::TruncatedInteger)?;
        *i += 1;
        let max = (1usize << prefix) - 1;
        let mut v = (first as usize) & max;
        if v < max {
            return Ok(v);
        }
        let mut shift = 0;
        loop {
            let byte = *b.get(*i).ok_or(HpackError::TruncatedInteger)?;
            *i += 1;
            if shift > 28 {
                return Err(HpackError::IntegerTooLarge);
            }
            v += ((byte & 0x7f) as usize) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
    }
    fn string(b: &[u8], i: &mut usize) -> Result<(), HpackError> {
        let len = int(b, i, 7)?;
        if b.len() - *i < len {
            return Err(HpackError::TruncatedString);
        }
        *i += len;
        Ok(())
    }
    let mut i = 0;
    let mut fields = false;
    while i < block.len() {
        let b = block[i];
        if b & 0x80 != 0 {
            int(block, &mut i, 7)?;
            fields = true;
        } else if b & 0xc0 == 0x40 {
            if int(block, &mut i, 6)? == 0 {
                string(block, &mut i)?;
            }
            string(block, &mut i)?;
            fields = true;
        } else if b & 0xe0 == 0x20 {
            if fields {
                return Err(HpackError::SizeUpdateAfterField);
            }
            if int(block, &mut i, 5)? > HEADER_TABLE_SIZE {
                return Err(HpackError::SizeUpdateTooLarge);
            }
        } else {
            if int(block, &mut i, 4)? == 0 {
                string(block, &mut i)?;
            }
            string(block, &mut i)?;
            fields = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: usize = 64 * 1024;

    /// #34: a header block the walk refuses says why with a typed error, and
    /// its text is what it always was.
    #[test]
    fn hpack_refusals_are_typed_and_keep_their_text() {
        let cases: [(&[u8], HpackError, &str); 5] = [
            (
                &[0xff],
                HpackError::TruncatedInteger,
                "hpack: truncated integer",
            ),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                HpackError::IntegerTooLarge,
                "hpack: integer too large",
            ),
            (
                &[0x00, 0x05],
                HpackError::TruncatedString,
                "hpack: truncated string",
            ),
            (
                &[0x82, 0x20],
                HpackError::SizeUpdateAfterField,
                "hpack: dynamic table size update after a field",
            ),
            (
                // A size update of 4097, one above what we advertise.
                &[0x3f, 0xe2, 0x1f],
                HpackError::SizeUpdateTooLarge,
                "hpack: dynamic table size update above SETTINGS_HEADER_TABLE_SIZE",
            ),
        ];
        for (block, error, text) in cases {
            let got = check_hpack_block(block).unwrap_err();
            assert_eq!(got, error, "{block:02x?}");
            assert_eq!(got.to_string(), text);
        }
        // One table entry of 3,900 bytes, then one byte for each repeat.
        let mut block = vec![0x40, 1, b'a', 0x7f];
        let value = 3_900usize - 127;
        block.extend([(value & 0x7f) as u8 | 0x80, (value >> 7) as u8]);
        block.extend(vec![b'v'; 3_900]);
        let one = decode_block(&mut hpack::Decoder::new(), &block, LIST);
        assert_eq!(one, Ok(Some(vec![(b"a".to_vec(), vec![b'v'; 3_900])])));
        block.extend(vec![0xbe; 60_000]);
        let mut dec = hpack::Decoder::new();
        assert_eq!(decode_block(&mut dec, &block, LIST), Ok(None));
        // The table is as the peer has it: the entry is still there.
        let after = decode_block(&mut dec, &[0xbe], LIST).unwrap();
        assert_eq!(after.unwrap()[0].1.len(), 3_900);
        // An indexed field, and a size update at the start within the limit.
        assert_eq!(check_hpack_block(&[0x82]), Ok(()));
        assert_eq!(check_hpack_block(&[0x3f, 0xe1, 0x1f, 0x82]), Ok(()));
        assert_eq!(check_hpack_block(&[]), Ok(()));
    }
}
