//! Property tests of the decoders in this crate (bolero; see
//! `webprobe-core`'s `parser_property_tests`).

use bolero::check;

#[test]
fn decoders_never_panic_on_random_text() {
    check!().for_each(|input: &[u8]| {
        let text = String::from_utf8_lossy(input);
        let _ = crate::util::url_decode(&text);
        let _ = crate::util::html_decode(&text);
        let _ = crate::util::b64_decode(&text);
        let _ = crate::util::hex_decode(&text);
        let _ = crate::util::hex_view(input, 4096);
    });
}

#[test]
fn hex_round_trips() {
    check!().for_each(|input: &[u8]| {
        let hex = crate::util::hex_encode(input);
        assert_eq!(crate::util::hex_decode(&hex).as_deref(), Ok(input));
    });
}

#[test]
fn base64_round_trips() {
    check!().for_each(|input: &[u8]| {
        let text = crate::util::b64_encode(input);
        assert_eq!(crate::util::b64_decode(&text).as_deref(), Ok(input));
    });
}

#[test]
fn compare_covers_both_inputs_exactly() {
    check!()
        .with_type::<(Vec<u8>, Vec<u8>)>()
        .for_each(|(a, b)| {
            for unit in [
                crate::compare::Unit::Bytes,
                crate::compare::Unit::Chars,
                crate::compare::Unit::Words,
            ] {
                let c = crate::compare::compare(a, b, unit);
                let left: Vec<u8> = c.left.iter().flat_map(|s| s.raw.clone()).collect();
                let right: Vec<u8> = c.right.iter().flat_map(|s| s.raw.clone()).collect();
                assert_eq!(&left, a);
                assert_eq!(&right, b);
                assert_eq!(c.differences == 0, a == b);
            }
        });
}

#[test]
fn lenient_base64_accepts_what_the_old_decoder_did() {
    use crate::util::b64_decode;
    assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
    // No padding, padding in odd places, whitespace and line breaks.
    assert_eq!(b64_decode("aGVsbG8").unwrap(), b"hello");
    assert_eq!(b64_decode("aGVs\r\n bG8 =\t=").unwrap(), b"hello");
    assert_eq!(b64_decode("aGV=sbG8").unwrap(), b"hello");
    // Trailing bits that are not zero, and a dangling character.
    assert_eq!(b64_decode("aGVsbG9").unwrap(), b"hello");
    assert_eq!(b64_decode("aGVsbG8x").unwrap(), b"hello1");
    assert_eq!(b64_decode("A").unwrap(), b"");
    assert_eq!(b64_decode("aGVsbA").unwrap(), b"hell");
    assert_eq!(b64_decode("").unwrap(), b"");
    assert_eq!(
        b64_decode("aGVs-G8").unwrap_err(),
        "not a base64 character: -"
    );
    assert_eq!(crate::util::b64_encode(b"hello"), "aGVsbG8=");
    assert_eq!(crate::util::b64_encode(b""), "");
}

#[test]
fn find_sub_matches_a_plain_scan() {
    check!()
        .with_type::<(Vec<u8>, Vec<u8>)>()
        .for_each(|(hay, needle)| {
            let plain = if needle.is_empty() || hay.len() < needle.len() {
                None
            } else {
                hay.windows(needle.len())
                    .position(|w| w == needle.as_slice())
            };
            assert_eq!(crate::util::find_sub(hay, needle), plain);
        });
    assert_eq!(crate::util::find_sub(b"a\r\n\r\nb", b"\r\n\r\n"), Some(1));
}

#[test]
fn png_reads_back_as_the_pixels_written() {
    let (w, h) = (3u32, 2u32);
    let pixels: Vec<u8> = (0..w * h * 4).map(|i| (i * 7) as u8).collect();
    let png = crate::util::encode_png(w, h, &pixels);
    assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
    let mut reader = png::Decoder::new(std::io::Cursor::new(&png))
        .read_info()
        .unwrap();
    let mut out = vec![0u8; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut out).unwrap();
    assert_eq!((info.width, info.height), (w, h));
    assert_eq!(&out[..info.buffer_size()], pixels.as_slice());
    // A short buffer is padded, no pixels is no file; neither panics.
    assert!(!crate::util::encode_png(2, 2, &[1, 2, 3]).is_empty());
    assert!(crate::util::encode_png(0, 5, &[]).is_empty());
}
