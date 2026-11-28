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
