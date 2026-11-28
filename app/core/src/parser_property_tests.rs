//! Property tests of the parsers that read bytes from the network: a
//! hostile server or client must not be able to panic them, and the
//! lengths they report must lie inside the input.
//!
//! `fuzz_tests.rs` feeds seeded random and mutated messages through whole
//! code paths. These are per-parser targets on bolero: under `cargo test`
//! they run on its random engine (stable Rust); `cargo bolero test <name>`
//! drives the same target with a coverage-guided fuzzer (nightly).

use bolero::check;

#[test]
fn h2_frame_parser_never_panics() {
    check!().for_each(|input: &[u8]| {
        for max in [0usize, 16_384, 1 << 24] {
            let _ = crate::h2::parse_frame(input, max);
        }
    });
}

#[test]
fn ws_frame_header_never_panics_and_stays_in_bounds() {
    check!().for_each(|input: &[u8]| {
        if let Some((_, _, header_len, _)) = crate::net::ws_frame_header(input) {
            assert!(
                header_len <= input.len(),
                "the header was read from the input"
            );
        }
    });
}

#[test]
fn chunked_decoder_never_panics_and_reports_a_length_inside_the_input() {
    check!().for_each(|input: &[u8]| {
        if let Some((_, used)) = crate::codec::decode_chunked(input) {
            assert!(used <= input.len());
        }
    });
}

#[test]
fn content_decoders_never_panic() {
    check!().for_each(|input: &[u8]| {
        for encoding in ["gzip", "deflate", "br", "zstd", "gzip, br", "identity", ""] {
            let _ = crate::codec::decode_content(input, encoding);
        }
    });
}

#[test]
fn http_message_helpers_never_panic() {
    check!().for_each(|input: &[u8]| {
        let parts = crate::util::parse_http(input);
        let _ = crate::util::get_header(&parts.headers, "Content-Length");
        let _ = crate::util::update_content_length(input);
        let _ = crate::util::origin_form(input);
        let _ = crate::util::replace_or_add_header(input, "X-A", "b");
        let _ = crate::util::remove_header(input, "Host");
    });
}

#[test]
fn text_parsers_never_panic() {
    check!().for_each(|input: &[u8]| {
        let text = String::from_utf8_lossy(input);
        let _ = crate::cookie_jar::parse_http_date(&text);
        let _ = crate::scan::parse_cookie(&text);
        if let Some(boundary) = crate::scan::multipart_boundary(&text) {
            let _ = crate::scan::multipart_parts(&text, &boundary);
        }
        let _ = crate::scan::multipart_parts(&text, "b");
        let _ = crate::util::url_decode(&text);
        let _ = crate::util::html_decode(&text);
        let _ = crate::util::b64_decode(&text);
        let _ = crate::util::hex_decode(&text);
    });
}
