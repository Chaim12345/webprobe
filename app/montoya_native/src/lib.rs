//! Montoya functions the extension sidecar calls in process (ADR 0004,
//! "two transports"). Pure functions of their arguments live here; anything
//! with state in the host stays on the wire.
//!
//! The plain functions are ordinary Rust, testable without a JVM. The JNI
//! exports below them serve the Java class `Native` (`sidecar/Native.java`).
//! No panic crosses into the JVM: every export answers -1 instead, and the
//! Java caller then runs its own copy.

mod sniffer;

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass};
use jni::sys::jint;

/// The contract with `Native.java`, which refuses a library that answers
/// anything else. Raise it when an export's signature or meaning changes.
pub const ABI_VERSION: i32 = 1;

/// What an export returns when it cannot answer.
const FAILED: jint = -1;

/// Burp's content sniffer for a body on its own: what
/// `MimeSniff.sniff(body, 0)` returns. At offset 0 the Java and
/// `webprobe_support::mime::sniff` agree, so this is that function.
pub fn sniff(body: &[u8]) -> i32 {
    i32::from(webprobe_support::mime::sniff(body))
}

/// What `MimeSniff.sniff(message, offset)` returns, for a body that starts
/// at `offset` in a whole HTTP message. -1 when `offset` is past the end.
pub fn sniff_at(message: &[u8], offset: usize) -> i32 {
    match offset {
        0 => sniff(message),
        o if o <= message.len() => i32::from(sniffer::sniff_from(message, o)),
        _ => FAILED,
    }
}

/// Runs an export's body so that a panic becomes [`FAILED`].
fn contained(body: impl FnOnce() -> jint) -> jint {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(FAILED)
}

/// `static native int Native.abiVersion()`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_Native_abiVersion<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jint {
    contained(|| ABI_VERSION)
}

/// `static native int Native.sniff(byte[] message, int offset)`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_Native_sniff<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    message: JByteArray<'local>,
    offset: jint,
) -> jint {
    contained(|| {
        let Ok(offset) = usize::try_from(offset) else {
            return FAILED;
        };
        match env.convert_byte_array(&message) {
            Ok(bytes) => sniff_at(&bytes, offset),
            Err(_) => {
                // A pending exception would be thrown in the caller instead
                // of the -1 it falls back on.
                let _ = env.exception_clear();
                FAILED
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_branch_of_the_java_sniffer_gives_its_code() {
        let table: &[(&[u8], i32)] = &[
            (b"", 0),
            (b"   ", 0),
            (b"//c\n", 259),
            (b"var x = 1;", 259),
            (b"body {color:red}", 258),
            (b"@import x;", 258),
            (b"{\\rtf1 x}", 261),
            (b"<?xml version=\"1.0\"?><a/>", 262),
            (b"<rss version=\"2.0\">", 262),
            (b"<foo/>", 262),
            (b"<!DOCTYPE html>", 256),
            (b"<html>", 256),
            (b"{\"a\":1}", 260),
            (b"[1,2]", 260),
            (b"plain words", 257),
            (b"GIF89a\x01\x00", 514),
            (b"\x89PNG\r\n\x1a\n", 515),
            (b"\xff\xd8\xff\xe0\x00\x10\xff\xd9", 513),
        ];
        for &(body, code) in table {
            assert_eq!(sniff(body), code, "{:?}", String::from_utf8_lossy(body));
        }
    }

    /// Both the delegated path and this crate's offset-aware copy give Burp's
    /// code for every body of the corpus, so the copy cannot drift unnoticed.
    #[test]
    fn every_corpus_body_sniffs_as_burp_did() {
        let bodies =
            include_str!("../../../qa/burp-captures-2026-12-09/montoya-http/sniff/corpus.b64");
        let burp = include_str!(
            "../../../qa/burp-captures-2026-12-09/montoya-http/sniff/burp-2026.7.1-sniff.txt"
        );
        let mut count = 0;
        for (line, (b64, want)) in bodies.lines().zip(burp.lines()).enumerate() {
            let body = webprobe_support::util::b64_decode(b64).expect("corpus line is base64");
            let want: i32 = want.trim_start_matches("S ").parse().expect("Burp code");
            assert_eq!(sniff(&body), want, "corpus line {}", line + 1);
            assert_eq!(
                i32::from(sniffer::sniff_from(&body, 0)),
                want,
                "offset-aware copy, corpus line {}",
                line + 1
            );
            count += 1;
        }
        assert!(count > 7000, "corpus has {count} bodies");
    }

    #[test]
    fn the_control_byte_limit_counts_the_whole_message() {
        // Ten control bytes reach the limit of a short body on its own, but
        // not the limit of 11 once 100 bytes of head precede it.
        let body = [b"<div>".as_slice(), &[1; 10]].concat();
        let message = [[b'h'; 100].as_slice(), &body].concat();
        assert_eq!(sniff(&body), 1);
        assert_eq!(sniff_at(&message, 100), 256);
    }

    #[test]
    fn the_public_doctype_search_is_bounded_by_the_quotes_position_in_the_message() {
        let body = format!("<!DOCTYPE x PUBLIC \"a\" \"{}html\">", "z".repeat(40));
        let message = format!("{}{body}", "h".repeat(100));
        assert_eq!(sniff(body.as_bytes()), 262);
        assert_eq!(sniff_at(message.as_bytes(), 100), 256);
    }

    #[test]
    fn an_offset_past_the_end_is_refused() {
        assert_eq!(sniff_at(b"abc", 3), 0);
        assert_eq!(sniff_at(b"abc", 4), -1);
    }
}
