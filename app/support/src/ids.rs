//! F-26 (#1317): stable item identity for the team-server design
//! (`docs/specs/F-26-collaboration-server-design.md`, decision D1).

use rand::RngCore;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// A fresh item UUID: RFC 9562 version 7 (48 bits of Unix-epoch
/// milliseconds, then version 7, variant 10 and 74 random bits).
///
/// Uniqueness only. A UUID is never an ordering signal: cross-client
/// ordering comes from server sequence numbers, so a wrong local clock
/// cannot corrupt anything (design review finding R1).
pub fn new_item_uuid() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::new_item_uuid;

    #[test]
    fn shape_is_rfc9562_v7() {
        let u = new_item_uuid();
        assert_eq!(u.len(), 36, "{u}");
        assert_eq!(u.as_bytes()[14], b'7', "version nibble: {u}");
        assert!(
            matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
            "variant nibble: {u}"
        );
        assert!(
            u.bytes()
                .all(|c| c == b'-' || c.is_ascii_hexdigit() && c.is_ascii_lowercase()),
            "lowercase hex with hyphens: {u}"
        );
    }

    #[test]
    fn distinct_across_calls() {
        let seen: std::collections::BTreeSet<String> =
            (0..1000).map(|_| new_item_uuid()).collect();
        assert_eq!(seen.len(), 1000);
    }
}
