//! #1709: the TLS version and cipher suite last agreed with each server,
//! for the Inspector and the history's TLS column.
//!
//! Kept by server and not by history row: a row would grow by a field that
//! is the same for nearly every row of a host (#1696), and one connection
//! carries many requests.

use std::collections::BTreeMap;

use webprobe_support::sync::Mutex;

use super::{Shared, UpstreamConn};

/// Servers remembered; a scan of a large network does not grow it further.
const MAX_SERVERS: usize = 10_000;

crate::net::tool_slot!(
    /// By host (lower case) and port.
    TlsSeen(Mutex<BTreeMap<(String, u16), String>>)
);

/// "TLS 1.3, TLS_AES_128_GCM_SHA256", once the handshake is over; `None`
/// before that and for a plain connection.
pub fn describe(conn: &UpstreamConn) -> Option<String> {
    match conn {
        UpstreamConn::Plain(_) => None,
        UpstreamConn::Tls(s) => {
            let version = match s.conn.protocol_version()? {
                rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
                rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
                _ => return None,
            };
            let suite = format!("{:?}", s.conn.negotiated_cipher_suite()?.suite());
            // The library names the 1.3 suites with the version in them.
            Some(format!("{version}, {}", suite.replace("TLS13_", "TLS_")))
        }
        #[cfg(feature = "legacy-tls")]
        UpstreamConn::Legacy(s) => Some(format!(
            "{}, {}",
            match s.ssl().version_str() {
                "TLSv1" => "TLS 1.0",
                "TLSv1.1" => "TLS 1.1",
                "TLSv1.2" => "TLS 1.2",
                other => other,
            },
            s.ssl().current_cipher().map_or("", |c| c.name())
        )),
    }
}

/// Note what a new connection agreed on.
pub fn record(shared: &Shared, host: &str, port: u16, conn: &UpstreamConn) {
    if let Some(text) = describe(conn) {
        note(shared, host, port, text);
    }
}

/// Note `agreed` ("TLS 1.2, RC4-SHA") as what the server last agreed on.
/// For [`record`], and for tests of what shows it.
#[doc(hidden)]
pub fn note(shared: &Shared, host: &str, port: u16, agreed: String) {
    let slot = shared.tool_state.get_or_insert::<TlsSeen>();
    let mut seen = slot.0.lock();
    let key = (host.to_ascii_lowercase(), port);
    if seen.len() < MAX_SERVERS || seen.contains_key(&key) {
        seen.insert(key, agreed);
    }
}

/// What the last connection to this server agreed on, in this session.
pub fn last(shared: &Shared, host: &str, port: u16) -> Option<String> {
    let slot = shared.tool_state.get_or_insert::<TlsSeen>();
    let seen = slot.0.lock();
    seen.get(&(host.to_ascii_lowercase(), port)).cloned()
}

/// A TLS column's cell for a message to `host:port`: the protocol alone
/// ("TLS 1.2") for the cell, and the protocol with the cipher suite for
/// its tooltip. `None` for a plain message and for a server no connection
/// of this session has reached, which a table shows as a bare tick.
///
/// Looked up by server and not kept by row (see the module comment), so it
/// is what the last connection agreed on: rows of before a change of the
/// TLS settings show what the server agrees on now.
pub fn column(shared: &Shared, https: bool, host: &str, port: u16) -> Option<(String, String)> {
    if !https {
        return None;
    }
    let agreed = last(shared, host, port)?;
    Some((protocol_of(&agreed).to_string(), agreed))
}

/// "TLS 1.2" of "TLS 1.2, RC4-SHA".
pub fn protocol_of(agreed: &str) -> &str {
    agreed
        .split_once(", ")
        .map_or(agreed, |(protocol, _)| protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_column_shows_the_protocol_and_keeps_the_suite_for_the_tooltip() {
        let shared = Shared::in_memory();
        assert_eq!(column(&shared, true, "old.test", 443), None, "not seen");
        note(&shared, "Old.test", 443, "TLS 1.0, RC4-SHA".into());
        assert_eq!(
            column(&shared, true, "OLD.test", 443),
            Some(("TLS 1.0".to_string(), "TLS 1.0, RC4-SHA".to_string()))
        );
        assert_eq!(column(&shared, false, "old.test", 443), None, "plain HTTP");
        assert_eq!(column(&shared, true, "old.test", 8443), None, "other port");
        assert_eq!(protocol_of("TLS 1.3"), "TLS 1.3");
    }
}
