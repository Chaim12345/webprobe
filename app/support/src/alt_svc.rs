//! HTTP Alternative Services (RFC 7838) for F-27 slice 3: which origins
//! advertise HTTP/3, read from their `Alt-Svc` response headers.
//!
//! [`parse`] reads one header value; [`AltSvcCache`] keeps, per origin,
//! the alternatives still fresh. The QUIC connector asks it for an `h3`
//! endpoint and falls back to TCP when there is none.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The freshness an alternative has when it names no `ma` (RFC 7838 §3.1).
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(86_400);
/// The most alternatives one origin keeps.
pub const MAX_PER_ORIGIN: usize = 16;
/// The most origins the cache keeps; past this a new origin evicts the
/// entry that expires first.
pub const MAX_ORIGINS: usize = 4096;
/// The longest header value parsed; longer ones are ignored.
pub const MAX_LEN: usize = 8192;

/// One alternative service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alternative {
    /// The ALPN protocol id, percent-decoded (`h3`, `h2`, ...).
    pub protocol: String,
    /// The alternative host; empty means the origin's own host.
    pub host: String,
    pub port: u16,
    /// How long the alternative stays fresh.
    pub max_age: Duration,
    /// `persist=1`: kept across network changes.
    pub persist: bool,
}

/// What one `Alt-Svc` header value says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltSvc {
    /// `clear`: forget every alternative of the origin.
    Clear,
    /// The alternatives listed, in order of the server's preference.
    List(Vec<Alternative>),
}

/// Splits `s` on `sep` outside double-quoted strings.
fn split_outside_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            parts.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&s[start..]);
    parts
}

/// A token or a quoted-string's content, with escapes removed.
fn unquote(v: &str) -> Option<String> {
    let v = v.trim();
    match v.strip_prefix('"') {
        None => (!v.is_empty() && !v.contains('"')).then(|| v.to_string()),
        Some(rest) => {
            let inner = rest.strip_suffix('"')?;
            let mut out = String::new();
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                out.push(if c == '\\' { chars.next()? } else { c });
            }
            Some(out)
        }
    }
}

/// Percent-decodes a protocol id (RFC 7838 §3: `h2%3D` is `h2=`).
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// One `protocol="host:port"; param=value...` item; `None` if malformed.
fn alternative(item: &str) -> Option<Alternative> {
    let mut parts = split_outside_quotes(item, ';').into_iter();
    let (protocol, authority) = parts.next()?.split_once('=')?;
    let protocol = percent_decode(protocol.trim())?;
    if protocol.is_empty() {
        return None;
    }
    let authority = unquote(authority)?;
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    let mut alt = Alternative {
        protocol,
        host,
        port,
        max_age: DEFAULT_MAX_AGE,
        persist: false,
    };
    for param in parts {
        let Some((name, value)) = param.split_once('=') else {
            continue;
        };
        let Some(value) = unquote(value) else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "ma" => {
                if let Ok(secs) = value.parse::<u64>() {
                    alt.max_age = Duration::from_secs(secs);
                }
            }
            "persist" => alt.persist = value == "1",
            _ => {}
        }
    }
    Some(alt)
}

/// Parses one `Alt-Svc` header value. Malformed alternatives are skipped;
/// `None` when the value is too long or names nothing usable.
pub fn parse(value: &str) -> Option<AltSvc> {
    if value.len() > MAX_LEN {
        return None;
    }
    if value.trim().eq_ignore_ascii_case("clear") {
        return Some(AltSvc::Clear);
    }
    let list: Vec<Alternative> = split_outside_quotes(value, ',')
        .into_iter()
        .filter_map(alternative)
        .collect();
    (!list.is_empty()).then_some(AltSvc::List(list))
}

/// The `Alt-Svc` value of a raw HTTP response, several header lines joined
/// as one list (RFC 9110 §5.3); `None` when it has none. Only the head is
/// read, and at most 64 KiB of it.
pub fn header_of_response(raw: &[u8]) -> Option<String> {
    let raw = &raw[..raw.len().min(64 * 1024)];
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]);
    let values: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("alt-svc")
                .then(|| value.trim())
        })
        .filter(|v| !v.is_empty())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

/// An HTTP/3 endpoint an origin advertised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3Endpoint {
    pub host: String,
    pub port: u16,
}

/// The fresh alternatives of each origin (`scheme://host:port`).
#[derive(Debug, Default)]
pub struct AltSvcCache {
    origins: Mutex<HashMap<String, Vec<(Alternative, Instant)>>>,
}

impl AltSvcCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one `Alt-Svc` header value `origin` sent at `now`. A list
    /// replaces what the origin advertised before (RFC 7838 §3.1); `clear`
    /// forgets it. Unparseable values change nothing.
    pub fn record(&self, origin: &str, value: &str, now: Instant) {
        let Some(svc) = parse(value) else {
            return;
        };
        let mut map = self.origins.lock().unwrap_or_else(|e| e.into_inner());
        match svc {
            AltSvc::Clear => {
                map.remove(origin);
            }
            AltSvc::List(list) => {
                let fresh: Vec<(Alternative, Instant)> = list
                    .into_iter()
                    .filter(|a| !a.max_age.is_zero())
                    .take(MAX_PER_ORIGIN)
                    .map(|a| {
                        let until = now.checked_add(a.max_age).unwrap_or(now);
                        (a, until)
                    })
                    .collect();
                if fresh.is_empty() {
                    map.remove(origin);
                    return;
                }
                if !map.contains_key(origin) && map.len() >= MAX_ORIGINS {
                    map.retain(|_, alts| alts.iter().any(|(_, until)| *until > now));
                    if map.len() >= MAX_ORIGINS {
                        let soonest = map
                            .iter()
                            .min_by_key(|(_, alts)| alts.iter().map(|(_, u)| *u).max())
                            .map(|(k, _)| k.clone());
                        if let Some(k) = soonest {
                            map.remove(&k);
                        }
                    }
                }
                map.insert(origin.to_string(), fresh);
            }
        }
    }

    /// The first fresh `h3` alternative of `origin` at `now`, with an
    /// empty host filled in as `origin_host`.
    pub fn h3_for(&self, origin: &str, origin_host: &str, now: Instant) -> Option<H3Endpoint> {
        let map = self.origins.lock().unwrap_or_else(|e| e.into_inner());
        map.get(origin)?
            .iter()
            .find(|(a, until)| a.protocol == "h3" && *until > now)
            .map(|(a, _)| H3Endpoint {
                host: if a.host.is_empty() {
                    origin_host.to_string()
                } else {
                    a.host.clone()
                },
                port: a.port,
            })
    }

    /// Forgets `origin`'s alternatives: an HTTP/3 attempt to it failed, so
    /// it is marked broken until it advertises again (RFC 7838 §2.4).
    pub fn forget(&self, origin: &str) {
        self.origins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(origin);
    }

    /// How many origins have entries (fresh or not).
    pub fn len(&self) -> usize {
        self.origins.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc_7838_values() {
        let v = parse(r#"h3=":443"; ma=3600, h2="alt.example.com:8443"; persist=1, h3-29=":443""#);
        let Some(AltSvc::List(list)) = v else {
            panic!("{v:?}")
        };
        assert_eq!(list.len(), 3);
        assert_eq!(
            list[0],
            Alternative {
                protocol: "h3".into(),
                host: String::new(),
                port: 443,
                max_age: Duration::from_secs(3600),
                persist: false
            }
        );
        assert_eq!(
            (list[1].host.as_str(), list[1].port, list[1].persist),
            ("alt.example.com", 8443, true)
        );
        assert_eq!(list[1].max_age, DEFAULT_MAX_AGE);
        assert_eq!(list[2].protocol, "h3-29");
        assert_eq!(parse(" Clear "), Some(AltSvc::Clear));
        // Percent-encoded protocol ids, IPv6 hosts, quoted parameters, and
        // a comma inside a quoted string.
        let Some(AltSvc::List(l)) =
            parse(r#"w%3Dx%3Ay=":80"; ma="60"; foo="a,b", h3="[::1]:4433""#)
        else {
            panic!()
        };
        assert_eq!(
            (l[0].protocol.as_str(), l[0].max_age),
            ("w=x:y", Duration::from_secs(60))
        );
        assert_eq!((l[1].host.as_str(), l[1].port), ("::1", 4433));
    }

    #[test]
    fn malformed_alternatives_are_skipped() {
        assert_eq!(parse(""), None);
        assert_eq!(parse("h3"), None);
        assert_eq!(parse(r#"h3=":0""#), None, "port 0");
        assert_eq!(parse(r#"h3=":99999""#), None);
        assert_eq!(parse(r#"h3="no-port""#), None);
        assert_eq!(parse(r#"h3=":443"#), None, "unterminated quote");
        assert_eq!(
            parse(&format!(r#"h3=":443"; x="{}""#, "a".repeat(MAX_LEN))),
            None
        );
        let Some(AltSvc::List(l)) = parse(r#"bad, h3=":443""#) else {
            panic!()
        };
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn the_cache_keeps_fresh_h3_alternatives_per_origin() {
        let c = AltSvcCache::new();
        let t0 = Instant::now();
        let o = "https://example.com:443";
        c.record(o, r#"h2=":443", h3=":8443"; ma=60"#, t0);
        assert_eq!(
            c.h3_for(o, "example.com", t0),
            Some(H3Endpoint {
                host: "example.com".into(),
                port: 8443
            })
        );
        assert_eq!(c.h3_for("https://other:443", "other", t0), None);
        // Stale after ma.
        assert_eq!(
            c.h3_for(o, "example.com", t0 + Duration::from_secs(61)),
            None
        );
        // A new list replaces the old one; clear forgets it; garbage keeps it.
        c.record(o, r#"h3="alt:443""#, t0);
        assert_eq!(c.h3_for(o, "example.com", t0).unwrap().host, "alt");
        c.record(o, "garbage", t0);
        assert!(c.h3_for(o, "example.com", t0).is_some());
        c.record(o, "clear", t0);
        assert_eq!(c.h3_for(o, "example.com", t0), None);
        assert!(c.is_empty());
        // ma=0 means the alternative is not to be used.
        c.record(o, r#"h3=":443"; ma=0"#, t0);
        assert!(c.is_empty());
    }

    #[test]
    fn the_header_is_read_from_a_raw_response_head() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nalt-svc: h3=\":443\"; ma=60\r\nALT-SVC: h2=\":443\"\r\n\r\nalt-svc: body";
        assert_eq!(
            header_of_response(raw).as_deref(),
            Some(r#"h3=":443"; ma=60, h2=":443""#)
        );
        assert_eq!(header_of_response(b"HTTP/1.1 204 No Content\r\n\r\n"), None);
        assert_eq!(header_of_response(b""), None);
    }

    #[test]
    fn the_cache_stays_bounded() {
        let c = AltSvcCache::new();
        let t0 = Instant::now();
        for i in 0..MAX_ORIGINS + 10 {
            c.record(
                &format!("https://h{i}:443"),
                &format!(r#"h3=":443"; ma={}"#, 100 + i),
                t0,
            );
        }
        assert_eq!(c.len(), MAX_ORIGINS);
        // The entries that expire first went; the newest are kept.
        assert!(c.h3_for("https://h0:443", "h0", t0).is_none());
        let last = MAX_ORIGINS + 9;
        assert!(c.h3_for(&format!("https://h{last}:443"), "h", t0).is_some());
        let many: Vec<String> = (1..=40).map(|p| format!(r#"h3=":{p}""#)).collect();
        c.record("https://many:443", &many.join(", "), t0);
        assert_eq!(c.h3_for("https://many:443", "many", t0).unwrap().port, 1);
    }
}
