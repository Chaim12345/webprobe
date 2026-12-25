//! The lines of the TLS pass through list (`shared.egress.tls_bypass`).
//!
//! A line names who is tunnelled and, optionally, on which ports:
//!
//! | Line | Tunnelled |
//! |---|---|
//! | `bank.example` | that host, every port |
//! | `*.bank.example` | one label before `.bank.example`, every port |
//! | `bank.example:8443` | that host on port 8443 |
//! | `bank.example:8000-8099` | that host on those ports |
//! | `10.1.0.0/16`, `fd00::/8` | an address in the range |
//! | `10.1.1-20.1-127` | an IPv4 address with each part in its range |
//! | `10.1.0.0/16:8443`, `[fd00::/8]:8443` | the range on port 8443 |
//! | `*:8443` | every host on port 8443 |
//!
//! A range is compared with the address the client asked for in `CONNECT`.
//! A host name is never resolved for it: `CONNECT bank.example:443` does
//! not match `10.1.0.0/16`, whatever the name resolves to.
//! Burp 2026.11.3 does resolve the name here (measured for #2069).
//!
//! A line that cannot be read matches nothing.

use std::fmt;
use std::net::IpAddr;

/// Who a line names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// `*`: every host.
    Any,
    /// A host name, or `*.name` for one more label.
    Host(String),
    /// An address range: the address and the count of leading bits that
    /// must agree. One address is a range of all its bits.
    Net(IpAddr, u8),
    /// An IPv4 range with a lowest and highest value for each part.
    Parts([(u8, u8); 4]),
}

/// One line of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub who: Who,
    /// The lowest and highest port; `None` for every port.
    pub ports: Option<(u16, u16)>,
}

fn bare(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// The address a client named, an IPv4 one written as IPv6 included.
fn address(host: &str) -> Option<IpAddr> {
    bare(host).parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

fn bits(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

fn within(net: IpAddr, prefix: u8, addr: IpAddr) -> bool {
    let wide = |a: IpAddr| match a {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    };
    if net.is_ipv4() != addr.is_ipv4() {
        return false;
    }
    let free = u32::from(bits(net) - prefix.min(bits(net)));
    let mask = u128::MAX.checked_shl(free).unwrap_or(0);
    wide(net) & mask == wide(addr) & mask
}

fn parts(text: &str) -> Option<[(u8, u8); 4]> {
    let mut out = [(0u8, 0u8); 4];
    let mut fields = text.split('.');
    for slot in &mut out {
        let field = fields.next()?;
        let (low, high) = field.split_once('-').unwrap_or((field, field));
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(low) || !digits(high) {
            return None;
        }
        *slot = (low.parse().ok()?, high.parse().ok()?);
        if slot.0 > slot.1 {
            return None;
        }
    }
    fields.next().is_none().then_some(out)
}

/// An address, `address/bits` or an IPv4 range of parts; `None` for
/// anything else, a host name included.
pub fn range(text: &str) -> Option<Who> {
    if let Some((addr, prefix)) = text.split_once('/') {
        let addr = addr.parse::<IpAddr>().ok()?;
        let digits = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
        let prefix = prefix.parse::<u8>().ok().filter(|p| *p <= bits(addr))?;
        return digits.then_some(Who::Net(addr, prefix));
    }
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Some(Who::Net(addr, bits(addr)));
    }
    parts(text).map(Who::Parts)
}

fn who(text: &str) -> Option<Who> {
    if text == "*" {
        return Some(Who::Any);
    }
    if let Some(found) = range(text) {
        return Some(found);
    }
    // A dot at the end of a name is the same host.
    let text = text.strip_suffix('.').unwrap_or(text);
    let name = text.strip_prefix("*.").unwrap_or(text);
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '-' | '.' | '_');
    // A last label of digits is a mistyped address, not a name.
    let last = name.rsplit('.').next().unwrap_or("");
    let numbers = last.chars().all(|c| c.is_ascii_digit() || c == '-');
    (!name.is_empty() && !last.is_empty() && !numbers && name.chars().all(plain))
        .then(|| Who::Host(text.to_ascii_lowercase()))
}

fn ports(text: &str) -> Option<(u16, u16)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let port = |s: &str| {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        s.parse::<u16>().ok().filter(|p| digits && *p > 0)
    };
    let (low, high) = (port(low)?, port(high)?);
    (low <= high).then_some((low, high))
}

impl Entry {
    /// The entry a line holds, or `None` when it cannot be read.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let every = |who| Some(Self { who, ports: None });
        if let Some(rest) = line.strip_prefix('[') {
            let (inside, after) = rest.split_once(']')?;
            let who = range(inside)?;
            return match after.strip_prefix(':') {
                Some(p) => Some(Self {
                    who,
                    ports: Some(ports(p)?),
                }),
                None if after.is_empty() => every(who),
                None => None,
            };
        }
        // An IPv6 address or range has colons of its own, so a port after
        // it needs the brackets above.
        if line.matches(':').count() != 1 {
            return every(who(line)?);
        }
        let (name, port) = line.split_once(':')?;
        Some(Self {
            who: who(name)?,
            ports: Some(ports(port)?),
        })
    }

    /// Whether a `CONNECT` to `host` and `port` is tunnelled by this entry.
    /// `host` is what the client wrote; a name is not resolved.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self
            .ports
            .is_some_and(|(low, high)| port < low || port > high)
        {
            return false;
        }
        match &self.who {
            Who::Any => true,
            Who::Host(pattern) => {
                super::host_matches(pattern, host.strip_suffix('.').unwrap_or(host))
            }
            Who::Net(net, prefix) => address(host).is_some_and(|a| within(*net, *prefix, a)),
            Who::Parts(parts) => match address(host) {
                Some(IpAddr::V4(a)) => a
                    .octets()
                    .iter()
                    .zip(parts)
                    .all(|(part, (low, high))| low <= part && part <= high),
                _ => false,
            },
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut colons = false;
        let who = match &self.who {
            Who::Any => "*".to_string(),
            Who::Host(h) => h.clone(),
            Who::Net(addr, prefix) => {
                colons = addr.is_ipv6();
                if *prefix == bits(*addr) {
                    addr.to_string()
                } else {
                    format!("{addr}/{prefix}")
                }
            }
            Who::Parts(parts) => parts
                .iter()
                .map(|(low, high)| {
                    if low == high {
                        low.to_string()
                    } else {
                        format!("{low}-{high}")
                    }
                })
                .collect::<Vec<_>>()
                .join("."),
        };
        match self.ports {
            None => write!(f, "{who}"),
            Some(_) if colons => write!(f, "[{who}]"),
            Some(_) => write!(f, "{who}"),
        }?;
        match self.ports {
            None => Ok(()),
            Some((low, high)) if low == high => write!(f, ":{low}"),
            Some((low, high)) => write!(f, ":{low}-{high}"),
        }
    }
}

/// Whether a line of the list tunnels a `CONNECT` to `host` and `port`.
pub fn passes(lines: &[String], host: &str, port: u16) -> bool {
    lines
        .iter()
        .filter_map(|line| Entry::parse(line))
        .any(|entry| entry.matches(host, port))
}

/// The line for one host and one port, as "Automatically add entries"
/// writes it.
pub fn line_for(host: &str, port: u16) -> String {
    let who = match address(host) {
        Some(addr) => Who::Net(addr, bits(addr)),
        None => Who::Host(host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()),
    };
    Entry {
        who,
        ports: Some((port, port)),
    }
    .to_string()
}

/// The lines of `lines` that cannot be read, for the settings page.
pub fn unreadable(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && Entry::parse(line).is_none())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passes_one(line: &str, host: &str, port: u16) -> bool {
        passes(&[line.to_string()], host, port)
    }

    #[test]
    fn a_line_without_a_port_means_every_port_as_before() {
        for port in [1, 443, 8443, 65535] {
            assert!(passes_one("bank.example", "bank.example", port));
            assert!(passes_one("bank.example", "BANK.example", port));
            assert!(passes_one("*.bank.example", "api.bank.example", port));
            assert!(passes_one("127.0.0.1", "127.0.0.1", port));
            assert!(passes_one("localhost", "localhost", port));
        }
        assert!(!passes_one("*.bank.example", "bank.example", 443));
        assert!(!passes_one("*.bank.example", "a.b.bank.example", 443));
        assert!(!passes_one("bank.example", "notbank.example", 443));
    }

    #[test]
    fn a_port_or_a_range_of_ports_narrows_a_line() {
        assert!(passes_one(
            "shop.example.test:8443",
            "shop.example.test",
            8443
        ));
        assert!(!passes_one(
            "shop.example.test:8443",
            "shop.example.test",
            443
        ));
        assert!(!passes_one(
            "shop.example.test:8443",
            "other.example.test",
            8443
        ));
        assert!(passes_one("*.shop.test:8000-8099", "a.shop.test", 8000));
        assert!(passes_one("*.shop.test:8000-8099", "a.shop.test", 8099));
        assert!(!passes_one("*.shop.test:8000-8099", "a.shop.test", 8100));
        assert!(!passes_one("*.shop.test:8000-8099", "a.shop.test", 7999));
        assert!(passes_one("*:8443", "anything.test", 8443));
        assert!(!passes_one("*:8443", "anything.test", 443));
        assert!(passes_one("*", "anything.test", 443));
    }

    #[test]
    fn an_address_range_is_compared_with_the_address_the_client_named() {
        assert!(passes_one("10.1.0.0/16", "10.1.255.9", 443));
        assert!(!passes_one("10.1.0.0/16", "10.2.0.1", 443));
        // Bits past the prefix do not count.
        assert!(passes_one("10.1.1.1/24", "10.1.1.200", 443));
        assert!(passes_one("0.0.0.0/0", "192.0.2.1", 443));
        assert!(!passes_one("0.0.0.0/0", "::1", 443));
        assert!(passes_one("10.1.0.0/16:8443", "10.1.2.3", 8443));
        assert!(!passes_one("10.1.0.0/16:8443", "10.1.2.3", 443));
        assert!(passes_one("10.1.1-20.1-127", "10.1.20.127", 443));
        assert!(!passes_one("10.1.1-20.1-127", "10.1.21.127", 443));
        assert!(!passes_one("10.1.1-20.1-127", "10.1.20.128", 443));
        assert!(passes_one("fd00::/8", "[fd12:3456::1]", 443));
        assert!(passes_one("fd00::/8", "fd12:3456::1", 443));
        assert!(!passes_one("fd00::/8", "[fe80::1]", 443));
        assert!(passes_one("::1", "[::1]", 443));
        assert!(passes_one("[fd00::/8]:8443", "[fd00::2]", 8443));
        assert!(!passes_one("[fd00::/8]:8443", "[fd00::2]", 443));
        assert!(passes_one("[::1]:8443", "[::1]", 8443));
        // An IPv4 address written as IPv6 is that IPv4 address.
        assert!(passes_one("10.1.0.0/16", "[::ffff:10.1.2.3]", 443));
        // A name is not resolved: localhost is not 127.0.0.1 here.
        assert!(!passes_one("127.0.0.0/8", "localhost", 443));
        assert!(!passes_one("::1", "localhost", 443));
    }

    #[test]
    fn a_line_that_cannot_be_read_matches_nothing() {
        let bad = [
            "bank.example:",
            "bank.example:0",
            "bank.example:70000",
            "bank.example:90-80",
            "bank.example:https",
            "10.1.0.0/33",
            "fd00::/129",
            "10.1.0.0/",
            "10.1.300.1",
            "10.1.5-2.1",
            "[bank.example]:443",
            "[::1]443",
            "https://bank.example",
            "bank example",
            "a*.example",
            "",
        ];
        for line in bad {
            assert_eq!(Entry::parse(line), None, "{line}");
            assert!(!passes_one(line, "bank.example", 443), "{line}");
            assert!(!passes_one(line, "10.1.0.1", 443), "{line}");
        }
        let lines: Vec<String> = ["ok.example", " ", "bank example", "*:1"]
            .map(String::from)
            .to_vec();
        assert_eq!(unreadable(&lines), ["bank example"]);
    }

    #[test]
    fn an_entry_is_written_as_the_line_it_was_read_from() {
        for line in [
            "bank.example",
            "*.bank.example",
            "bank.example:8443",
            "bank.example:8000-8099",
            "10.1.0.0/16",
            "10.1.0.0/16:8443",
            "10.1.1-20.1-127",
            "10.1.1-20.1-127:443",
            "192.0.2.7",
            "192.0.2.7:443",
            "fd00::/8",
            "[fd00::/8]:8443",
            "::1",
            "[::1]:8443",
            "*",
            "*:8443",
        ] {
            let entry = Entry::parse(line).unwrap_or_else(|| panic!("{line}"));
            assert_eq!(entry.to_string(), line);
        }
        assert_eq!(line_for("Pinned.Test", 443), "pinned.test:443");
        assert_eq!(line_for("[::1]", 8443), "[::1]:8443");
        assert_eq!(line_for("192.0.2.7", 8443), "192.0.2.7:8443");
    }

    /// `pinned.test.` and `pinned.test` are one host, in a line and in
    /// what the client asks for, and the line written for either is read.
    #[test]
    fn a_dot_at_the_end_of_a_name_is_the_same_host() {
        assert!(passes_one("pinned.test.", "pinned.test", 443));
        assert!(passes_one("pinned.test", "pinned.test.", 443));
        assert!(passes_one("pinned.test.:8443", "pinned.test.", 8443));
        assert!(passes_one("*.pinned.test", "api.pinned.test.", 443));
        assert!(!passes_one("pinned.test", "pinned.test..", 443));
        assert!(!passes_one("pinned.test", "other.test.", 443));
        let line = line_for("Pinned.Test.", 443);
        assert_eq!(line, "pinned.test:443");
        assert!(passes_one(&line, "pinned.test.", 443));
        assert!(passes_one(&line_for("localhost.", 1), "localhost.", 1));
        for line in [".", "..", "*..", "pinned.test..", "10.1.300.1."] {
            assert_eq!(Entry::parse(line), None, "{line}");
        }
    }
}
