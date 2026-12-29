//! The alias (CNAME) of a name that does not resolve, and the hosting
//! services where such an alias can be taken over (#2298).
//!
//! When a name is an alias for a name that no longer exists, the system
//! resolver gives no address and does not say what the alias was. So this
//! asks the machine's own DNS servers for the CNAME record, over UDP. The
//! question goes where the system resolver's questions go already, and to
//! nobody else.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

/// How long one DNS server has to answer.
const WAIT: Duration = Duration::from_secs(2);
/// The DNS servers asked, in the system's order.
const SERVERS_ASKED: usize = 2;
/// The longest alias chain followed in one answer.
const CHAIN: usize = 8;
const TYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;

/// Hosting services that give out names under their own domain, where a
/// name that no longer exists can be registered again by anyone. An alias
/// that still leads to such a name hands the host to whoever registers it.
/// Only services where a missing name does not resolve are here: one that
/// answers for every name is the scan's "subdomain takeover" check.
const SERVICES: &[(&str, &str)] = &[
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.net", "Azure Cloud Services"),
    ("cloudapp.azure.com", "Azure virtual machines"),
    ("core.windows.net", "Azure Storage"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("azureedge.net", "Azure CDN"),
    ("azure-api.net", "Azure API Management"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk"),
];

/// The hosting service a name belongs to, when it is one of [`SERVICES`].
pub fn service_of(name: &str) -> Option<&'static str> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    SERVICES.iter().find_map(|(domain, service)| {
        let label = name.strip_suffix(domain)?;
        label.ends_with('.').then_some(*service)
    })
}

/// A DNS question for the CNAME of `name`, with recursion asked for. None
/// for a name that cannot be written as one.
fn question(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(32 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    // Flags: a standard query, recursion desired. One question.
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    if packet.len() > 12 + 254 {
        return None;
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_CNAME.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(packet)
}

/// The name that starts at `at`, lower case and without the last dot, and
/// where the record goes on after it. Follows compression pointers, each of
/// which must point backwards, so a packet cannot send this round in circles.
fn name_at(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut after = None;
    let mut lowest = at;
    loop {
        let len = usize::from(*packet.get(at)?);
        match len {
            0 => break,
            1..=63 => {
                let label = packet.get(at + 1..at + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
                at += 1 + len;
            }
            192.. => {
                let to = ((len & 0x3f) << 8) | usize::from(*packet.get(at + 1)?);
                after.get_or_insert(at + 2);
                if to >= lowest {
                    return None;
                }
                (at, lowest) = (to, to);
            }
            _ => return None,
        }
        if name.len() > 255 {
            return None;
        }
    }
    Some((name, after.unwrap_or(at + 1)))
}

fn u16_at(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]))
}

/// The alias of `name` in a DNS answer to the question `id`: the end of the
/// chain of CNAME records that starts at `name`. None when the packet is not
/// that answer or holds no alias. The answer code is not looked at: a server
/// says "no such name" for an alias whose target is gone, and gives the alias.
fn alias_in(packet: &[u8], id: u16, name: &str) -> Option<String> {
    let is_answer = packet.get(2)? & 0x80 != 0;
    if u16_at(packet, 0)? != id || !is_answer || u16_at(packet, 4)? != 1 {
        return None;
    }
    let answers = usize::from(u16_at(packet, 6)?);
    let (asked, mut at) = name_at(packet, 12)?;
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if asked != name {
        return None;
    }
    at += 4;
    let mut aliases = Vec::new();
    for _ in 0..answers.min(32) {
        let (owner, rest) = name_at(packet, at)?;
        let kind = u16_at(packet, rest)?;
        let len = usize::from(u16_at(packet, rest + 8)?);
        let data = rest + 10;
        if kind == TYPE_CNAME {
            aliases.push((owner, name_at(packet.get(..data + len)?, data)?.0));
        }
        at = data + len;
    }
    let mut end = name;
    let mut found = false;
    for _ in 0..CHAIN {
        match aliases.iter().find(|(owner, _)| *owner == end) {
            Some((_, target)) => (end, found) = (target.clone(), true),
            None => break,
        }
    }
    (found && !end.is_empty()).then_some(end)
}

/// What a DNS server said to the question for an alias.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    Alias(String),
    /// It answered, and the name has no alias: no other server is asked.
    NoAlias,
    /// No answer that could be read: the next server is asked.
    Nothing,
}

/// Ask the DNS server `server` for the alias of `name`.
fn ask(server: SocketAddr, name: &str) -> Said {
    let id: u16 = rand::random();
    let Some(packet) = question(id, name) else {
        return Said::NoAlias;
    };
    match exchange(server, &packet) {
        Some(answer) if answers(&answer, id) => {
            alias_in(&answer, id, name).map_or(Said::NoAlias, Said::Alias)
        }
        _ => Said::Nothing,
    }
}

/// Whether `packet` is a DNS answer to the question `id`.
fn answers(packet: &[u8], id: u16) -> bool {
    u16_at(packet, 0) == Some(id) && packet.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

/// Send `packet` to `server` and give back what it sends in return.
fn exchange(server: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0u16; 8], 0).into(),
    };
    let socket = UdpSocket::bind(local).ok()?;
    socket.set_read_timeout(Some(WAIT)).ok()?;
    // Connected: packets from any other address are not received.
    socket.connect(server).ok()?;
    socket.send(packet).ok()?;
    let mut answer = [0u8; 1500];
    let len = socket.recv(&mut answer).ok()?;
    Some(answer[..len].to_vec())
}

/// The machine's DNS servers, from `/etc/resolv.conf`.
#[cfg(not(windows))]
fn system_servers() -> Vec<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    servers_in(&text)
}

fn servers_in(resolv_conf: &str) -> Vec<SocketAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next())?
        })
        // An address with a zone ("fe80::1%eth0") is left out.
        .filter_map(|address| address.parse::<std::net::IpAddr>().ok())
        .map(|address| SocketAddr::new(address, 53))
        .take(SERVERS_ASKED)
        .collect()
}

/// The alias of `name`: asked of the machine's DNS servers in turn, and on
/// Windows of the system's DNS client, which knows its servers.
pub fn system_alias(name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        webprobe_support::dns::windows_alias(name)
    }
    #[cfg(not(windows))]
    {
        alias_from(&system_servers(), name)
    }
}

/// The alias of `name` from the first of `servers` that answers.
fn alias_from(servers: &[SocketAddr], name: &str) -> Option<String> {
    for server in servers {
        match ask(*server, name) {
            Said::Alias(alias) => return Some(alias),
            Said::NoAlias => return None,
            Said::Nothing => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DNS name as the wire has it.
    fn wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// An answer to `packet` with the code `rcode` and one CNAME record for
    /// each (owner, target) pair. The first owner is written as a pointer to
    /// the question, as servers do.
    pub(crate) fn answer(packet: &[u8], rcode: u8, records: &[(&str, &str)]) -> Vec<u8> {
        let mut out = packet.to_vec();
        out[2] |= 0x80;
        out[3] = 0x80 | rcode;
        out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (i, (owner, target)) in records.iter().enumerate() {
            if i == 0 {
                out.extend_from_slice(&[0xc0, 12]);
            } else {
                out.extend(wire(owner));
            }
            let data = wire(target);
            out.extend_from_slice(&TYPE_CNAME.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 60]);
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend(data);
        }
        out
    }

    #[test]
    fn the_alias_is_read_from_an_answer_that_says_no_such_name() {
        let asked = question(7, "Shop.Corp.test.").unwrap();
        assert_eq!(&asked[12..28], &wire("Shop.Corp.test")[..]);
        // NXDOMAIN (3) with the alias: what a dangling alias looks like.
        let gone = answer(
            &asked,
            3,
            &[("shop.corp.test", "corp-shop.AzureWebsites.net")],
        );
        let alias = alias_in(&gone, 7, "shop.corp.test");
        assert_eq!(alias.as_deref(), Some("corp-shop.azurewebsites.net"));
        // A chain is followed to its end.
        let chain = [
            ("shop.corp.test", "a.corp.test"),
            ("a.corp.test", "b.cloudapp.net"),
        ];
        let alias = alias_in(&answer(&asked, 3, &chain), 7, "shop.corp.test");
        assert_eq!(alias.as_deref(), Some("b.cloudapp.net"));
        // No alias, another question's answer, a question, another name.
        assert_eq!(alias_in(&answer(&asked, 3, &[]), 7, "shop.corp.test"), None);
        assert_eq!(alias_in(&gone, 8, "shop.corp.test"), None);
        assert_eq!(alias_in(&asked, 7, "shop.corp.test"), None);
        assert_eq!(alias_in(&gone, 7, "other.corp.test"), None);
    }

    #[test]
    fn a_broken_or_hostile_answer_gives_no_alias_and_ends() {
        let asked = question(7, "shop.corp.test").unwrap();
        let good = answer(&asked, 3, &[("shop.corp.test", "x.azurewebsites.net")]);
        // Cut anywhere: never a panic, and an alias only from the whole.
        for len in 0..good.len() {
            assert_eq!(alias_in(&good[..len], 7, "shop.corp.test"), None, "{len}");
        }
        // A pointer to itself, and one that points forwards.
        let mut own = good.clone();
        let at = own.len();
        own.extend_from_slice(&[0xc0, at as u8]);
        assert_eq!(name_at(&own, at), None);
        let mut ahead = good.clone();
        ahead.extend_from_slice(&[0xc0, 0xff]);
        assert_eq!(name_at(&ahead, good.len()), None);
        // Aliases in a circle end with no answer worth using.
        let circle = [
            ("shop.corp.test", "a.corp.test"),
            ("a.corp.test", "shop.corp.test"),
        ];
        let alias = alias_in(&answer(&asked, 0, &circle), 7, "shop.corp.test");
        assert!(alias.is_some_and(|a| service_of(&a).is_none()));
        // Names that cannot be asked for.
        for name in ["", "a..b", &"x".repeat(64), "h\u{f6}st.test"] {
            assert_eq!(question(1, name), None, "{name}");
        }
        assert_eq!(question(1, &["abcdefgh"; 32].join(".")), None);
    }

    #[test]
    fn only_names_under_a_service_that_gives_names_out_are_marked() {
        assert_eq!(
            service_of("corp-shop.azurewebsites.net"),
            Some("Azure App Service")
        );
        assert_eq!(
            service_of("Files.Blob.Core.Windows.net."),
            Some("Azure Storage")
        );
        let beanstalk = "shop.eu-west-1.elasticbeanstalk.com";
        assert_eq!(service_of(beanstalk), Some("AWS Elastic Beanstalk"));
        for name in [
            "azurewebsites.net",
            "notazurewebsites.net",
            "azurewebsites.net.evil.test",
            "www.corp.test",
            "",
        ] {
            assert_eq!(service_of(name), None, "{name}");
        }
    }

    #[test]
    fn the_first_dns_servers_of_the_system_are_asked() {
        let text = "# made by a tool\nsearch corp.test\nnameserver 192.0.2.53\n\
                    nameserver fe80::1%eth0\nnameserver 2001:db8::53\nnameserver 192.0.2.54\n";
        let servers: Vec<String> = servers_in(text).iter().map(|s| s.to_string()).collect();
        assert_eq!(servers, ["192.0.2.53:53", "[2001:db8::53]:53"]);
        assert!(servers_in("options edns0\n").is_empty());
    }

    /// The question as it goes over the wire, against a DNS server on the
    /// loopback address that answers "no such name" with the alias.
    #[test]
    fn a_dns_server_is_asked_for_the_alias() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let serving = std::thread::spawn(move || {
            let mut packet = [0u8; 512];
            let (len, from) = server.recv_from(&mut packet).unwrap();
            let reply = answer(
                &packet[..len],
                3,
                &[("old.corp.test", "gone.azurewebsites.net")],
            );
            server.send_to(&reply, from).unwrap();
        });
        // The first server is asked and answers; the second, which is not
        // there, is never needed.
        let nowhere: SocketAddr = ([127, 0, 0, 1], 9).into();
        let alias = alias_from(&[at, nowhere], "old.corp.test");
        serving.join().unwrap();
        assert_eq!(alias.as_deref(), Some("gone.azurewebsites.net"));
    }

    /// A server that says the name has no alias settles it: the next one is
    /// not asked.
    #[test]
    fn an_answer_without_an_alias_ends_the_asking() {
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").unwrap();
        second.set_nonblocking(true).unwrap();
        let servers = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let serving = std::thread::spawn(move || {
            let mut packet = [0u8; 512];
            let (len, from) = first.recv_from(&mut packet).unwrap();
            first
                .send_to(&answer(&packet[..len], 3, &[]), from)
                .unwrap();
        });
        assert_eq!(alias_from(&servers, "none.corp.test"), None);
        serving.join().unwrap();
        let mut packet = [0u8; 512];
        assert!(
            second.recv_from(&mut packet).is_err(),
            "the second was asked"
        );
    }
}
