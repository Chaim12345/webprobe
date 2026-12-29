//! TCP port scanning in the manner of RustScan and naabu: many connects at
//! once with a short timeout, then each open port is identified. A banner
//! the service sends first is kept, an HTTP request tells web servers
//! apart, and a TLS handshake through the engine's own stack finds HTTPS.
//! Web ports come back as URLs that content discovery and the scanner take.
//!
//! Shared by `webprobe-headless ports`, the `scan_ports` agent tool and the
//! desktop's "Scan ports" site-map action. Connects go straight to the host,
//! not through an upstream proxy.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// Nmap's most common TCP ports, roughly in order, with the web ports
/// WebProbe's users meet most.
pub const TOP_PORTS: &[u16] = &[
    80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
    1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443,
    8000, 32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631,
    49153, 8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
    544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13,
    1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37, 8001, 8002, 8082, 8083,
    8085, 8086, 8090, 8180, 8181, 8800, 8880, 8983, 9000, 9001, 9043, 9060, 9080, 9090, 9200, 9443,
    9800, 9981, 10443, 4443, 4848, 5601, 6443, 7001, 7002, 7443, 7777, 8010, 8020, 8069, 8088,
    8089, 8091, 8099, 8161, 8243, 8280, 8281, 8333, 8834, 8843, 8889, 8899, 9091, 9092, 9418, 9999,
    10250, 11211, 15672, 16080, 18080, 27017, 28017, 50000, 50070, 6379, 5672, 2375, 2376, 3001,
    4000, 4200, 4567, 5555, 5985, 5986,
];

#[derive(Clone, Debug)]
pub struct PortScanConfig {
    pub ports: Vec<u16>,
    /// Connects at once.
    pub concurrency: usize,
    pub connect_timeout: Duration,
    /// Identify open ports (banner, HTTP, TLS); off, only open/closed.
    pub identify: bool,
}

impl Default for PortScanConfig {
    fn default() -> Self {
        Self {
            ports: dedup(TOP_PORTS),
            concurrency: 256,
            connect_timeout: Duration::from_millis(1000),
            identify: true,
        }
    }
}

fn dedup(p: &[u16]) -> Vec<u16> {
    let mut seen = std::collections::BTreeSet::new();
    p.iter().copied().filter(|x| seen.insert(*x)).collect()
}

/// One open port.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct OpenPort {
    pub port: u16,
    /// "http", "https", "ssh", "smtp", ... or "unknown".
    pub service: String,
    /// The first line the service sent, or the HTTP status line and Server.
    pub banner: String,
    /// For web ports, the URL to hand to discovery or the scanner.
    pub url: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PortScanRun {
    pub host: String,
    pub addr: String,
    pub open: Vec<OpenPort>,
    pub tried: usize,
    pub stopped: bool,
}

/// Sends an HTTPS request to a port of the target and returns the answer.
pub type TlsProbe = dyn Fn(u16, &[u8]) -> Option<Vec<u8>> + Sync;

/// Why a scan could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortScanError(pub String);

impl std::fmt::Display for PortScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `80,443,8000-8100`, `top` (the built-in list), `top100` (its first
/// hundred) or `all`.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, PortScanError> {
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let lower = part.to_ascii_lowercase();
        if lower == "all" || lower == "-" {
            out.extend(1..=u16::MAX);
        } else if let Some(n) = lower.strip_prefix("top") {
            let n: usize = if n.is_empty() {
                usize::MAX
            } else {
                n.parse()
                    .map_err(|_| PortScanError(format!("bad port list entry '{part}'")))?
            };
            out.extend(dedup(TOP_PORTS).into_iter().take(n));
        } else if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (
                a.trim()
                    .parse()
                    .map_err(|_| PortScanError(format!("bad port '{a}'")))?,
                b.trim()
                    .parse()
                    .map_err(|_| PortScanError(format!("bad port '{b}'")))?,
            );
            if a == 0 || a > b {
                return Err(PortScanError(format!("bad port range '{part}'")));
            }
            out.extend(a..=b);
        } else {
            let p: u16 = part
                .parse()
                .map_err(|_| PortScanError(format!("bad port '{part}'")))?;
            if p == 0 {
                return Err(PortScanError("port 0 is not a port".into()));
            }
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err(PortScanError("no ports given".into()));
    }
    Ok(dedup(&out))
}

/// A host name, IP address, or URL (its host is taken).
pub fn host_of(target: &str) -> String {
    let t = target.trim();
    let t = t.split_once("://").map(|(_, r)| r).unwrap_or(t);
    let authority = t.split(['/', '?', '#']).next().unwrap_or(t);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h.to_string(),
        _ => authority.to_string(),
    }
}

/// What a service sent first, if it speaks before the client does.
fn first_words(s: &mut TcpStream, wait: Duration) -> Vec<u8> {
    let _ = s.set_read_timeout(Some(wait));
    let mut buf = [0u8; 512];
    match s.read(&mut buf) {
        Ok(n) => buf[..n].to_vec(),
        Err(_) => Vec::new(),
    }
}

fn first_line(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect()
}

fn service_from_banner(b: &str) -> &'static str {
    let l = b.to_ascii_lowercase();
    if l.starts_with("ssh-") {
        "ssh"
    } else if l.starts_with("220")
        && (l.contains("smtp") || l.contains("esmtp") || l.contains("mail"))
    {
        "smtp"
    } else if l.starts_with("220") {
        "ftp"
    } else if l.starts_with("+ok") {
        "pop3"
    } else if l.starts_with("* ok") {
        "imap"
    } else if l.contains("mysql") || l.contains("mariadb") {
        "mysql"
    } else if l.starts_with("-err") || l.starts_with("-noauth") {
        "redis"
    } else {
        "unknown"
    }
}

/// The status line and Server header of an HTTP answer.
fn http_summary(resp: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(resp);
    let status = text.lines().next()?.trim().to_string();
    if !status.starts_with("HTTP/") {
        return None;
    }
    let server = text
        .lines()
        .take_while(|l| !l.trim().is_empty())
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("server")
                .then(|| v.trim().to_string())
        });
    Some(match server {
        Some(s) => format!("{status} ({s})"),
        None => status,
    })
}

/// Whether an HTTP answer has the status 400.
fn is_bad_request(resp: &[u8]) -> bool {
    resp.split(|b| b.is_ascii_whitespace()).nth(1) == Some(b"400")
}

/// Sends `GET /` in the clear on a fresh connection.
fn http_probe(addr: SocketAddr, host: &str, timeout: Duration) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = s.set_read_timeout(Some(timeout * 2));
    let _ = s.set_write_timeout(Some(timeout));
    s.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (WebProbe)\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while out.len() < 4096 {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
        if out.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn url_for(scheme: &str, host: &str, port: u16) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default {
        format!("{scheme}://{h}/")
    } else {
        format!("{scheme}://{h}:{port}/")
    }
}

/// Tells an open port's service. `tls` tries an HTTPS request through the
/// engine's stack and returns the response.
fn identify(addr: SocketAddr, host: &str, timeout: Duration, tls: &TlsProbe) -> OpenPort {
    let port = addr.port();
    let mut out = OpenPort {
        port,
        service: "unknown".into(),
        banner: String::new(),
        url: None,
    };
    // Services that speak first (SSH, SMTP, FTP, databases).
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) {
        let hello = first_words(&mut s, Duration::from_millis(400));
        if !hello.is_empty() {
            out.banner = first_line(&hello);
            out.service = service_from_banner(&out.banner).into();
            if out.service != "unknown" {
                return out;
            }
        }
    }
    if let Some(resp) = http_probe(addr, host, timeout) {
        if let Some(sum) = http_summary(&resp) {
            out.service = "http".into();
            out.banner = sum;
            out.url = Some(url_for("http", host, port));
            // nginx, Apache and Go answer 400 in the clear on an HTTPS port,
            // so TLS is tried too (#1851). Another answer is the service's.
            if !is_bad_request(&resp) {
                return out;
            }
        } else if resp.first() != Some(&0x15) && out.banner.is_empty() {
            // A TLS server answers cleartext with an alert record (0x15) or
            // closes; anything else is kept as the banner.
            out.banner = first_line(&resp);
        }
    }
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (WebProbe)\r\nConnection: close\r\n\r\n"
    );
    if let Some(sum) = tls(port, req.as_bytes()).and_then(|r| http_summary(&r)) {
        out.service = "https".into();
        out.banner = sum;
        out.url = Some(url_for("https", host, port));
    }
    out
}

/// Scan `target` (a host, address or URL). `tls` sends an HTTPS request to
/// a port and returns the response, for identification.
pub fn run(
    target: &str,
    cfg: &PortScanConfig,
    stop: &AtomicBool,
    tls: &TlsProbe,
) -> Result<PortScanRun, PortScanError> {
    let host = host_of(target);
    if host.is_empty() {
        return Err(PortScanError(format!("no host in '{target}'")));
    }
    let ip = (host.as_str(), 0)
        .to_socket_addrs()
        .map_err(|e| PortScanError(format!("cannot resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| PortScanError(format!("{host} has no address")))?
        .ip();
    let next = AtomicUsize::new(0);
    let tried = AtomicUsize::new(0);
    let open = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..cfg.concurrency.clamp(1, 2048).min(cfg.ports.len()) {
            s.spawn(|| {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(&port) = cfg.ports.get(i) else { break };
                    tried.fetch_add(1, Ordering::Relaxed);
                    let addr = SocketAddr::new(ip, port);
                    if TcpStream::connect_timeout(&addr, cfg.connect_timeout).is_ok() {
                        open.lock().push(addr);
                    }
                }
            });
        }
    });
    let mut addrs = open.into_inner();
    addrs.sort();
    // Identification is a few requests per open port, a handful at once.
    let found = webprobe_support::sync::Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..16usize.min(addrs.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(&addr) = addrs.get(i) else { break };
                    let p = if cfg.identify && !stop.load(Ordering::Relaxed) {
                        identify(addr, &host, cfg.connect_timeout, tls)
                    } else {
                        OpenPort {
                            port: addr.port(),
                            service: "unknown".into(),
                            banner: String::new(),
                            url: None,
                        }
                    };
                    found.lock().push(p);
                }
            });
        }
    });
    let mut open = found.into_inner();
    open.sort_by_key(|p| p.port);
    Ok(PortScanRun {
        addr: ip.to_string(),
        host,
        open,
        tried: tried.load(Ordering::Relaxed),
        stopped: stop.load(Ordering::Relaxed),
    })
}

/// [`run`] with HTTPS identification over the engine's TLS stack (its TLS
/// settings and client certificates).
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    target: &str,
    cfg: &PortScanConfig,
    stop: &AtomicBool,
) -> Result<PortScanRun, PortScanError> {
    let host = host_of(target);
    // "Drop all out-of-scope requests" (#831): the connects do not pass
    // through the send path, so the ports it would refuse are left out here.
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let refused = |port: u16, https: bool| {
        crate::net::out_of_scope_drop(&shared, https, &host, port, request.as_bytes())
    };
    let mut cfg = cfg.clone();
    let mut why = None;
    cfg.ports.retain(|&port| {
        let dropped = refused(port, true).and_then(|_| refused(port, false));
        let keep = dropped.is_none();
        why = dropped.or(why.take());
        keep
    });
    if let Some(why) = why {
        shared.log(&format!("Port scan of {host}: {why}"));
        if cfg.ports.is_empty() {
            return Err(PortScanError(why));
        }
    }
    let tls = move |port: u16, req: &[u8]| {
        let ctx = crate::net::SendContext::capture();
        let to = crate::net::SendTarget::new(&host, port, true);
        crate::net::send_to(&shared, &ctx, to, req, None).resp
    };
    run(target, &cfg, stop, &tls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// #831: with the drop rule on, only the ports in scope are touched.
    #[test]
    fn ports_out_of_scope_are_not_connected_to() {
        use crate::net::{OutOfScopeRequests, ScopeRule, ScopeRules, set_out_of_scope_requests};
        let listen = || {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            (listener, port)
        };
        let ((inside, in_port), (outside, out_port)) = (listen(), listen());
        let shared = crate::net::Shared::in_memory();
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        let cfg = |ports: &[u16]| PortScanConfig {
            ports: ports.to_vec(),
            identify: false,
            ..Default::default()
        };
        let scan = |ports: &[u16]| {
            let stop = AtomicBool::new(false);
            run_on(shared.clone(), "127.0.0.1", &cfg(ports), &stop)
        };
        let url = format!("http://127.0.0.1:{in_port}/");
        *shared.scope.lock() = ScopeRules::new(vec![ScopeRule::include(url, false)]);
        let found = scan(&[in_port, out_port]).unwrap();
        assert_eq!(found.tried, 1);
        assert_eq!(found.open[0].port, in_port);
        assert!(inside.accept().is_ok());
        assert!(outside.accept().is_err(), "nothing connected");
        let refused = scan(&[out_port]).unwrap_err();
        assert!(refused.to_string().contains("out-of-scope"), "{refused}");
    }

    fn no_tls(_: u16, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn serve(kind: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || match kind {
                    "ssh" => {
                        let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
                    }
                    "http" => {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nServer: tiny/1.0\r\nContent-Length: 2\r\n\r\nok",
                        );
                    }
                    "bad request" => {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(
                            b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n",
                        );
                    }
                    _ => {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf);
                    }
                });
            }
        });
        port
    }

    #[test]
    fn finds_and_identifies_open_ports() {
        let (ssh, http, quiet) = (serve("ssh"), serve("http"), serve("quiet"));
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let cfg = PortScanConfig {
            ports: vec![ssh, http, quiet, closed],
            connect_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let got = run("http://127.0.0.1/x", &cfg, &AtomicBool::new(false), &no_tls).unwrap();
        assert_eq!(got.tried, 4);
        let by = |p: u16| got.open.iter().find(|o| o.port == p).cloned();
        assert_eq!(by(ssh).unwrap().service, "ssh");
        let h = by(http).unwrap();
        assert_eq!(h.service, "http");
        assert_eq!(h.banner, "HTTP/1.1 200 OK (tiny/1.0)");
        assert_eq!(h.url.unwrap(), format!("http://127.0.0.1:{http}/"));
        assert_eq!(by(quiet).unwrap().service, "unknown");
        assert!(by(closed).is_none());
    }

    #[test]
    fn https_is_found_through_the_tls_sender() {
        let quiet = serve("quiet");
        let tls = move |port: u16, _: &[u8]| {
            (port == quiet).then(|| b"HTTP/1.1 302 Found\r\n\r\n".to_vec())
        };
        let cfg = PortScanConfig {
            ports: vec![quiet],
            connect_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let got = run("127.0.0.1", &cfg, &AtomicBool::new(false), &tls).unwrap();
        assert_eq!(got.open[0].service, "https");
        assert_eq!(
            got.open[0].url.as_deref(),
            Some(format!("https://127.0.0.1:{quiet}/").as_str())
        );
    }

    /// #1851: a 400 in the clear is what an HTTPS port gives, and also what a
    /// plain HTTP service may give.
    #[test]
    fn a_plain_400_is_https_only_when_tls_answers() {
        let (secure, plain) = (serve("bad request"), serve("bad request"));
        let tls = move |port: u16, _: &[u8]| {
            (port == secure).then(|| b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n".to_vec())
        };
        let cfg = PortScanConfig {
            ports: vec![secure, plain],
            connect_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let got = run("127.0.0.1", &cfg, &AtomicBool::new(false), &tls).unwrap();
        let by = |p: u16| got.open.iter().find(|o| o.port == p).cloned().unwrap();
        let found = by(secure);
        assert_eq!(found.service, "https");
        assert_eq!(found.banner, "HTTP/1.1 200 OK (nginx)");
        assert_eq!(found.url.unwrap(), format!("https://127.0.0.1:{secure}/"));
        let found = by(plain);
        assert_eq!(found.service, "http");
        assert_eq!(found.banner, "HTTP/1.1 400 Bad Request (nginx)");
        assert_eq!(found.url.unwrap(), format!("http://127.0.0.1:{plain}/"));
    }

    #[test]
    fn port_lists_and_hosts_parse() {
        assert_eq!(
            parse_ports("80, 8000-8002,80").unwrap(),
            vec![80, 8000, 8001, 8002]
        );
        assert_eq!(parse_ports("top10").unwrap().len(), 10);
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert!(
            parse_ports("9-1").is_err() && parse_ports("x").is_err() && parse_ports("").is_err()
        );
        assert_eq!(
            host_of("https://user@example.test:8443/a?b"),
            "example.test"
        );
        assert_eq!(host_of("[::1]:80"), "::1");
        assert_eq!(host_of("10.0.0.1"), "10.0.0.1");
        assert_eq!(url_for("https", "h", 443), "https://h/");
    }
}
