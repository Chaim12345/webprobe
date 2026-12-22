//! A loopback forward proxy that confines a headless browser to one target.
//!
//! Chromium is confined to the target with `--host-resolver-rules`; Obscura
//! has no such switch, and over DevTools it neither reports POST bodies nor
//! routes stylesheets through `Fetch` interception
//! (docs/parity/2026-11-24-obscura-evaluation.md, re-measured on 0.2.9).
//! Its `--proxy` does carry every request, so the browser crawl points it
//! here: requests to the target's authority are forwarded, every other host
//! is refused with 403, and the bodies the proxy forwards fill in the POST
//! bodies DevTools left out.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use webprobe_support::sync::Mutex;

/// Most bytes of one request head.
const MAX_HEAD: usize = 64 * 1024;
/// Most bytes of one forwarded request body.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long one connection may stay silent.
const IDLE: Duration = Duration::from_secs(30);

/// Most forwarded requests one crawl remembers.
const MAX_FORWARDED: usize = 20_000;

/// A request the proxy forwarded: method, absolute URL, the end-to-end
/// headers as sent, body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarded {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Headers that belong to one hop, or that the request rebuilds itself.
pub fn hop_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("proxy-")
        || matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "host" | "content-length" | "transfer-encoding"
        )
}

/// The proxy for one crawl. [`Confine::serve`] runs until [`Confine::stop`].
pub struct Confine {
    listener: TcpListener,
    /// The one `host:port` requests may reach, lower case.
    allow: String,
    stop: AtomicBool,
    forwarded: Mutex<Vec<Forwarded>>,
}

/// `host:port` of an absolute URL's authority, with the scheme's default
/// port, lower case; `None` without a scheme.
pub fn authority_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth
        .rsplit_once('@')
        .map_or(auth, |x| x.1)
        .to_ascii_lowercase();
    if auth.is_empty() {
        return None;
    }
    let has_port = match auth.rfind(']') {
        Some(i) => auth[i..].contains(':'),
        None => auth.contains(':'),
    };
    if has_port {
        Some(auth)
    } else {
        let port = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
            443
        } else {
            80
        };
        Some(format!("{auth}:{port}"))
    }
}

impl Confine {
    /// A proxy on a free loopback port that forwards only to `start_url`'s
    /// authority.
    pub fn new(start_url: &str) -> std::io::Result<Confine> {
        let allow = authority_of(start_url)
            .ok_or_else(|| std::io::Error::other("start URL has no authority"))?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        Ok(Confine {
            listener,
            allow,
            stop: AtomicBool::new(false),
            forwarded: Mutex::new(Vec::new()),
        })
    }

    pub fn port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept in [`Confine::serve`].
        let _ = TcpStream::connect(("127.0.0.1", self.port()));
    }

    /// The requests forwarded so far, oldest first.
    pub fn forwarded(&self) -> Vec<Forwarded> {
        self.forwarded.lock().clone()
    }

    /// Accept and serve connections, each on its own scoped thread, until
    /// [`Confine::stop`]; returns once every connection has ended.
    pub fn serve(&self) {
        std::thread::scope(|scope| {
            for conn in self.listener.incoming() {
                if self.stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(conn) = conn {
                    scope.spawn(move || self.handle(conn));
                }
            }
        });
    }

    fn handle(&self, mut client: TcpStream) {
        let _ = client.set_read_timeout(Some(IDLE));
        let Some((head, rest)) = read_head(&mut client) else {
            return;
        };
        let text = String::from_utf8_lossy(&head).into_owned();
        let mut lines = text.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split(' ');
        let (method, target, version) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or("HTTP/1.1"),
        );
        if method.eq_ignore_ascii_case("CONNECT") {
            let auth = target.to_ascii_lowercase();
            if auth != self.allow {
                refuse(&mut client);
                return;
            }
            let Ok(upstream) = TcpStream::connect(&auth) else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                return;
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .is_err()
            {
                return;
            }
            if !rest.is_empty() && (&upstream).write_all(&rest).is_err() {
                return;
            }
            tunnel(client, upstream);
            return;
        }
        if authority_of(target).as_deref() != Some(self.allow.as_str())
            || !target.to_ascii_lowercase().starts_with("http://")
        {
            refuse(&mut client);
            return;
        }
        let headers: Vec<(String, String)> = lines
            .filter(|l| !l.is_empty())
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        if chunked {
            let _ = client.write_all(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let length = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .unwrap_or(0);
        if length > MAX_BODY {
            let _ =
                client.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let mut body = rest;
        body.truncate(length);
        while body.len() < length {
            let mut buf = vec![0u8; (length - body.len()).min(64 * 1024)];
            match client.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => body.extend_from_slice(&buf[..n]),
            }
        }
        {
            let mut log = self.forwarded.lock();
            if log.len() < MAX_FORWARDED {
                log.push(Forwarded {
                    method: method.to_string(),
                    url: target.to_string(),
                    headers: headers
                        .iter()
                        .filter(|(k, _)| !hop_header(k))
                        .cloned()
                        .collect(),
                    body: String::from_utf8_lossy(&body).into_owned(),
                });
            }
        }
        let path = target
            .split_once("://")
            .map(|x| x.1)
            .and_then(|r| r.find('/').map(|i| &r[i..]))
            .unwrap_or("/");
        let mut out = format!("{method} {path} {version}\r\n");
        for (k, v) in &headers {
            let lower = k.to_ascii_lowercase();
            if lower.starts_with("proxy-") || lower == "connection" || lower == "keep-alive" {
                continue;
            }
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("Connection: close\r\n\r\n");
        let Ok(mut upstream) = TcpStream::connect(&self.allow) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let _ = upstream.set_read_timeout(Some(IDLE));
        if upstream.write_all(out.as_bytes()).is_err() || upstream.write_all(&body).is_err() {
            return;
        }
        let _ = std::io::copy(&mut upstream, &mut client);
    }
}

fn refuse(client: &mut TcpStream) {
    let _ = client.write_all(
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 34\r\nConnection: close\r\n\r\nWebProbe: off-target host refused\n",
    );
}

/// The request head (through the blank line) and any bytes read past it.
fn read_head(conn: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Some((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Copy bytes both ways until either side closes.
fn tunnel(client: TcpStream, upstream: TcpStream) {
    let (Ok(c2), Ok(u2)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let (mut from, mut to) = (c2, u2);
            let _ = std::io::copy(&mut from, &mut to);
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
        let (mut from, mut to) = (upstream, client);
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_gets_the_scheme_default_port() {
        assert_eq!(
            authority_of("http://Example.com/a?b").as_deref(),
            Some("example.com:80")
        );
        assert_eq!(
            authority_of("https://example.com").as_deref(),
            Some("example.com:443")
        );
        assert_eq!(
            authority_of("http://127.0.0.1:3130/x").as_deref(),
            Some("127.0.0.1:3130")
        );
        assert_eq!(authority_of("http://[::1]/").as_deref(), Some("[::1]:80"));
        assert_eq!(
            authority_of("http://[::1]:8443/").as_deref(),
            Some("[::1]:8443")
        );
        assert_eq!(authority_of("/relative"), None);
    }

    fn origin() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        (l, p)
    }

    fn send(proxy: u16, raw: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    #[test]
    fn forwards_the_target_records_bodies_and_refuses_other_hosts() {
        let (l, port) = origin();
        let confine = Confine::new(&format!("http://127.0.0.1:{port}/")).unwrap();
        let proxy = confine.port();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            s.spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let (head, mut rest) = read_head(&mut c).unwrap();
                // The body may come in a later segment than the head.
                let mut buf = [0u8; 16];
                while rest.len() < 3 {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => rest.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.starts_with("POST /api?x=1 HTTP/1.1\r\n"), "{head}");
                assert!(head.contains("Connection: close"), "{head}");
                assert!(
                    !head.to_ascii_lowercase().contains("proxy-connection"),
                    "{head}"
                );
                assert_eq!(rest, b"k=v");
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            });
            let resp = send(
                proxy,
                &format!(
                    "POST http://127.0.0.1:{port}/api?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\nContent-Length: 3\r\n\r\nk=v"
                ),
            );
            assert!(resp.ends_with("ok"), "{resp}");
            let off = send(
                proxy,
                "GET http://other.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n",
            );
            assert!(off.starts_with("HTTP/1.1 403"), "{off}");
            let tunnel = send(proxy, "CONNECT other.example:443 HTTP/1.1\r\n\r\n");
            assert!(tunnel.starts_with("HTTP/1.1 403"), "{tunnel}");
            confine.stop();
        });
        assert_eq!(
            confine.forwarded(),
            vec![Forwarded {
                method: "POST".into(),
                url: format!("http://127.0.0.1:{port}/api?x=1"),
                headers: vec![],
                body: "k=v".into(),
            }]
        );
    }
}
