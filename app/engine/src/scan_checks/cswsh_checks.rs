//! Cross-site WebSocket hijacking (WebProbe's own; Burp has no issue type
//! for it, so it runs only with WebProbe extra checks on).
//!
//! A WebSocket handshake is a plain GET that the browser sends with the
//! user's cookies whatever page opened it. A socket that relies on those
//! cookies and does not check `Origin` can be opened, and read, by any
//! site the user visits.

use super::*;
use std::io::{Read, Write};
use std::time::{Duration, Instant};
use webprobe_support::io_traits::ProxyIo;

pub const CSWSH_ISSUE: &str = "Cross-site WebSocket hijacking";

/// How long to wait for the server's first message after the upgrade.
const GREETING_WAIT: Duration = Duration::from_secs(2);

/// The base request's header lines (after the request line), as
/// (name, value).
fn headers(req: &str) -> Vec<(String, String)> {
    let head = req.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// A WebSocket upgrade: GET with `Upgrade: websocket`.
pub fn is_ws_upgrade(req: &str) -> bool {
    req.starts_with("GET ")
        && headers(req)
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"))
}

/// The base handshake rebuilt for `target` (path and query), with
/// `origin`, a fresh key, and without cookies and Authorization when
/// `credentials` is false. Other headers are kept as they were.
pub fn handshake(req: &str, target: &str, origin: &str, credentials: bool) -> String {
    let skip = |n: &str| {
        let n = n.to_ascii_lowercase();
        matches!(
            n.as_str(),
            "origin" | "sec-websocket-key" | "content-length" | "transfer-encoding"
        ) || (!credentials && (n == "cookie" || n == "authorization"))
    };
    let mut out = format!("GET {target} HTTP/1.1\r\n");
    for (n, v) in headers(req) {
        if !skip(&n) {
            out.push_str(&format!("{n}: {v}\r\n"));
        }
    }
    let key = webprobe_support::util::b64_encode(&rand::random::<[u8; 16]>());
    out.push_str(&format!(
        "Origin: {origin}\r\nSec-WebSocket-Key: {key}\r\n\r\n"
    ));
    out
}

/// A query parameter whose value looks like a per-session secret (12 or
/// more characters, with letters and digits): a cross-site page cannot
/// know it, so a socket that needs it is not hijackable.
pub fn secret_params(target: &str) -> Vec<String> {
    let Some((_, q)) = target.split_once('?') else {
        return vec![];
    };
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(_, v)| {
            v.len() >= 12
                && v.bytes().any(|b| b.is_ascii_digit())
                && v.bytes().any(|b| b.is_ascii_alphabetic())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b))
        })
        .map(|(k, _)| k.to_string())
        .collect()
}

/// `target` without the parameter `name`.
fn without_param(target: &str, name: &str) -> String {
    let Some((path, q)) = target.split_once('?') else {
        return target.to_string();
    };
    let rest: Vec<&str> = q
        .split('&')
        .filter(|kv| kv.split('=').next() != Some(name))
        .collect();
    if rest.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", rest.join("&"))
    }
}

/// The outcome of one handshake: refused (with the server's status line),
/// or upgraded with the response head and the first text message.
enum Opened {
    Refused,
    Upgraded { head: Vec<u8>, greeting: Vec<u8> },
}

fn open(cx: &ScanCtx, raw: &str) -> Option<Opened> {
    if cx.stopped() {
        return None;
    }
    let (mut conn, head) = match crate::net::ws_client_connect(
        &cx.shared,
        &cx.host,
        cx.port,
        cx.entry.https,
        raw.as_bytes(),
    ) {
        Ok(v) => v,
        Err(e) if e.contains("not 101") => return Some(Opened::Refused),
        Err(_) => return None,
    };
    let _ = conn
        .socket()
        .map(|s| s.set_read_timeout(Some(Duration::from_millis(100))));
    let until = Instant::now() + GREETING_WAIT;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut greeting = Vec::new();
    'read: while Instant::now() < until && buf.len() < 1 << 16 {
        while let Some((opcode, _, payload, used)) = crate::net::parse_ws_frame(&buf) {
            buf.drain(..used);
            match opcode {
                0x1 | 0x2 => {
                    greeting = payload;
                    break 'read;
                }
                0x8 => break 'read,
                _ => {}
            }
        }
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    let _ = conn.write_all(&crate::net::ws_close_frame(1000, "", true));
    let _ = conn.flush();
    Some(Opened::Upgraded { head, greeting })
}

/// Cross-site WebSocket hijacking: the socket opens for a foreign
/// `Origin` with the user's cookies, and without them it is refused or
/// greets differently (so what it serves depends on the session). A greeting
/// that is new each time even with the same cookies is compared only in what
/// stays the same.
pub struct CrossSiteWebSocketHijacking;

impl RequestCheck for CrossSiteWebSocketHijacking {
    fn id(&self) -> &'static str {
        "active.cswsh"
    }
    fn issue(&self) -> &'static str {
        CSWSH_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !is_ws_upgrade(&cx.req)
        {
            return;
        }
        let creds = headers(&cx.req)
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("cookie"));
        if !creds {
            return;
        }
        let target = cx
            .req
            .split("\r\n")
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .unwrap_or("/")
            .to_string();
        let origin = format!("https://{}.example", rnd_letters(10).to_ascii_lowercase());
        let attack = handshake(&cx.req, &target, &origin, true);
        let Some(Opened::Upgraded { head, greeting }) = open(cx, &attack) else {
            return;
        };
        // A ticket in the URL that the socket needs: not hijackable.
        for p in secret_params(&target) {
            let bare = handshake(&cx.req, &without_param(&target, &p), &origin, true);
            match open(cx, &bare) {
                Some(Opened::Upgraded { .. }) => {}
                _ => return,
            }
        }
        let text = |greeting: &[u8]| String::from_utf8_lossy(greeting).into_owned();
        let with_cookies = || {
            let raw = handshake(&cx.req, &target, &origin, true);
            match open(cx, &raw) {
                Some(Opened::Upgraded { greeting, .. }) => Some(text(&greeting)),
                _ => None,
            }
        };
        let first = text(&greeting);
        let Some(second) = with_cookies() else {
            return;
        };
        let anon = handshake(&cx.req, &target, &origin, false);
        let depends = match open(cx, &anon) {
            Some(Opened::Refused) => true,
            Some(Opened::Upgraded { greeting: g, .. }) => {
                let g = text(&g);
                noise::differs_beyond_noise(&[&first, &second], &g)
                    // Once more after it: a clock may have moved on.
                    && with_cookies().is_some_and(|third| {
                        noise::differs_beyond_noise(&[&first, &second, &third], &g)
                    })
            }
            None => false,
        };
        if !depends {
            return;
        }
        let mut resp = head.clone();
        resp.extend_from_slice(&greeting);
        let shown = String::from_utf8_lossy(&greeting[..greeting.len().min(300)]).to_string();
        let detail = format!(
            "The WebSocket handshake was accepted with the foreign origin <b>{}</b> and the request's cookies, and what the socket serves depends on those cookies (without them the handshake was refused or the first message differed). Any site the user visits can open this socket with the user's session and read its messages.{}",
            util::html_encode(&origin),
            if shown.is_empty() {
                String::new()
            } else {
                format!(
                    "<br><br>The first message received was:<br><pre>{}</pre>",
                    util::html_encode(&shown)
                )
            }
        );
        let mut issue = mk("high", self.issue(), &cx.entry, detail)
            .with_evidence(vec![ScanEvidence::new(attack.as_bytes(), Some(&resp))]);
        issue.confidence = "Firm".into();
        cx.report(vec![issue]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &str = "GET /ws/chat HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\nOrigin: https://app.test\r\nCookie: session=alice\r\n\r\n";

    #[test]
    fn upgrade_detection() {
        assert!(is_ws_upgrade(REQ));
        assert!(!is_ws_upgrade("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(!is_ws_upgrade(
            "POST / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"
        ));
    }

    #[test]
    fn handshake_rewrites_origin_and_credentials() {
        let h = handshake(REQ, "/ws/chat", "https://x.example", true);
        assert!(h.contains("Origin: https://x.example\r\n"));
        assert!(!h.contains("app.test"));
        assert!(h.contains("Cookie: session=alice"));
        assert!(!h.contains("Sec-WebSocket-Key: abc"));
        assert_eq!(h.matches("Sec-WebSocket-Key:").count(), 1);
        let a = handshake(REQ, "/ws/chat", "https://x.example", false);
        assert!(!a.contains("Cookie"));
        assert!(a.ends_with("\r\n\r\n"));
    }

    #[test]
    fn secret_tickets() {
        assert_eq!(
            secret_params("/ws/token?ticket=Tk7f3a9c2e1b8d4f6a0&room=lobby"),
            vec!["ticket".to_string()]
        );
        assert!(secret_params("/ws?room=lobby&page=2").is_empty());
        assert!(secret_params("/ws?name=abcdefghijklmnop").is_empty());
        assert_eq!(
            without_param("/ws/token?ticket=Tk7f3a9c2e1b8d4f6a0&room=lobby", "ticket"),
            "/ws/token?room=lobby"
        );
        assert_eq!(without_param("/ws?ticket=x", "ticket"), "/ws");
    }
}
