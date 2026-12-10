//! Request smuggling, TIMEOUT detection (51467 `Zg3d.Z_`, permutations
//! `Zpmx`, probe shapes `Zqv.Zo` / `Zuox` / `Zx5i`). HTTP/1 variants only:
//! the HTTP/2 one (H2_TE with `HTTP2_CRLF_BOOGALOO`) needs an HTTP/2 sender
//! that sends a header value carrying CRLF, which is not ported yet.
//!
//! An attack whose Content-Length and Transfer-Encoding disagree makes a
//! back-end that reads the other header wait for input that never comes;
//! its well-formed twin answers at once. Four attack/control pairs in
//! Burp's fixed order must all behave that way.

use std::time::Duration;

/// How the Transfer-Encoding header is obfuscated (`Zbbj`, mutation shapes
/// from the `Zsne` classes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Technique {
    NoModification,
    SinisterSpace,
    WickedWrap,
    LethalLf,
    GangsterGareth,
    KillerChunks,
    BourneIdentity,
}

impl Technique {
    pub const ALL: [Technique; 7] = [
        Technique::NoModification,
        Technique::SinisterSpace,
        Technique::WickedWrap,
        Technique::LethalLf,
        Technique::GangsterGareth,
        Technique::KillerChunks,
        Technique::BourneIdentity,
    ];
}

/// Which header the front-end and back-end are assumed to honour (`Zwro`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    ClTe,
    TeCl,
}

/// The fixed request order: attack, control, attack, control, control,
/// attack, control, attack.
pub const SEQUENCE: [bool; 8] = [true, false, true, false, false, true, false, true];

/// The attack's read timeout (`Zcsr.Zr`).
pub const ATTACK_TIMEOUT: Duration = Duration::from_secs(9);

fn rnd(n: usize) -> String {
    crate::scan::active_checks::rnd_lower(n)
}

/// The Transfer-Encoding header lines for one technique, and whether they go
/// second among the headers (`WICKED_WRAP`) rather than last.
fn te_lines(t: Technique) -> (String, bool) {
    match t {
        Technique::NoModification => ("Transfer-Encoding: chunked".into(), false),
        Technique::SinisterSpace => ("Transfer-Encoding : chunked".into(), false),
        Technique::WickedWrap => (" Transfer-Encoding: chunked".into(), true),
        Technique::LethalLf => (
            format!("X-{}: x\nTransfer-Encoding: chunked", rnd(5)),
            false,
        ),
        Technique::GangsterGareth => ("Transfer-Encoding\r\n : chunked".into(), false),
        Technique::KillerChunks => (
            format!(
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: {}",
                rnd(8)
            ),
            false,
        ),
        Technique::BourneIdentity => ("Transfer-Encoding: chunked, identity".into(), false),
    }
}

/// The control (`Zqv.Zo`): the request as a POST with a random query
/// parameter, `Connection: keep-alive`, the technique's Transfer-Encoding
/// header, and the body as one chunk plus the terminal chunk, Content-Length
/// covering all of it. A request with no body sends a random `name=x` pair
/// as the chunk.
pub fn control(req: &str, t: Technique) -> String {
    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((req, ""));
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.splitn(3, ' ');
    let (_method, target, version) = (
        parts.next().unwrap_or("GET"),
        parts.next().unwrap_or("/"),
        parts.next().unwrap_or("HTTP/1.1"),
    );
    let sep = if target.contains('?') { '&' } else { '?' };
    let target = format!("{target}{sep}{}=1", rnd(4));
    let mut headers: Vec<String> = lines
        .filter(|l| {
            let name = l
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            !matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            )
        })
        .map(str::to_string)
        .collect();
    if !headers
        .iter()
        .any(|h| h.to_ascii_lowercase().starts_with("content-type:"))
    {
        headers.push("Content-Type: application/x-www-form-urlencoded".into());
    }
    headers.push("Connection: keep-alive".into());
    let data = if body.is_empty() {
        format!("{}=x&{}=x", rnd(5), rnd(5))
    } else {
        body.to_string()
    };
    let chunked = format!("{:x}\r\n{data}\r\n0\r\n\r\n", data.len());
    let (te, second) = te_lines(t);
    if second && !headers.is_empty() {
        headers.insert(1, te);
    } else {
        headers.push(te);
    }
    headers.push(format!("Content-Length: {}", chunked.len()));
    format!(
        "POST {target} {version}\r\n{}\r\n\r\n{chunked}",
        headers.join("\r\n")
    )
}

/// The attack (`Zx5i`): CL.TE replaces the terminal chunk with an
/// unfinished one; TE.CL adds one byte after the terminal chunk, which a
/// Transfer-Encoding front-end drops while Content-Length counts it.
pub fn attack(control: &str, v: Variant) -> String {
    let (head, body) = control.split_once("\r\n\r\n").unwrap_or((control, ""));
    let body = match v {
        Variant::ClTe => match body.strip_suffix("0\r\n\r\n") {
            Some(rest) => format!("{rest}1\r\nZ\r\nQ\r\n\r\n"),
            None => body.to_string(),
        },
        Variant::TeCl => format!("{body}X"),
    };
    let head: Vec<String> = head
        .split("\r\n")
        .map(|l| {
            if l.to_ascii_lowercase().starts_with("content-length:") {
                format!("Content-Length: {}", body.len())
            } else {
                l.to_string()
            }
        })
        .collect();
    format!("{}\r\n\r\n{body}", head.join("\r\n"))
}

/// Sends one probe on a fresh HTTP/1 connection. `None` means the scan
/// was stopped. The response is empty when none came back.
pub trait RawSend {
    type Evidence;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, Self::Evidence)>;
}

/// A confirmed TIMEOUT detection.
pub struct SmuggleHit<E> {
    pub technique: Technique,
    pub variant: Variant,
    pub control: E,
    pub attack: E,
}

/// The outcome of the whole check.
pub enum SmuggleOutcome<E> {
    Hit(SmuggleHit<E>),
    /// No permutation hung.
    Miss,
    /// A control got no answer: the host is unreliable, so Burp stops.
    Unreliable,
    Stopped,
}

/// `Zg3d.Z_` over every HTTP/1 permutation in turn.
pub fn run_smuggling_timeout<S: RawSend>(
    s: &mut S,
    req: &str,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    for t in Technique::ALL {
        for v in [Variant::ClTe, Variant::TeCl] {
            let c = control(req, t);
            let a = attack(&c, v);
            let mut last_control = None;
            let mut first_attack = None;
            let mut passed = true;
            for is_attack in SEQUENCE {
                let sent = if is_attack {
                    s.send(&a, Some(attack_timeout))
                } else {
                    s.send(&c, None)
                };
                let Some((resp, ev)) = sent else {
                    return SmuggleOutcome::Stopped;
                };
                if is_attack {
                    if !resp.is_empty() {
                        passed = false;
                        break;
                    }
                    first_attack.get_or_insert(ev);
                } else {
                    if resp.is_empty() {
                        return SmuggleOutcome::Unreliable;
                    }
                    last_control.get_or_insert(ev);
                }
            }
            if passed && let (Some(control), Some(attack)) = (last_control, first_attack) {
                return SmuggleOutcome::Hit(SmuggleHit {
                    technique: t,
                    variant: v,
                    control,
                    attack,
                });
            }
        }
    }
    SmuggleOutcome::Miss
}

#[cfg(test)]
#[path = "smuggling_tests.rs"]
mod tests;
