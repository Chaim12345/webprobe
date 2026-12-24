//! Request smuggling, TIMEOUT detection (51467 `Zg3d.Z_`, permutations
//! `Zpmx`, probe shapes `Zqv.Zo` / `Zuox` / `Zx5i`). The HTTP/1 variants
//! (CL.TE, TE.CL) go as text on fresh HTTP/1 connections; the HTTP/2 one
//! (H2_TE, with NO_MODIFICATION and `HTTP2_CRLF_BOOGALOO`) goes as an
//! [`H2Request`] whose headers are sent verbatim (#1300), to a host that
//! negotiates HTTP/2. Burp's table lists the two H2_TE permutations after
//! the HTTP/1 ones; the order inside its filtered list was not read, so
//! running them last is inferred.
//!
//! An attack whose Content-Length and Transfer-Encoding disagree makes a
//! back-end that reads the other header wait for input that never comes;
//! its well-formed twin answers at once. Four attack/control pairs in
//! Burp's fixed order must all behave that way.
//!
//! H2.CL (NX-13, WebProbe's own) uses the same sequence: see
//! [`h2_cl_requests`].
//!
//! **Other users of the target.** An attack makes the back-end it is meant
//! for wait for bytes that are never sent; it carries no second request, and
//! it goes on a connection of its own that is closed after it. Two effects on
//! others remain:
//! - The wait holds one back-end connection until a timeout, and a front-end
//!   that pipelines onto it would lose the missing bytes of the next request.
//! - The TE.CL attack has one byte (`X`) after the last chunk. Sent to a
//!   CL.TE pair, that byte stays on the back-end connection and spoils the
//!   next request there. So CL.TE is always tried first with the same header,
//!   and a hit ends the check: keep that order. A CL.TE pair that the first
//!   attempt misses is still exposed to it. H2.CL has no such byte.

use std::time::Duration;
use webprobe_h2::h2::H2Request;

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
    /// H2_TE only: a random header whose value is CRLF then the
    /// Transfer-Encoding header, which a downgrading front-end may write out
    /// as a header line of its own.
    Http2CrlfBoogaloo,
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
    /// HTTP/2 front-end, Transfer-Encoding back-end.
    H2Te,
    /// HTTP/2 front-end that passes the client's Content-Length on, back-end
    /// that reads it.
    H2Cl,
}

/// The H2_TE techniques, in Burp's table order.
pub const H2_TECHNIQUES: [Technique; 2] = [Technique::NoModification, Technique::Http2CrlfBoogaloo];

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
        // Only meaningful over HTTP/2 (see `h2_request`); as text it is the
        // plain header.
        Technique::Http2CrlfBoogaloo => ("Transfer-Encoding: chunked".into(), false),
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
///
/// CL.TE's Content-Length stops after the unfinished chunk's data (`Z`):
/// a front-end that frames by Content-Length forwards the body up to there,
/// and a chunked back-end waits for the rest of the chunk. A front-end that
/// honours Transfer-Encoding reads on to `Q`, which is no chunk size, and
/// refuses at once, so only the disagreeing pair hangs. With Content-Length
/// covering `Q` too, a CL front-end forwarded it and the back-end refused
/// it as well: the classic CL.TE pair never hung.
pub fn attack(control: &str, v: Variant) -> String {
    let (head, body) = control.split_once("\r\n\r\n").unwrap_or((control, ""));
    let mut framed = None;
    let body = match v {
        Variant::ClTe => match body.strip_suffix("0\r\n\r\n") {
            Some(rest) => {
                framed = Some(rest.len() + "1\r\nZ".len());
                format!("{rest}1\r\nZ\r\nQ\r\n\r\n")
            }
            None => body.to_string(),
        },
        Variant::TeCl => format!("{body}X"),
        Variant::H2Te => match body.strip_suffix("0\r\n\r\n") {
            Some(rest) => format!("{rest}1\r\nZ\r\nF\r\n\r\n"),
            None => body.to_string(),
        },
        // Not a change to a chunked body: `h2_cl_requests` builds it.
        Variant::H2Cl => body.to_string(),
    };
    let head: Vec<String> = head
        .split("\r\n")
        .map(|l| {
            if l.to_ascii_lowercase().starts_with("content-length:") {
                format!("Content-Length: {}", framed.unwrap_or(body.len()))
            } else {
                l.to_string()
            }
        })
        .collect();
    format!("{}\r\n\r\n{body}", head.join("\r\n"))
}

/// The HTTP/2 form of a control or attack built for `t` (H2_TE): its
/// headers except Host, Content-Length and Connection, sent verbatim, the
/// chunked body as it is. `HTTP2_CRLF_BOOGALOO` moves the Transfer-Encoding
/// header into the value of a random header, after a CRLF.
pub fn h2_request(text: &str, t: Technique) -> Option<H2Request> {
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.splitn(3, ' ');
    let (method, path) = (first.next()?, first.next()?);
    let mut authority = String::new();
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let (name, value) = (name.trim(), value.trim());
        match name.to_ascii_lowercase().as_str() {
            "host" => authority = value.to_string(),
            "content-length" | "connection" => {}
            "transfer-encoding" if t == Technique::Http2CrlfBoogaloo => headers.push((
                format!("x-{}", rnd(5)),
                format!("x\r\nTransfer-Encoding: {value}").into_bytes(),
            )),
            _ => headers.push((name.to_string(), value.as_bytes().to_vec())),
        }
    }
    Some(H2Request {
        method: method.to_string(),
        scheme: "https".into(),
        authority,
        path: path.to_string(),
        headers,
        body: body.as_bytes().to_vec(),
        connection: None,
        verbatim: true,
        declared_length: None,
    })
}

/// The three requests of an H2.CL probe. Their DATA is the same but for one
/// last byte.
pub struct H2ClRequests {
    /// Declares `n` bytes and sends `n`.
    pub control: H2Request,
    /// Declares `n` bytes and sends `n - 1`: the control without its last
    /// byte, its headers unchanged.
    pub attack: H2Request,
    /// Declares `n - 1` bytes and sends `n - 1`: the attack with a true
    /// length.
    pub truthful: H2Request,
}

/// H2.CL: HTTP/2 frames a body itself, so `content-length` is redundant
/// there and a front-end must refuse one that disagrees (RFC 9113 8.1.1). One
/// that writes it into the HTTP/1.1 request it passes on makes the back-end
/// wait for the byte the attack declares and does not send.
///
/// The classic H2.CL attack declares *less* than it sends, which leaves the
/// surplus on the back-end connection as the start of the next request there,
/// whoever sends it. This probe must never do that to a client's users, and
/// here is where it is guaranteed: `request` below is the only place an H2.CL
/// request is made, and it takes the body as the first `sent` of `declared`
/// or more bytes, so no byte is ever sent past the declared length.
pub fn h2_cl_requests(req: &str) -> Option<H2ClRequests> {
    // The POST form, the random query parameter and the content type are the
    // other variants' control; its chunked framing is not wanted.
    let base = h2_request(
        &control(req, Technique::NoModification),
        Technique::NoModification,
    )?;
    let headers: Vec<(String, Vec<u8>)> = base
        .headers
        .into_iter()
        // Nothing but the length may be wrong with the request.
        .filter(|(k, _)| !webprobe_h2::h2::is_connection_header(&k.to_ascii_lowercase()))
        .collect();
    let body = match req.split_once("\r\n\r\n") {
        Some((_, body)) if !body.is_empty() => body.to_string(),
        _ => format!("{}=x&{}=x", rnd(5), rnd(5)),
    }
    .into_bytes();
    let request = |sent: usize, declared: usize| H2Request {
        method: base.method.clone(),
        scheme: base.scheme.clone(),
        authority: base.authority.clone(),
        path: base.path.clone(),
        headers: headers.clone(),
        body: body[..sent.min(declared)].to_vec(),
        connection: None,
        verbatim: true,
        declared_length: Some(declared),
    };
    let n = body.len();
    Some(H2ClRequests {
        control: request(n, n),
        attack: request(n - 1, n),
        truthful: request(n - 1, n - 1),
    })
}

/// An HTTP/2 probe as evidence text, a CR or LF inside a header value shown
/// escaped so it does not read as a header line of its own.
pub fn h2_text(req: &H2Request) -> String {
    let mut out = format!(
        "{} {} HTTP/2\r\nHost: {}\r\n",
        req.method, req.path, req.authority
    );
    for (k, v) in &req.headers {
        let v = String::from_utf8_lossy(v);
        let v = v.replace('\r', "\\r").replace('\n', "\\n");
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    let length = req.declared_length.unwrap_or(req.body.len());
    out.push_str(&format!("Content-Length: {length}\r\n\r\n"));
    out.push_str(&String::from_utf8_lossy(&req.body));
    out
}

/// Sends one HTTP/2 probe on a fresh connection.
pub trait H2Send {
    type Evidence;
    fn send_h2(&mut self, req: &H2Request, timeout: Option<Duration>) -> H2Sent<Self::Evidence>;
}

/// What an HTTP/2 send gave.
pub enum H2Sent<E> {
    /// The response (empty when none came in the whole wait) and its
    /// evidence.
    Answered(Vec<u8>, E),
    /// The server ended the stream or the connection without a response
    /// before the wait was over: it refused the request, it did not hang.
    Refused(E),
    /// The host does not speak HTTP/2: no HTTP/2 permutation applies.
    NotH2,
    Stopped,
}

/// Sends one probe on a fresh HTTP/1 connection. `None` means the scan
/// was stopped. The response is empty when none came back.
pub trait RawSend {
    type Evidence;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, Self::Evidence)>;
    /// Whether the server ended the last probe's connection without a
    /// response before the wait was over: it refused the request, it did
    /// not hang. A sender that cannot tell says no.
    fn refused(&self) -> bool {
        false
    }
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
    /// The host does not speak HTTP/2, so an HTTP/2 permutation was not sent.
    NotH2,
    Stopped,
}

/// How one probe ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Answered,
    /// Nothing came in the whole wait.
    Silent,
    /// The server ended the exchange without a response.
    Refused,
}

impl Reply {
    fn of(response: &[u8]) -> Self {
        if response.is_empty() {
            Reply::Silent
        } else {
            Reply::Answered
        }
    }
}

/// One permutation's outcome.
enum Confirm<E> {
    Hit(E, E),
    /// An attack was answered: try the next permutation.
    Failed,
    Unreliable,
    Stopped,
}

impl<E> Confirm<E> {
    fn outcome(self, technique: Technique, variant: Variant) -> SmuggleOutcome<E> {
        match self {
            Confirm::Hit(control, attack) => SmuggleOutcome::Hit(SmuggleHit {
                technique,
                variant,
                control,
                attack,
            }),
            Confirm::Failed => SmuggleOutcome::Miss,
            Confirm::Unreliable => SmuggleOutcome::Unreliable,
            Confirm::Stopped => SmuggleOutcome::Stopped,
        }
    }
}

/// `Zg3d.Z_` for one permutation: the eight requests in [`SEQUENCE`];
/// `send(true)` sends the attack, `send(false)` the control. Every attack
/// must go unanswered for its whole wait and every control be answered.
fn confirm<E>(mut send: impl FnMut(bool) -> Option<(Reply, E)>) -> Confirm<E> {
    let mut last_control = None;
    let mut first_attack = None;
    for is_attack in SEQUENCE {
        let Some((reply, ev)) = send(is_attack) else {
            return Confirm::Stopped;
        };
        if is_attack {
            if reply != Reply::Silent {
                return Confirm::Failed;
            }
            first_attack.get_or_insert(ev);
        } else {
            if reply != Reply::Answered {
                return Confirm::Unreliable;
            }
            last_control.get_or_insert(ev);
        }
    }
    match (last_control, first_attack) {
        (Some(c), Some(a)) => Confirm::Hit(c, a),
        _ => Confirm::Failed,
    }
}

/// `Zg3d.Z_` for one HTTP/1 permutation.
pub fn run_h1_permutation<S: RawSend>(
    s: &mut S,
    req: &str,
    technique: Technique,
    variant: Variant,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    let c = control(req, technique);
    let a = attack(&c, variant);
    confirm(|is_attack| {
        let sent = if is_attack {
            s.send(&a, Some(attack_timeout))
        } else {
            s.send(&c, None)
        };
        sent.map(|(resp, ev)| {
            let reply = match Reply::of(&resp) {
                Reply::Silent if s.refused() => Reply::Refused,
                reply => reply,
            };
            (reply, ev)
        })
    })
    .outcome(technique, variant)
}

/// `Zg3d.Z_` over every HTTP/1 permutation in turn.
pub fn run_smuggling_timeout<S: RawSend>(
    s: &mut S,
    req: &str,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    for t in Technique::ALL {
        for v in [Variant::ClTe, Variant::TeCl] {
            match run_h1_permutation(s, req, t, v, attack_timeout) {
                SmuggleOutcome::Miss => {}
                other => return other,
            }
        }
    }
    SmuggleOutcome::Miss
}

/// The sequence for one HTTP/2 control and attack.
fn confirm_h2<S: H2Send>(
    s: &mut S,
    control: &H2Request,
    attack: &H2Request,
    technique: Technique,
    variant: Variant,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    let mut not_h2 = false;
    let outcome = confirm(|is_attack| {
        let sent = if is_attack {
            s.send_h2(attack, Some(attack_timeout))
        } else {
            s.send_h2(control, None)
        };
        match sent {
            H2Sent::Answered(resp, ev) => Some((Reply::of(&resp), ev)),
            H2Sent::Refused(ev) => Some((Reply::Refused, ev)),
            H2Sent::NotH2 => {
                not_h2 = true;
                None
            }
            H2Sent::Stopped => None,
        }
    });
    if not_h2 {
        return SmuggleOutcome::NotH2;
    }
    outcome.outcome(technique, variant)
}

/// `Zg3d.Z_` for one H2_TE permutation.
pub fn run_h2_te_permutation<S: H2Send>(
    s: &mut S,
    req: &str,
    technique: Technique,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    let c = control(req, Technique::NoModification);
    let a = attack(&c, Variant::H2Te);
    let (Some(c), Some(a)) = (h2_request(&c, technique), h2_request(&a, technique)) else {
        return SmuggleOutcome::Miss;
    };
    confirm_h2(s, &c, &a, technique, Variant::H2Te, attack_timeout)
}

/// `Zg3d.Z_` over the H2_TE permutations, for a host that speaks HTTP/2
/// (a host that does not is a miss, as Burp filters these permutations
/// out for it).
pub fn run_h2_smuggling_timeout<S: H2Send>(
    s: &mut S,
    req: &str,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    for t in H2_TECHNIQUES {
        match run_h2_te_permutation(s, req, t, attack_timeout) {
            SmuggleOutcome::Miss => {}
            SmuggleOutcome::NotH2 => return SmuggleOutcome::Miss,
            other => return other,
        }
    }
    SmuggleOutcome::Miss
}

/// H2.CL: the timeout sequence with a content-length one byte too long, then,
/// only when that held four times out of four, the differential request: the
/// attack's own bytes with their true length. That one must be answered, or
/// the short body and not the declared length is what the server hangs on.
pub fn run_h2_cl<S: H2Send>(
    s: &mut S,
    req: &str,
    attack_timeout: Duration,
) -> SmuggleOutcome<S::Evidence> {
    let Some(r) = h2_cl_requests(req) else {
        return SmuggleOutcome::Miss;
    };
    let hit = match confirm_h2(
        s,
        &r.control,
        &r.attack,
        Technique::NoModification,
        Variant::H2Cl,
        attack_timeout,
    ) {
        SmuggleOutcome::Hit(hit) => hit,
        other => return other,
    };
    match s.send_h2(&r.truthful, None) {
        H2Sent::Answered(resp, _) if !resp.is_empty() => SmuggleOutcome::Hit(hit),
        H2Sent::Answered(..) | H2Sent::Refused(_) => SmuggleOutcome::Miss,
        H2Sent::NotH2 => SmuggleOutcome::NotH2,
        H2Sent::Stopped => SmuggleOutcome::Stopped,
    }
}

#[cfg(test)]
#[path = "smuggling_tests.rs"]
mod tests;
