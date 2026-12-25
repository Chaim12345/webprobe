// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

pub fn head_end(bytes: &[u8]) -> Option<usize> {
    util::find_head_end(bytes)
}

/// The length a request head declares, the first one when it does so more than
/// once ("5, 5", or two headers). The guard of the proxy has refused lengths
/// that differ by then; the tools' own traffic is taken as it is.
pub fn content_length(head: &[u8]) -> Option<usize> {
    let head = String::from_utf8_lossy(head);
    let value = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then_some(value)
    })?;
    value.split(',').next()?.trim().parse().ok()
}

pub fn read_request<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut pending = Vec::new();
    read_request_pending(stream, &mut pending)
}

/// One request read from `stream`, starting with bytes already read ahead
/// into `pending`. The request is consumed exactly: head plus its framed
/// body. Bytes past it stay in `pending` for the next call, so a client that
/// pipelines several requests into one write gets one exchange per request
/// and no bytes ride into a request they do not belong to.
pub fn read_request_pending<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    Ok(match read_request_outcome(stream, pending, false)? {
        ReadOutcome::Message(m)
        | ReadOutcome::Incomplete(m)
        | ReadOutcome::Malformed(m)
        | ReadOutcome::Ambiguous(_, m) => m,
        ReadOutcome::TooLarge(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        ReadOutcome::Eof => Vec::new(),
    })
}

/// What [`read_request_outcome`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    /// One complete framed request.
    Message(Vec<u8>),
    /// The client closed with nothing buffered.
    Eof,
    /// The client closed inside a message: the bytes received so far.
    Incomplete(Vec<u8>),
    /// The chunked body is malformed: the bytes received so far.
    Malformed(Vec<u8>),
    /// The body is over the limit: the bytes received so far, the rest is
    /// still to be read.
    TooLarge(Vec<u8>),
    /// The head is ambiguously framed (guarded reads only): everything
    /// received so far, untouched, and why. Never forwarded.
    Ambiguous(
        webprobe_primitives::strict_request::RequestFramingError,
        Vec<u8>,
    ),
}

/// [`read_request_pending`] with a typed outcome. Only `Message` is a
/// request to forward; the others carry the captured bytes for history.
/// With `guard`, a head that `strict_request::inbound_ambiguity` refuses is
/// returned as `Ambiguous` as soon as it is complete, before any body is
/// waited for or framed.
///
/// The head must arrive within the project's read timeout, counted from
/// its first byte: the socket timeout applies to each read, so a client
/// that trickles header bytes would otherwise hold its connection slot
/// for ever (benchmark in `docs/decisions/TOKIO-MIGRATION-ESTIMATE-2026-12-18.md`).
pub fn read_request_outcome<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    guard: bool,
) -> std::io::Result<ReadOutcome> {
    let deadline = webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms());
    read_request_outcome_within(stream, pending, guard, deadline)
}

/// The next request of a proxy client, guarded as [`read_request_outcome`]
/// guards. A client that sent `Expect: 100-continue` holds its body back
/// until it is told to go on, and the server hears of the request only once
/// it is whole, so the proxy says it itself. The server's own interim
/// `100 Continue` comes too late to be the answer, and is not passed on
/// (`ProxySink::told`). At most `limit` bytes of a body are held; past it
/// the client is told nothing yet.
pub fn read_client_request<S: Read + Write>(
    stream: &mut S,
    pending: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<ReadOutcome> {
    let deadline = webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms());
    read_request_with(stream, pending, true, (deadline, limit), tell_to_go_on)
}

/// Say `100 Continue` to a client that waits for it.
pub(super) fn tell_to_go_on<S: Write>(client: &mut S) -> std::io::Result<()> {
    client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    client.flush()
}

/// [`read_request_outcome`] with the head deadline given: `None` waits as
/// long as each read is answered.
pub fn read_request_outcome_within<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    guard: bool,
    head_deadline: Option<std::time::Duration>,
) -> std::io::Result<ReadOutcome> {
    let limits = (head_deadline, webprobe_codec::codec::MAX_BODY);
    read_request_with(stream, pending, guard, limits, |_| Ok(()))
}

/// Whether the client waits for a 100 before it sends its body (RFC 9110
/// 10.1.1; an HTTP/1.0 client's `Expect` is ignored). `head` is in lower
/// case, and says HTTP/2 for a stream of an HTTP/2 client.
pub(super) fn expects_continue(head: &str) -> bool {
    let mut lines = head.lines();
    lines
        .next()
        .map(str::trim_end)
        .is_some_and(|line| line.ends_with("http/1.1") || line.ends_with("http/2"))
        && lines
            .filter_map(|line| line.strip_prefix("expect:"))
            .any(|value| value.trim() == "100-continue")
}

/// The reader behind the ones above. `go_on` tells a client that waits for
/// it to send its body. At most `limit` bytes of a body are held.
fn read_request_with<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    guard: bool,
    (head_deadline, limit): (Option<std::time::Duration>, usize),
    go_on: impl FnOnce(&mut R) -> std::io::Result<()>,
) -> std::io::Result<ReadOutcome> {
    let mut buf: Vec<u8> = std::mem::take(pending);
    let mut head_started = (!buf.is_empty()).then(std::time::Instant::now);
    let mut chunk = [0u8; 8192];
    let head_len;
    let mut from = 0usize;
    loop {
        // Pending bytes can already hold a complete head; after a read only
        // the new bytes (plus the 3 before them, in case a terminator
        // straddles two reads) can hold a head end: rescanning the whole
        // buffer on every read made a header flood quadratic.
        let found = if guard {
            webprobe_primitives::strict_request::earliest_head_end(&buf[from..])
        } else {
            head_end(&buf[from..])
        };
        if let Some(h) = found {
            head_len = Some(from + h);
            break;
        }
        if buf.len() > 4 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        if let (Some(start), Some(limit)) = (head_started, head_deadline)
            && start.elapsed() > limit
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request head not complete within the read timeout",
            ));
        }
        from = buf.len().saturating_sub(3);
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            head_len = None;
            break;
        }
        head_started.get_or_insert_with(std::time::Instant::now);
        buf.extend_from_slice(&chunk[..n]);
    }
    let head_len = match head_len {
        Some(h) => h,
        // EOF before a complete head.
        None => {
            return Ok(if buf.is_empty() {
                ReadOutcome::Eof
            } else {
                ReadOutcome::Incomplete(buf)
            });
        }
    };
    if guard
        && let Some(why) = webprobe_primitives::strict_request::inbound_ambiguity(&buf[..head_len])
    {
        return Ok(ReadOutcome::Ambiguous(why, buf));
    }
    // Transfer-Encoding wins over Content-Length (RFC 9112 §6.3). A chunked
    // upload is read to its last chunk; it used to be forwarded with only the
    // bytes of the first read.
    let head = String::from_utf8_lossy(&buf[..head_len]).to_ascii_lowercase();
    let chunked = head
        .lines()
        .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
    // A client that already sent some of its body is not waiting.
    let has_body =
        chunked || content_length(&buf[..head_len]).is_some_and(|len| (1..=limit).contains(&len));
    if has_body && buf.len() == head_len && expects_continue(&head) {
        go_on(stream)?;
    }
    let req_end;
    if chunked {
        let mut cur = webprobe_codec::codec::ChunkCursor::default();
        loop {
            match webprobe_codec::codec::scan_chunked(&buf[head_len..], &mut cur, |_| {}) {
                webprobe_codec::codec::Chunked::Complete(end) => {
                    req_end = head_len + end;
                    break;
                }
                // Undelimitable framing: forward everything read, as before.
                webprobe_codec::codec::Chunked::Malformed => {
                    return Ok(ReadOutcome::Malformed(buf));
                }
                webprobe_codec::codec::Chunked::Partial => {
                    if buf.len() - head_len > limit {
                        return Ok(ReadOutcome::TooLarge(buf));
                    }
                    let n = stream.read(&mut chunk)?;
                    if n == 0 {
                        return Ok(ReadOutcome::Incomplete(buf));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    } else if let Some(len) = content_length(&buf[..head_len]) {
        if len > limit {
            return Ok(ReadOutcome::TooLarge(buf));
        }
        while buf.len() < head_len + len {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                return Ok(ReadOutcome::Incomplete(buf));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        req_end = head_len + len;
    } else {
        req_end = head_len;
    }
    let rest = buf.split_off(req_end);
    *pending = rest;
    Ok(ReadOutcome::Message(buf))
}

pub fn read_response_head<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1024);
    // Stop at the header boundary: reading ahead would steal the first WebSocket frame.
    let mut chunk = [0u8; 1];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        // Only the new bytes (plus the 3 before them, in case a terminator
        // straddles two reads) can hold a head end: rescanning the whole
        // buffer on every read made a large response head quadratic.
        let from = out.len().saturating_sub(3);
        out.extend_from_slice(&chunk[..n]);
        let tail = &out[from..];
        if tail.windows(4).any(|w| w == b"\r\n\r\n") || tail.windows(2).any(|w| w == b"\n\n") {
            break;
        }
        if out.len() > 64 * 1024 {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod expect_tests {
    use super::*;

    /// A client: what it sends, one piece per read, and what it is told.
    struct Client(std::collections::VecDeque<Vec<u8>>, Vec<u8>);
    impl Read for Client {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let piece = self.0.pop_front().unwrap_or_default();
            out[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }
    impl Write for Client {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.1.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Only an HTTP/1.1 client that asked, and still holds its body back, is
    /// told to go on; the request that comes out is the one it sent.
    #[test]
    fn a_client_is_told_to_go_on_only_while_it_waits() {
        let head = |version: &str, more: &str| {
            format!("POST / HTTP/{version}\r\nHost: h\r\nContent-Length: 2\r\n{more}\r\n")
        };
        let expect = "Expect: 100-Continue\r\n";
        let cases = [
            (vec![head("1.1", expect), "ok".into()], true),
            (vec![head("1.1", expect) + "ok"], false),
            (vec![head("1.1", expect) + "o", "k".into()], false),
            (vec![head("1.0", expect), "ok".into()], false),
            (vec![head("1.1", ""), "ok".into()], false),
        ];
        for (pieces, told) in cases {
            let sent = pieces.concat();
            let mut client = Client(
                pieces.into_iter().map(String::into_bytes).collect(),
                Vec::new(),
            );
            let read = read_client_request(&mut client, &mut Vec::new(), 64).unwrap();
            assert_eq!(read, ReadOutcome::Message(sent.clone().into_bytes()));
            let want: &[u8] = if told {
                b"HTTP/1.1 100 Continue\r\n\r\n"
            } else {
                b""
            };
            assert_eq!(client.1, want, "{sent}");
        }
    }
}

#[cfg(test)]
mod head_deadline_tests {
    use super::*;
    use std::time::Duration;

    /// Hands out one header byte per read, after a pause.
    struct Trickle(std::collections::VecDeque<u8>, Duration);
    impl Read for Trickle {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.1);
            match self.0.pop_front() {
                Some(b) if !out.is_empty() => {
                    out[0] = b;
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    fn trickle(pause_ms: u64) -> Trickle {
        let head = b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n";
        Trickle(
            head.iter().copied().collect(),
            Duration::from_millis(pause_ms),
        )
    }

    #[test]
    fn a_trickled_request_head_is_cut_off_at_the_deadline() {
        let mut pending = Vec::new();
        let r = read_request_outcome_within(
            &mut trickle(5),
            &mut pending,
            true,
            Some(Duration::from_millis(60)),
        );
        assert_eq!(
            r.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::TimedOut)
        );
    }

    #[test]
    fn a_head_that_arrives_in_time_is_read() {
        let mut pending = Vec::new();
        let r = read_request_outcome_within(
            &mut trickle(0),
            &mut pending,
            true,
            Some(Duration::from_secs(30)),
        );
        assert!(matches!(r, Ok(ReadOutcome::Message(_))), "{r:?}");
    }
}
