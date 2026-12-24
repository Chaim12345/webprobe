// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

pub fn head_end(bytes: &[u8]) -> Option<usize> {
    util::find_head_end(bytes)
}

pub fn content_length(head: &[u8]) -> Option<usize> {
    let s = String::from_utf8_lossy(head);
    for line in s.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-length:")
            && let Some(v) = line.split(':').nth(1)
        {
            return v.trim().parse::<usize>().ok();
        }
    }
    None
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
        ReadOutcome::TooLarge(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        ReadOutcome::Message(m)
        | ReadOutcome::Incomplete(m)
        | ReadOutcome::Malformed(m)
        | ReadOutcome::Ambiguous(_, m) => m,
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
    /// The head is ambiguously framed (guarded reads only): everything
    /// received so far, untouched, and why. Never forwarded.
    Ambiguous(
        webprobe_primitives::strict_request::RequestFramingError,
        Vec<u8>,
    ),
    /// The body is over the limit: the head and what of the body was read.
    /// The rest is still to be read from the client.
    TooLarge(Vec<u8>),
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
/// guards, with at most `limit` bytes of its body held.
pub fn read_client_request<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<ReadOutcome> {
    let deadline = webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms());
    read_request_limited(stream, pending, true, deadline, limit)
}

/// [`read_request_outcome`] with the head deadline given: `None` waits as
/// long as each read is answered.
pub fn read_request_outcome_within<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    guard: bool,
    head_deadline: Option<std::time::Duration>,
) -> std::io::Result<ReadOutcome> {
    let limit = webprobe_codec::codec::MAX_BODY;
    read_request_limited(stream, pending, guard, head_deadline, limit)
}

/// The reader behind the ones above.
fn read_request_limited<R: Read>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    guard: bool,
    head_deadline: Option<std::time::Duration>,
    limit: usize,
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
