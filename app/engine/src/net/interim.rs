//! Interim (1xx) response heads: Burp's "Understand 100 Continue responses"
//! and "Remove 100 Continue headers" (`http.status_100_responses`).
//!
//! The response readers hand back what came over the wire: the interim heads
//! in front of the final response, or none when they are to be removed. A
//! send's result then holds the two apart ([`Upstream::interim`]), so the
//! tools work on the final response, and they are joined again where an
//! exchange is stored or passed on to the client. 101 Switching Protocols is
//! final and never one of them.

use super::*;

/// Whether interim heads stay with the response ("Remove 100 Continue
/// headers" is off).
pub fn keeps_interim(shared: &Shared) -> bool {
    !shared.conn.remove_100_continue.load(Ordering::SeqCst)
}

/// The interim heads and the response as one message.
pub fn join_interim(mut interim: Vec<u8>, resp: Vec<u8>) -> Vec<u8> {
    if interim.is_empty() {
        return resp;
    }
    interim.extend_from_slice(&resp);
    interim
}

/// A response read off the wire as (interim heads, response). While "Understand
/// 100 Continue responses" is off, the first head is the response's own and
/// nothing is split.
fn split(mut resp: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    match util::final_head_offset(&resp) {
        0 => (Vec::new(), resp),
        at => {
            let last = resp.split_off(at);
            (resp, last)
        }
    }
}

/// [`webprobe_codec::codec::read_message`] for the senders with a read loop
/// of their own: the response with its interim heads in front, unless they
/// are to be removed. [`Upstream::from_wire`] takes it apart.
pub fn read_kept<R: Read + ResponseRead>(
    shared: &Shared,
    stream: &mut R,
    buffer: &mut Vec<u8>,
    method: &str,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut interim = Vec::new();
    let keep = keeps_interim(shared).then_some(&mut interim);
    let (resp, reusable) =
        webprobe_codec::codec::read_message_keeping(stream, buffer, method, None, keep)?;
    Ok((join_interim(interim, resp), reusable))
}

impl Upstream {
    /// An answered send, from the response as it was read off the wire.
    pub fn from_wire(resp: Vec<u8>) -> Self {
        let (interim, resp) = split(resp);
        Upstream {
            resp: Some(resp),
            interim,
            ..Upstream::default()
        }
    }

    /// The response as it is stored: the interim heads kept with it in front.
    pub fn stored_response(&self) -> Option<std::borrow::Cow<'_, [u8]>> {
        let resp = self.resp.as_deref()?;
        Some(if self.interim.is_empty() {
            resp.into()
        } else {
            [self.interim.as_slice(), resp].concat().into()
        })
    }
}
