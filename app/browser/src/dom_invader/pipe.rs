//! The pipe to a launched browser, and the two threads that serve it. They
//! sleep until the browser or the user has something to say.

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Sender, channel};

use webprobe_core::net::Shared;
use webprobe_core::util::DebugPipe;

use super::Input;
use super::driver::Driver;

/// The longest DevTools message taken. Nothing asked for comes near it.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// Read messages, which end with a zero byte, until the browser closes.
fn read(mut from: impl Read, to: &Sender<Input>) {
    let mut message = Vec::new();
    // A message over the limit is dropped whole.
    let mut too_long = false;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let got = match from.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => &chunk[..n],
        };
        for part in got.split_inclusive(|byte| *byte == 0) {
            let ended = part.last() == Some(&0);
            let text = &part[..part.len() - usize::from(ended)];
            if !too_long && message.len() + text.len() <= MAX_MESSAGE {
                message.extend_from_slice(text);
            } else {
                too_long = true;
                message.clear();
            }
            if ended {
                if !too_long
                    && to
                        .send(Input::Message(std::mem::take(&mut message)))
                        .is_err()
                {
                    return;
                }
                too_long = false;
            }
        }
    }
    let _ = to.send(Input::Closed);
}

/// Serve the browser at the other end of `pipe` until it closes. When this
/// returns, two threads have started; they end with the browser.
pub(crate) fn drive(shared: &Arc<Shared>, pipe: DebugPipe) {
    let DebugPipe {
        mut to_child,
        from_child,
    } = pipe;
    let (tell, told) = channel();
    let slot = super::slot(shared);
    slot.links.lock().push(tell.clone());
    webprobe_core::util::spawn_contained("dom-invader-read", move || read(from_child, &tell));
    let (write, written) = channel::<String>();
    let mut driver = Driver::new(shared, Box::new(move |message| drop(write.send(message))));
    webprobe_core::util::spawn_contained("dom-invader", move || {
        slot.connected.fetch_add(1, Ordering::Relaxed);
        let mut flush = |extra: Option<String>| {
            for message in written.try_iter().chain(extra) {
                // A browser that is gone is noticed by the reader.
                let _ = to_child.write_all(message.as_bytes());
                let _ = to_child.write_all(&[0]);
            }
        };
        driver.apply_settings();
        flush(None);
        // Leaving closes the pipe, and the browser with it.
        while let Ok(input) = told.recv() {
            #[cfg(test)]
            let mut extra = None;
            #[cfg(not(test))]
            let extra = None;
            match input {
                Input::Message(raw) => driver.message(&raw),
                Input::Settings => driver.apply_settings(),
                Input::Resend {
                    key,
                    data,
                    kind,
                    origin,
                } => driver.resend(key, &data, kind, &origin),
                Input::Gadgets(visit) => driver.look_for_gadgets(visit),
                Input::Closed => break,
                #[cfg(test)]
                Input::Raw(command) => extra = Some(command),
            }
            flush(extra);
        }
        slot.connected.fetch_sub(1, Ordering::Relaxed);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Messages are split at the zero byte wherever the reads fall, and one
    /// that is too long is left out without losing the next.
    #[test]
    fn messages_are_split_at_the_zero_byte() {
        struct Pieces(Vec<Vec<u8>>);
        impl Read for Pieces {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let piece = self.0.remove(0);
                buf[..piece.len()].copy_from_slice(&piece);
                Ok(piece.len())
            }
        }
        let mut pieces: Vec<Vec<u8>> = vec![b"{\"a\"".to_vec(), b":1}\0{}\0\0{\"b".to_vec()];
        pieces.extend(std::iter::repeat_n(
            vec![b'x'; 60_000],
            MAX_MESSAGE / 60_000 + 1,
        ));
        pieces.push(b"\0last\0".to_vec());
        let (tell, told) = channel();
        read(Pieces(pieces), &tell);
        let got: Vec<Option<Vec<u8>>> = (told.try_iter())
            .map(|input| match input {
                Input::Message(raw) => Some(raw),
                _ => None,
            })
            .collect();
        let text = |t: &str| Some(t.as_bytes().to_vec());
        assert_eq!(
            got,
            [text("{\"a\":1}"), text("{}"), text(""), text("last"), None]
        );
    }
}
