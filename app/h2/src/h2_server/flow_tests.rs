//! How response bodies share the connection with the client's windows and
//! with each other (#1802).

use super::*;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const WINDOW: u32 = 10 * 1024 * 1024;

fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    write_frame(&mut v, ty, flags, stream, payload).unwrap();
    v
}

/// The preface of a client that takes `window` bytes a stream and as much
/// on the connection.
fn hello(window: u32) -> Vec<u8> {
    let mut settings = 4u16.to_be_bytes().to_vec();
    settings.extend_from_slice(&window.to_be_bytes());
    let mut v = PREFACE.to_vec();
    v.extend(frame(FRAME_SETTINGS, 0, 0, &settings));
    let more = window - DEFAULT_WINDOW as u32;
    v.extend(frame(FRAME_WINDOW_UPDATE, 0, 0, &more.to_be_bytes()));
    v
}

fn get(stream: u32, path: &str) -> Vec<u8> {
    let mut block = Vec::new();
    for (k, v) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "h.test"),
        (":path", path),
    ] {
        encode_field(&mut block, k, v);
    }
    frame(
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        stream,
        &block,
    )
}

/// A body that no other offset or length repeats soon.
fn body(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ (i >> 16) as u8)
        .collect()
}

/// `/<n>` answers with `body(n)`, written in one call as the proxy writes a
/// response it has read to its end.
fn sized_handler() -> Handler {
    Arc::new(|raw, mut out| {
        let text = String::from_utf8_lossy(&raw).into_owned();
        let n: usize = text
            .split(' ')
            .nth(1)
            .and_then(|p| p.trim_start_matches('/').parse().ok())
            .unwrap();
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
        resp.extend(body(n));
        let _ = out.write_all(&resp);
    })
}

/// A socket that takes at most 64 KB a write, as a TLS session does.
struct Records(TcpStream);

impl Read for Records {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Records {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(&buf[..buf.len().min(64 * 1024)])
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// [`serve`] on a loopback socket; the client's end.
fn loopback(handler: Handler) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, _) = l.accept().unwrap();
    s.set_nonblocking(true).unwrap();
    s.set_nodelay(true).unwrap();
    client.set_nodelay(true).unwrap();
    let mut s = Records(s);
    webprobe_support::util::spawn_contained("h2_test", move || serve(&mut s, handler));
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    client
}

/// Reads frames as a browser does: windows of [`WINDOW`], topped up when
/// half is used.
struct Client {
    io: TcpStream,
    buf: Vec<u8>,
    at: usize,
    used: u32,
}

impl Client {
    fn new(mut io: TcpStream) -> Self {
        io.write_all(&hello(WINDOW)).unwrap();
        Client {
            io,
            buf: Vec::new(),
            at: 0,
            used: 0,
        }
    }

    fn next(&mut self) -> Result<crate::h2::Frame, String> {
        loop {
            if let Some((f, n)) = parse_frame(&self.buf[self.at..], DEFAULT_MAX_FRAME)? {
                self.at += n;
                return Ok(f);
            }
            self.buf.drain(..self.at);
            self.at = 0;
            let mut chunk = vec![0u8; 256 * 1024];
            match self.io.read(&mut chunk) {
                Ok(0) => return Err("connection closed".into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// The body of `stream`'s response, or why it did not come whole.
    fn download(&mut self, stream: u32) -> Result<Vec<u8>, String> {
        let mut got = Vec::new();
        let why = |got: &Vec<u8>, e: &str| format!("cut at {} bytes: {e}", got.len());
        loop {
            let f = self.next().map_err(|e| why(&got, &e))?;
            match f.ty {
                FRAME_GOAWAY => {
                    return Err(why(&got, &format!("GOAWAY code {}", f.payload[7])));
                }
                FRAME_DATA if f.stream == stream => {
                    got.extend_from_slice(&f.payload);
                    self.used += f.payload.len() as u32;
                    if f.flags & FLAG_END_STREAM != 0 {
                        return Ok(got);
                    }
                    if self.used >= WINDOW / 2 {
                        let inc = self.used.to_be_bytes();
                        self.used = 0;
                        for id in [0, stream] {
                            self.io
                                .write_all(&frame(FRAME_WINDOW_UPDATE, 0, id, &inc))
                                .map_err(|e| why(&got, &e.to_string()))?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// A client with windows larger than the output bound gets a response that
/// was written in one piece whole, one after the other on one connection.
#[test]
fn large_buffered_responses_reach_a_client_with_large_windows_whole() {
    let mut c = Client::new(loopback(sized_handler()));
    for (k, len) in [5_000_000usize, 20_000_000, 60_000_000]
        .into_iter()
        .enumerate()
    {
        let id = 2 * k as u32 + 1;
        // A new stream has a new window; the connection's is topped up.
        c.io.write_all(&get(id, &format!("/{len}"))).unwrap();
        let got = c
            .download(id)
            .unwrap_or_else(|e| panic!("{len} bytes: {e}"));
        assert!(got == body(len), "{len} bytes: {} arrived", got.len());
        if c.used > 0 {
            let inc = std::mem::take(&mut c.used).to_be_bytes();
            c.io.write_all(&frame(FRAME_WINDOW_UPDATE, 0, 0, &inc))
                .unwrap();
        }
    }
}

/// The client's side in memory: `input` is what it sent; `output` takes at
/// most 64 KB a write, as a TLS session does. `gate` can hold a write back.
/// The client goes once its input is read and `wanted` streams have ended.
struct Memory<G: FnMut(&[u8]) -> bool> {
    input: std::io::Cursor<Vec<u8>>,
    output: Vec<u8>,
    gate: G,
    wanted: usize,
}

impl<G: FnMut(&[u8]) -> bool> Read for Memory<G> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.input.read(buf)? {
            0 if ends(&self.output).len() >= self.wanted => Ok(0),
            0 => Err(ErrorKind::WouldBlock.into()),
            n => Ok(n),
        }
    }
}

impl<G: FnMut(&[u8]) -> bool> Write for Memory<G> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !(self.gate)(&self.output) {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(64 * 1024);
        self.output.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The streams whose body ended, with the offset in `out` where it did.
fn ends(mut out: &[u8]) -> Vec<(u32, usize)> {
    let mut v = Vec::new();
    let mut at = 0;
    while let Some((f, n)) = parse_frame(out, DEFAULT_MAX_FRAME).unwrap() {
        at += n;
        if f.ty == FRAME_DATA && f.flags & FLAG_END_STREAM != 0 {
            v.push((f.stream, at));
        }
        out = &out[n..];
    }
    v
}

/// A response that starts while a large one is on its way gets its turns:
/// 100 KB are through long before the 3 MB that were queued first.
#[test]
fn a_large_response_does_not_hold_up_another_stream() {
    const LARGE: usize = 3_000_000;
    // The second handler answers once the first response is going out, and
    // no more goes out until it has: how fast the threads run is no matter.
    let (started, start) = mpsc::sync_channel::<()>(1);
    let (answered, answer) = mpsc::sync_channel::<()>(1);
    let start = std::sync::Mutex::new(start);
    let sized = sized_handler();
    let handler: Handler = Arc::new(move |raw, out| {
        let second = raw.starts_with(b"GET /100000 ");
        if second {
            let _ = start.lock().unwrap().recv();
        }
        sized(raw, out);
        if second {
            let _ = answered.send(());
        }
    });
    let mut input = hello(WINDOW);
    input.extend(get(1, &format!("/{LARGE}")));
    input.extend(get(3, "/100000"));
    let mut held_at = None;
    let mut waiting = true;
    let mut io = Memory {
        input: std::io::Cursor::new(input),
        output: Vec::new(),
        gate: |out: &[u8]| {
            if waiting && out.len() > 64 * 1024 {
                held_at.get_or_insert(out.len());
                let _ = started.try_send(());
                waiting = answer.try_recv().is_err();
            }
            !waiting || out.len() <= 64 * 1024
        },
        wanted: 2,
    };
    serve(&mut io, handler);
    let out = std::mem::take(&mut io.output);
    let held_at = held_at.expect("the large response started");
    let end = |id: u32| {
        ends(&out)
            .iter()
            .find(|(stream, _)| *stream == id)
            .map(|x| x.1)
            .unwrap_or_else(|| panic!("stream {id} did not end"))
    };
    assert!(
        end(3) - held_at < 1024 * 1024,
        "the small response ended {} bytes after it was ready",
        end(3) - held_at
    );
    assert!(end(3) < end(1));
}

/// Replies the client asks for and never reads still end the connection,
/// also while a response waits for the same client.
#[test]
fn a_ping_flood_is_cut_off_while_a_large_response_waits() {
    let mut input = hello(WINDOW);
    input.extend(get(1, "/8000000"));
    input.extend(frame(FRAME_PING, 0, 0, b"12345678").repeat(2 * MAX_OUTPUT / 17));
    let len = input.len();
    let mut io = Memory {
        input: std::io::Cursor::new(input),
        output: Vec::new(),
        gate: |_: &[u8]| false,
        wanted: 0,
    };
    serve(&mut io, sized_handler());
    assert!(
        (io.input.position() as usize) < len,
        "the flood was read to its end"
    );
}

/// #1802 measurement, printed and not asserted. `cargo test -p webprobe-h2
/// --lib large_response_timing -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run by hand"]
fn large_response_timing() {
    for len in [3_000_000usize, 5_000_000, 20_000_000, 60_000_000] {
        let mut c = Client::new(loopback(sized_handler()));
        let t = Instant::now();
        c.io.write_all(&get(1, &format!("/{len}"))).unwrap();
        let got = c.download(1).map(|b| b.len());
        eprintln!("{len} bytes: {got:?} in {:?}", t.elapsed());
    }
}
