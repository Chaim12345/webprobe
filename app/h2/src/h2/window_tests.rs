//! The client's receive window and the frames it writes (#1803).

use super::*;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// A frame is one write, so one TLS record and one system call.
#[test]
fn a_frame_goes_out_in_one_write() {
    struct Writes(Vec<Vec<u8>>);
    impl Write for Writes {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut w = Writes(Vec::new());
    write_frame(&mut w, FRAME_DATA, FLAG_END_STREAM, 0x0102_0304, b"abc").unwrap();
    assert_eq!(
        w.0,
        [[
            0,
            0,
            3,
            FRAME_DATA,
            FLAG_END_STREAM,
            1,
            2,
            3,
            4,
            b'a',
            b'b',
            b'c'
        ]
        .to_vec()]
    );
    let long = vec![7u8; 0x01_0203];
    let mut out = Vec::new();
    write_frame(&mut out, FRAME_DATA, 0, 1, &long).unwrap();
    assert_eq!(out[..3], [1, 2, 3]);
    assert_eq!(out.len(), 9 + long.len());
}

/// What the client lets the server send, as the server counts it.
#[derive(Default)]
struct Credit {
    connection: i64,
    stream: i64,
    /// WINDOW_UPDATE frames seen.
    updates: usize,
    gone: bool,
}

/// What a [`server`] saw.
struct Seen {
    /// What the client let it send, on the connection and on a stream, when
    /// the request came.
    at_request: (i64, i64),
    updates: usize,
}

/// An HTTP/2 server for one request on `s`: SETTINGS with `settings`, then
/// `len` bytes of body, never more than the client's windows allow. Gives
/// up when the client lets it wait for five seconds.
fn server(mut s: TcpStream, settings: &[u8], len: usize) -> Result<Seen, String> {
    let e = |e: std::io::Error| e.to_string();
    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).map_err(e)?;
    assert_eq!(preface, PREFACE);
    let credit = Arc::new((
        Mutex::new(Credit {
            connection: DEFAULT_WINDOW,
            stream: DEFAULT_WINDOW,
            ..Credit::default()
        }),
        Condvar::new(),
    ));
    let count = |credit: &(Mutex<Credit>, Condvar), f: &Frame| {
        let mut c = credit.0.lock().unwrap();
        let word = |at: usize| {
            i64::from(u32::from_be_bytes(
                f.payload[at..at + 4].try_into().unwrap(),
            ))
        };
        match f.ty {
            FRAME_SETTINGS if f.flags & FLAG_ACK == 0 => {
                for at in (0..f.payload.len()).step_by(6) {
                    if f.payload[at..at + 2] == SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes() {
                        c.stream += word(at + 2) - DEFAULT_WINDOW;
                    }
                }
            }
            FRAME_WINDOW_UPDATE if f.stream == 0 => c.connection += word(0),
            FRAME_WINDOW_UPDATE => c.stream += word(0),
            _ => {}
        }
        c.updates += usize::from(f.ty == FRAME_WINDOW_UPDATE);
        credit.1.notify_all();
    };
    loop {
        let f = read_frame(&mut s).map_err(e)?;
        count(&credit, &f);
        if f.ty == FRAME_HEADERS {
            break;
        }
    }
    let at_request = {
        let c = credit.0.lock().unwrap();
        (c.connection, c.stream)
    };
    let (mut from_client, reader) = (s.try_clone().map_err(e)?, credit.clone());
    std::thread::spawn(move || {
        while let Ok(f) = read_frame(&mut from_client) {
            count(&reader, &f);
        }
        reader.0.lock().unwrap().gone = true;
        reader.1.notify_all();
    });
    write_frame(&mut s, FRAME_SETTINGS, 0, 0, settings).map_err(e)?;
    let head = Encoder::new().encode(vec![(b":status".as_ref(), b"200".as_ref())]);
    write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &head).map_err(e)?;
    let mut left = len;
    while left > 0 {
        let c = credit.0.lock().unwrap();
        let (mut c, wait) = credit
            .1
            .wait_timeout_while(c, Duration::from_secs(5), |c| {
                c.connection.min(c.stream) <= 0 && !c.gone
            })
            .unwrap();
        if wait.timed_out() || c.gone {
            return Err(format!("no credit for the last {left} bytes"));
        }
        let n = (c.connection.min(c.stream) as usize)
            .min(left)
            .min(DEFAULT_MAX_FRAME);
        c.connection -= n as i64;
        c.stream -= n as i64;
        drop(c);
        left -= n;
        let flags = if left == 0 { FLAG_END_STREAM } else { 0 };
        write_frame(&mut s, FRAME_DATA, flags, 1, &vec![b'd'; n]).map_err(e)?;
    }
    let updates = credit.0.lock().unwrap().updates;
    Ok(Seen {
        at_request,
        updates,
    })
}

fn get() -> H2Request {
    request_from_raw(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", "https").unwrap()
}

/// Download `len` bytes from [`server`], each direction `delay` late.
/// What the server saw, the size of the response, and whether the
/// connection may be used again.
fn download(
    settings: &'static [u8],
    len: usize,
    delay: Option<Duration>,
) -> (Result<Seen, String>, Result<usize, String>, bool) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut to = l.local_addr().unwrap();
    let t = std::thread::spawn(move || server(l.accept().unwrap().0, settings, len));
    if let Some(delay) = delay {
        to = delayed(to, delay);
    }
    let tcp = TcpStream::connect(to).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut conn = Conn::new(tcp);
    let got = conn
        .exchange(&get(), None)
        .map(|r| r.len() - r.windows(4).position(|w| w == b"\r\n\r\n").unwrap() - 4)
        .map_err(|e| e.message());
    let idle = conn.idle();
    drop(conn);
    (t.join().unwrap(), got, idle)
}

/// A relay to `to` that passes every byte on `delay` later.
fn delayed(to: std::net::SocketAddr, delay: Duration) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let a = l.accept().unwrap().0;
        let b = TcpStream::connect(to).unwrap();
        for (mut from, mut to) in [
            (a.try_clone().unwrap(), b.try_clone().unwrap()),
            (b.try_clone().unwrap(), a.try_clone().unwrap()),
        ] {
            to.set_nodelay(true).unwrap();
            let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 256 * 1024];
                while let Ok(n @ 1..) = from.read(&mut buf) {
                    let _ = tx.send((Instant::now() + delay, buf[..n].to_vec()));
                }
            });
            std::thread::spawn(move || {
                for (due, bytes) in rx {
                    std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    if to.write_all(&bytes).is_err() {
                        break;
                    }
                }
                let _ = to.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    addr
}

/// The server may send megabytes before it waits for credit, and gets it
/// back in large pieces: not two WINDOW_UPDATEs for each DATA frame.
#[test]
fn a_download_gets_a_window_of_megabytes() {
    let len = 20_000_000;
    let (seen, got, idle) = download(&[], len, None);
    let seen = seen.unwrap();
    assert_eq!(got, Ok(len));
    assert!(idle, "the connection stays usable");
    let (connection, stream) = seen.at_request;
    assert!(
        connection >= 1 << 20 && stream >= 1 << 20,
        "the client opened with {connection} bytes on the connection, {stream} on the stream"
    );
    assert!(
        seen.updates < 40,
        "{} WINDOW_UPDATE frames for {len} bytes",
        seen.updates
    );
}

/// A server that wants no HPACK table gets one request a connection, but
/// that response still comes whole when it is larger than the window.
#[test]
fn a_connection_that_will_not_be_reused_still_gives_credit() {
    let len = 6 << 20;
    let (seen, got, idle) = download(&[0, 1, 0, 0, 0, 0], len, None);
    let opened_with = seen.unwrap().at_request.1;
    assert!(
        opened_with < len as i64,
        "more than one window: {opened_with}"
    );
    assert_eq!(got, Ok(len));
    assert!(!idle);
}

/// #1803 measurement, printed and not asserted: 50 MB with 25 ms added in
/// each direction. `cargo test -p webprobe-h2 --lib delayed_download_timing
/// -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run by hand"]
fn delayed_download_timing() {
    let t = Instant::now();
    let (_, got, _) = download(&[], 50_000_000, Some(Duration::from_millis(25)));
    let took = t.elapsed();
    eprintln!(
        "{got:?} bytes in {took:?}, {:.1} MB/s",
        50.0 / took.as_secs_f64()
    );
}
