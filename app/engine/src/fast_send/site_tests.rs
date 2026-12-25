//! A loopback server that notes every request it gets, for the tests of this
//! crate and of the crates above it (`test-support`).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use webprobe_support::sync::Mutex;

use crate::net::Shared;

/// One request as the server got it, whole.
#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub at: Instant,
}

/// When a connection is answered.
#[derive(Clone)]
pub enum Answers {
    /// As soon as this many requests are in on it, all in order.
    After(usize),
    /// Once every party of the barrier has a request.
    Together(Arc<Barrier>),
    /// Never: the connection is closed instead.
    Never,
}

/// A keep-alive server. `/found` exists; every other path is a 404 that names
/// the path.
pub struct Site {
    pub port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl Site {
    pub fn start() -> Site {
        Self::answering(Answers::After(1))
    }

    pub fn answering(answers: Answers) -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let site = Site {
            port,
            seen: seen.clone(),
            connections: connections.clone(),
        };
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let (seen, answers) = (seen.clone(), answers.clone());
                std::thread::spawn(move || serve(s, &seen, &answers));
            }
        });
        site
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().clone()
    }

    pub fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|s| s.path).collect()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn serve(mut s: TcpStream, seen: &Mutex<Vec<Seen>>, answers: &Answers) {
    let _ = s.set_nodelay(true);
    let mut buf = Vec::new();
    let mut waiting: Vec<String> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(end) = webprobe_support::util::find_sub(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if buf.len() < end + 4 + length {
                break;
            }
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            buf.drain(..end + 4 + length);
            seen.lock().push(Seen {
                path: path.clone(),
                at: Instant::now(),
            });
            waiting.push(path);
        }
        let ready = match answers {
            Answers::After(n) => waiting.len() >= *n,
            Answers::Together(_) | Answers::Never => !waiting.is_empty(),
        };
        if ready {
            match answers {
                Answers::After(_) => {}
                Answers::Together(barrier) => {
                    barrier.wait();
                }
                Answers::Never => return,
            }
            for path in waiting.drain(..) {
                let _ = s.write_all(answer(&path).as_bytes());
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn answer(path: &str) -> String {
    let (status, body) = if path == "/found" {
        (
            "200 OK",
            "<h1>welcome</h1><p>this page exists</p>".to_string(),
        )
    } else {
        ("404 Not Found", format!("<p>no page {path}</p>"))
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A session with the site, and nothing else, in scope.
pub fn shared_for(site: &Site) -> Arc<Shared> {
    let shared = Shared::in_memory();
    assert!(shared.scope.lock().add_url(&site.url(), true));
    shared
}
