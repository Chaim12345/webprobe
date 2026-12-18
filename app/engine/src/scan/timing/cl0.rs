//! CL.0 request smuggling (Burp reports it as HTTP request smuggling).
//!
//! The original request goes as a POST whose declared body is the start of
//! a second request to a path that does not exist (`GET /{t} HTTP/1.1` and
//! an unterminated `X:` header), then the original request follows on the
//! same connection. A server that ignores Content-Length on that endpoint
//! parses the body as the next request, and the follow-up gets the answer
//! meant for `/{t}` instead of its own.
//!
//! A hit needs the follow-up to answer like a direct request to `/{t}` (same
//! status) and unlike the original (a different status), twice, with fresh
//! paths each time. A server that reads the body answers the follow-up as
//! the original, so a safe endpoint never matches.

use super::client_desync::{Pair, PairSend, attack};
use std::time::Duration;

/// The status code of a raw HTTP response.
pub fn status(resp: &[u8]) -> Option<u16> {
    let line = resp.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// The smuggled prefix for `path` (`/{t}`): a request line and an
/// unterminated header that absorbs the follow-up's request line.
pub fn prefix(path: &str, host: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Ignore: x")
}

/// A hit: the attack pair's evidence.
pub struct Cl0Hit<E> {
    pub e1: E,
    pub e2: E,
}

/// Runs the probe. `original` must have no body; `rnd(n)` returns `n`
/// random lowercase letters. `None` for no finding (or a stopped scan).
pub fn run_cl0<S: PairSend>(
    s: &mut S,
    original: &str,
    host: &str,
    wait: Duration,
    rnd: &mut dyn FnMut(usize) -> String,
) -> Option<Cl0Hit<S::Evidence>> {
    let base = status(&s.send(original)??)?;
    let mut last = None;
    for _ in 0..2 {
        // A path meant to be missing; the suffix says so to anyone reading
        // the target's logs (the BurpSy desync fixture also keys on it).
        let path = format!("/{}-canary-404", rnd(12));
        let direct =
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        let missing = status(&s.send(&direct)??)?;
        if missing == base {
            return None;
        }
        let smuggled = prefix(&path, host);
        let Pair::Answered { r1, r2, e1, e2, .. } =
            s.pair(&attack(original, smuggled.len(), &smuggled), original, wait)?
        else {
            return None;
        };
        if status(&r1) != Some(base) || status(&r2) != Some(missing) {
            return None;
        }
        last = Some(Cl0Hit { e1, e2 });
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake server: `ignores_body` decides whether a POST's body becomes
    /// the next request on the connection.
    struct Fake {
        ignores_body: bool,
    }

    fn answer(path: &str) -> Vec<u8> {
        if path == "/page" {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    }

    fn path_of(req: &str) -> String {
        req.split(' ')
            .nth(1)
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap_or("/")
            .to_string()
    }

    impl PairSend for Fake {
        type Evidence = ();
        fn pair(&mut self, first: &str, second: &str, _: Duration) -> Option<Pair<()>> {
            let body = first.split("\r\n\r\n").nth(1).unwrap_or("");
            let r2 = if self.ignores_body {
                answer(&path_of(body))
            } else {
                answer(&path_of(second))
            };
            Some(Pair::Answered {
                r1: answer(&path_of(first)),
                r2,
                e1: (),
                e2: (),
                sent2: second.len(),
            })
        }
        fn send(&mut self, request: &str) -> Option<Option<Vec<u8>>> {
            Some(Some(answer(&path_of(request))))
        }
    }

    fn rnd() -> impl FnMut(usize) -> String {
        let mut n = 0;
        move |len| {
            n += 1;
            format!("{n:0>len$}")
                .chars()
                .map(|c| (b'a' + (c as u8 - b'0')) as char)
                .collect()
        }
    }

    const ORIGINAL: &str = "GET /page HTTP/1.1\r\nHost: t\r\n\r\n";

    #[test]
    fn a_server_that_ignores_the_body_is_found() {
        let mut r = rnd();
        let hit = run_cl0(
            &mut Fake { ignores_body: true },
            ORIGINAL,
            "t",
            Duration::from_secs(2),
            &mut r,
        );
        assert!(hit.is_some());
    }

    #[test]
    fn a_server_that_reads_the_body_is_not() {
        let mut r = rnd();
        let hit = run_cl0(
            &mut Fake {
                ignores_body: false,
            },
            ORIGINAL,
            "t",
            Duration::from_secs(2),
            &mut r,
        );
        assert!(hit.is_none());
    }

    #[test]
    fn an_endpoint_that_answers_like_a_missing_path_is_skipped() {
        let mut r = rnd();
        let original = "GET /gone HTTP/1.1\r\nHost: t\r\n\r\n";
        let hit = run_cl0(
            &mut Fake { ignores_body: true },
            original,
            "t",
            Duration::from_secs(2),
            &mut r,
        );
        assert!(hit.is_none());
    }

    #[test]
    fn the_status_is_read_from_the_first_line() {
        assert_eq!(status(b"HTTP/1.1 404 Not Found\r\n\r\n"), Some(404));
        assert_eq!(status(b"garbage"), None);
    }
}
