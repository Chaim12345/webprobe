//! Client-side desync (51467 `Zhao`, gadgets `Zw9n.ZV` / `Zf9r`, wording
//! `Zwuq`; #1419). See docs/specs/timing-engine-research.md §5.2.
//!
//! A request without a body goes as a POST that declares a body
//! (Content-Length = the length of the original request) but sends none,
//! then the original request follows on the same connection. A server that
//! honours Content-Length takes the second request as the first one's body
//! and leaves the second unanswered; one that answers both ignored the
//! header. A gadget (a request whose response is recognisable) then shows
//! whether the smuggled bytes really became the next request.

use std::time::Duration;

/// How long each request of a pair may wait for its answer: 2 s for the
/// normal pass (`Zhao.Zx`) and 62 s for the pause-based one (`Zhao.ZS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waits {
    pub normal: Duration,
    pub pause: Duration,
}

impl Waits {
    pub const BURP: Waits = Waits {
        normal: Duration::from_secs(2),
        pause: Duration::from_secs(62),
    };
}

/// One pair on one connection.
#[derive(Clone, Debug)]
pub enum Pair<E> {
    /// The first request got no answer within the wait (`Zw28.Zw`).
    FirstFailed,
    /// The first was answered, the second not (`Zw28.ZH`).
    SecondFailed,
    /// The second request did not go out as the length the first one
    /// declared (`Zw28.Zr`): only a gadget can confirm anything.
    LengthMismatch,
    /// Both answered (`Zw28.ZN`).
    Answered {
        r1: Vec<u8>,
        r2: Vec<u8>,
        e1: E,
        e2: E,
        /// How long the second request was on the wire.
        sent2: usize,
    },
}

/// The transport. `None` means the scan was stopped.
pub trait PairSend {
    type Evidence;
    /// Two requests on one new connection, each waiting at most `wait`.
    fn pair(&mut self, first: &str, second: &str, wait: Duration) -> Option<Pair<Self::Evidence>>;
    /// One ordinary request (a gadget probe); the response if any.
    fn send(&mut self, request: &str) -> Option<Option<Vec<u8>>>;
}

/// A request whose response can be recognised (`Zf9r`, in Burp's order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gadget {
    /// `Zhvj`: GET /{t}?{t}={t} with a header `X: {h}`; the response
    /// echoes `t` but not `h`.
    Canary { path: String, header: String },
    /// `Zp40`: /robots.txt containing `Allow:`.
    Robots,
    /// `Zgt0`: /favicon.ico with an `image/` content type.
    Favicon,
    /// `Zgkz`: /sitemap.xml with `<url>`, `<sitemap>` or `sitemaps.org`.
    Sitemap,
}

/// The gadget kinds in Burp's order. A canary is made fresh each time one
/// is used (Burp's supplier builds a new one with new tokens).
pub const KINDS: usize = 4;

impl Gadget {
    pub fn nth(i: usize, rnd: &mut dyn FnMut(usize) -> String) -> Gadget {
        match i {
            0 => Gadget::Canary {
                path: rnd(10),
                header: rnd(10),
            },
            1 => Gadget::Robots,
            2 => Gadget::Favicon,
            _ => Gadget::Sitemap,
        }
    }

    /// The gadget request for `host` (HTTP/1.1, `Connection: keep-alive`).
    pub fn request(&self, host: &str) -> String {
        let (path, extra) = match self {
            Gadget::Canary { path, header } => {
                (format!("/{path}?{path}={path}"), format!("X: {header}\r\n"))
            }
            Gadget::Robots => ("/robots.txt".into(), String::new()),
            Gadget::Favicon => ("/favicon.ico".into(), String::new()),
            Gadget::Sitemap => ("/sitemap.xml".into(), String::new()),
        };
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n{extra}\r\n")
    }

    /// Whether `response` is this gadget's (`Zg93.ZX`).
    pub fn matches(&self, response: &[u8]) -> bool {
        let has = |needle: &str| {
            response
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        };
        match self {
            Gadget::Canary { path, header } => has(path) && !has(header),
            Gadget::Robots => has("Allow:"),
            Gadget::Favicon => {
                let head = response
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map_or(response, |i| &response[..i]);
                String::from_utf8_lossy(head)
                    .split("\r\n")
                    .skip(1)
                    .map(str::to_ascii_lowercase)
                    .any(|l| l.starts_with("content-type") && l.contains("image/"))
            }
            Gadget::Sitemap => ["<sitemap>", "sitemaps.org", "<url>"]
                .iter()
                .any(|n| has(n)),
        }
    }
}

/// The original request with its method made POST and the attack headers
/// set (`Zhao.buildAttackRequestModifier`): `Content-Length: {length}`,
/// `Content-Type: application/x-www-form-urlencoded`,
/// `Connection: keep-alive`, then `body`.
pub fn attack(original: &str, length: usize, body: &str) -> String {
    let head = original.split("\r\n\r\n").next().unwrap_or(original);
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let rest = first.split_once(' ').map_or(first, |(_, r)| r);
    let mut out = format!("POST {rest}\r\n");
    for l in lines {
        let name = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "content-length" | "content-type" | "connection" | "transfer-encoding"
        ) {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str(&format!(
        "Content-Length: {length}\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: keep-alive\r\n\r\n{body}"
    ));
    out
}

/// A `101 Switching Protocols` response.
pub fn switched_protocols(response: &[u8]) -> bool {
    response.starts_with(b"HTTP/1.") && response.get(9..12) == Some(b"101")
}

/// The request's body is empty (Burp skips a request that has one).
pub fn has_body(request: &str) -> bool {
    request
        .split_once("\r\n\r\n")
        .is_some_and(|(_, b)| !b.is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Firm,
    Tentative,
}

/// A reported client-side desync.
#[derive(Clone, Debug)]
pub struct Hit<E> {
    /// The 62 s pause-based pass found it (Burp's variant byte 1).
    pub pause: bool,
    pub confidence: Confidence,
    pub e1: E,
    pub e2: E,
}

enum Pass<E> {
    Stopped,
    FirstFailed,
    Nothing,
    Hit(Hit<E>),
}

/// The gadget cache of one host (`Zggr.Z_V`): looked up once.
#[derive(Default)]
pub struct GadgetCache {
    looked_up: bool,
    found: Option<usize>,
}

struct Run<'a, S: PairSend> {
    s: &'a mut S,
    original: &'a str,
    host: &'a str,
    rnd: &'a mut dyn FnMut(usize) -> String,
    cache: &'a mut GadgetCache,
}

impl<S: PairSend> Run<'_, S> {
    /// `Zw9n.ZV`: the first gadget kind whose response is recognised.
    fn gadget(&mut self) -> Option<Option<usize>> {
        if self.cache.looked_up {
            return Some(self.cache.found);
        }
        for i in 0..KINDS {
            let g = Gadget::nth(i, self.rnd);
            if self
                .s
                .send(&g.request(self.host))?
                .is_some_and(|r| g.matches(&r))
            {
                self.cache.looked_up = true;
                self.cache.found = Some(i);
                return Some(Some(i));
            }
        }
        self.cache.looked_up = true;
        Some(None)
    }

    /// One pass (`Zhao.Zq`) with its wait.
    fn pass(&mut self, wait: Duration, pause: bool) -> Pass<S::Evidence> {
        let o = self.original;
        let Some(w) = self.s.pair(&attack(o, o.len(), ""), o, wait) else {
            return Pass::Stopped;
        };
        let (r1, e) = match w {
            Pair::FirstFailed => return Pass::FirstFailed,
            Pair::SecondFailed => return Pass::Nothing,
            Pair::LengthMismatch => (None, None),
            // `Zhao.ZH(Zc58, Duration)`: the second request must be exactly
            // the body length the first one declared.
            Pair::Answered { sent2, .. } if sent2 != o.len() => (None, None),
            // A 101 switched the connection away from HTTP (a WebSocket
            // endpoint that upgrades whatever the method): nothing after it
            // is read as a request, so there is nothing to desync.
            Pair::Answered { r1, .. } if switched_protocols(&r1) => return Pass::Nothing,
            Pair::Answered { r1, e1, e2, .. } => (Some(r1), Some((e1, e2))),
        };
        let Some(found) = self.gadget() else {
            return Pass::Stopped;
        };
        if let Some(i) = found {
            let g = Gadget::nth(i, self.rnd);
            if r1.as_ref().is_none_or(|r1| !g.matches(r1)) {
                let gr = g.request(self.host);
                let follow = if pause {
                    // `Zhao.ZH(Zc58, Zg93)`: the body is withheld past the
                    // server's timeout, then sent with the gadget in front.
                    self.s
                        .pair(&attack(o, gr.len(), ""), &format!("{gr}{o}"), wait)
                } else {
                    // `followUpClientSideDesync`: the gadget is the body.
                    self.s.pair(&attack(o, gr.len(), &gr), o, wait)
                };
                let Some(follow) = follow else {
                    return Pass::Stopped;
                };
                if let Pair::Answered { r1, r2, e1, e2, .. } = follow {
                    let firm = !g.matches(&r1) && g.matches(&r2);
                    return Pass::Hit(Hit {
                        pause,
                        confidence: if firm {
                            Confidence::Firm
                        } else {
                            Confidence::Tentative
                        },
                        e1,
                        e2,
                    });
                }
            }
        }
        match e {
            Some((e1, e2)) => Pass::Hit(Hit {
                pause,
                confidence: Confidence::Tentative,
                e1,
                e2,
            }),
            None => Pass::Nothing,
        }
    }
}

/// The check (`Zhao.doCheck`): the normal pass, and the pause-based pass
/// when the first request of the normal one went unanswered. `original`
/// must have no body (see [`has_body`]).
pub fn run_client_desync<S: PairSend>(
    s: &mut S,
    original: &str,
    host: &str,
    waits: Waits,
    cache: &mut GadgetCache,
    rnd: &mut dyn FnMut(usize) -> String,
) -> Option<Hit<S::Evidence>> {
    let mut run = Run {
        s,
        original,
        host,
        rnd,
        cache,
    };
    match run.pass(waits.normal, false) {
        Pass::Hit(h) => Some(h),
        Pass::FirstFailed => match run.pass(waits.pause, true) {
            Pass::Hit(h) => Some(h),
            _ => None,
        },
        Pass::Stopped | Pass::Nothing => None,
    }
}

/// The issue detail (`Zwuq.Zf`); `path` is the request path.
pub fn detail(path: &str, pause: bool, confidence: Confidence) -> String {
    let firm = confidence == Confidence::Firm;
    let mut s = format!(
        "The server{}vulnerable to client-side desync attacks. A POST request was sent to the path '{}",
        if firm { " is " } else { " may be " },
        webprobe_support::util::html_encode(path)
    );
    if pause {
        s.push_str("' with a delay before sending the request body. The server timed out waiting for the request body but did not close the connection, and when the body was sent it was then interpreted as a new request.");
    } else if firm {
        s.push_str("' with a second request sent as the body. The server ignored the Content-Length header and did not close the connection, leading to the smuggled request being interpreted as the next request.");
    } else {
        s.push_str("' with a second request inside the body. The server responded before the request body was sent and did not close the connection, which may have lead to the smuggled request being interpreted as the next request. To verify this finding, review the response to 'Request 2' to identify whether it was influenced by the smuggled request.");
    }
    s
}

impl GadgetCache {
    #[cfg(test)]
    fn looked_up_for_test(&self) -> bool {
        self.looked_up
    }
}

#[cfg(test)]
#[path = "client_desync_tests.rs"]
mod tests;
