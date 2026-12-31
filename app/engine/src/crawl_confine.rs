//! A loopback forward proxy that confines a headless browser to one target
//! and sends what it requests the way WebProbe sends everything else (#1828):
//! in the task's resource pool, over the upstream proxy or SOCKS server that
//! is set for the host, to the address a hostname override gives, with the
//! host's client certificate and platform authentication.
//!
//! For that it opens the browser's TLS, as the proxy listener does. The
//! requests stay the browser's own: they go out under no tool, so the cookie
//! jar, session rules and extensions leave them alone. A cleartext WebSocket
//! is passed on as it is and takes no place in the pool.
//!
//! Requests to the target are forwarded. Another host is refused with 403,
//! unless the target scope names it or the scan configuration lets the pages
//! load what they need from anywhere ([`Confine::may_fetch`]). Obscura reports no POST bodies over DevTools and does not route
//! stylesheets through `Fetch` interception
//! (docs/parity/2026-11-24-obscura-evaluation.md, re-measured on 0.2.9), so
//! the bodies the proxy forwards fill in the ones DevTools left out. It
//! reports no raw answers either: those the proxy got are the crawl's.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::net::{ProxyIo, ReadOutcome, SendContext};
use crate::resource_pool::{self, ScanPermit};
use webprobe_support::streaming::{BodyMode, ResponseSink, is_event_stream};
use webprobe_support::sync::Mutex;
use webprobe_support::{io_traits::Preloaded, util};
use webprobe_upstream::upstream;

/// Most bytes of one forwarded request body.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long one connection may stay silent, and an answer may take.
const IDLE: Duration = Duration::from_secs(30);
/// How long an event stream may stay silent. The browser asks for it again;
/// the crawl does not end while one is read.
const STREAM_IDLE: Duration = Duration::from_secs(5);
/// The first byte of a TLS connection.
const TLS_HANDSHAKE: u8 = 0x16;

/// Most refused hosts one crawl remembers.
const MAX_TURNED_AWAY: usize = 100;
/// Most forwarded requests one crawl remembers.
const MAX_FORWARDED: usize = 20_000;
/// Most bytes of answers one crawl remembers, and of one that is a picture, a
/// font or the like: these are read for little but their head.
const MAX_ANSWERS: usize = 64 * 1024 * 1024;
const MAX_MEDIA: usize = 64 * 1024;

/// A request the proxy forwarded: method, absolute URL, the end-to-end
/// headers as sent, body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarded {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// The answer as a scan reads it, unless an equal request had the same.
    pub answer: Option<Vec<u8>>,
}

/// A forwarded request that was answered with a redirect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    pub sent: Forwarded,
    /// The absolute address it leads to.
    pub to: String,
    /// The method the browser asks for that with.
    pub method: String,
}

impl Redirect {
    /// The redirect in the answer `resp` to `sent`, if it is one.
    pub fn of(sent: Forwarded, resp: &[u8]) -> Option<Redirect> {
        use webprobe_support::{ext::HttpService, redirect, util};
        let parts = util::parse_http(resp);
        let method = match parts.status.trim() {
            "307" | "308" => sent.method.clone(),
            "301" | "302" if sent.method != "POST" => sent.method.clone(),
            "303" if sent.method == "HEAD" => sent.method.clone(),
            "301" | "302" | "303" => "GET".to_string(),
            _ => return None,
        };
        let location = util::get_header(&parts.headers, "location")?;
        let https = sent.url.starts_with("https://");
        let (_, rest) = sent.url.split_once("://")?;
        let authority = rest.split(['/', '?']).next()?;
        let (host, port) = crate::net::split_h_p(authority, if https { 443 } else { 80 });
        let from = HttpService::new(&host, port, https);
        let (to, path) = redirect::resolve(&from, &sent.url, &location)?;
        Some(Redirect {
            to: crate::crawled_pages::row_address(to.secure, &to.host, to.port, &path),
            method,
            sent,
        })
    }
}

/// Headers that belong to one hop, or that the request rebuilds itself.
pub fn hop_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("proxy-")
        || matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "host" | "content-length" | "transfer-encoding"
        )
}

/// Which answers are kept, and their bytes.
#[derive(Default)]
struct Answers {
    kept: std::collections::HashSet<u64>,
    bytes: usize,
    full: bool,
}

impl Answers {
    /// Whether to keep `answer` to `request`. A page asks for the same files
    /// each time it is loaded: equal answers are kept once.
    fn wants(&mut self, request: &Forwarded, answer: &[u8]) -> bool {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        let head = util::parse_http(answer);
        let body = &answer[head.head_len.min(answer.len())..];
        let kind = util::get_header(&head.headers, "Content-Type").unwrap_or_default();
        let kind = kind.trim_start().to_ascii_lowercase();
        let media = ["image/", "font/", "audio/", "video/"].iter();
        if body.len() > MAX_MEDIA && media.clone().any(|m| kind.starts_with(m)) {
            return false;
        }
        let key = (
            &request.method,
            &request.url,
            &request.body,
            &head.status,
            body,
        );
        let key = BuildHasherDefault::<DefaultHasher>::default().hash_one(key);
        self.full |= self.bytes + answer.len() > MAX_ANSWERS;
        let wants = self.bytes + answer.len() <= MAX_ANSWERS && self.kept.insert(key);
        if wants {
            self.bytes += answer.len();
        }
        wants
    }
}

/// Whether a URL must not be requested.
type Refuses = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// What the pages of a crawl may do beyond the target, and as whom they ask.
#[derive(Default)]
pub struct PageRules {
    /// The User-Agent of the requests; empty for the browser's own.
    pub agent: String,
    /// The pages may load what they need from any host.
    pub other_hosts: bool,
    /// Whether a URL must not be requested at all.
    pub refuses: Option<Refuses>,
}

impl PageRules {
    /// Whether a page is given `url` of a host that is not the target. A host
    /// the target scope does not name gets only requests that read.
    pub fn may_load(&self, shared: &crate::net::Shared, method: &str, url: &str) -> bool {
        if self.refuses.as_ref().is_some_and(|refuses| refuses(url)) {
            return false;
        }
        let named = {
            let scope = shared.scope.lock();
            scope.has_includes() && scope.in_scope(url)
        };
        named || self.other_hosts && matches!(method, "GET" | "HEAD" | "OPTIONS")
    }
}

/// The proxy for one crawl. [`Confine::serve`] runs until [`Confine::stop`].
pub struct Confine {
    shared: Arc<crate::net::Shared>,
    /// What the browser's requests are sent with.
    ctx: SendContext,
    listener: TcpListener,
    /// The one `host:port` requests may reach, lower case.
    allow: String,
    /// The target's other ports may be reached too.
    any_port: bool,
    /// The browser accepts a certificate of ours, so its TLS is opened here.
    opens_tls: bool,
    pages: PageRules,
    /// The hosts that were refused.
    turned_away: Mutex<std::collections::BTreeSet<String>>,
    stop: AtomicBool,
    /// The target answered, or a tunnel to it was made.
    reached: AtomicBool,
    /// Why it last was not.
    failed: Mutex<Option<String>>,
    forwarded: Mutex<Vec<Forwarded>>,
    answers: Mutex<Answers>,
    /// Those requests that were answered with a redirect, until taken.
    redirects: Mutex<Vec<Redirect>>,
}

/// `host:port` of an absolute URL's authority, with the scheme's default
/// port, lower case; `None` without a scheme.
pub fn authority_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth
        .rsplit_once('@')
        .map_or(auth, |x| x.1)
        .to_ascii_lowercase();
    if auth.is_empty() {
        return None;
    }
    let has_port = match auth.rfind(']') {
        Some(i) => auth[i..].contains(':'),
        None => auth.contains(':'),
    };
    if has_port {
        Some(auth)
    } else {
        let port = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
            443
        } else {
            80
        };
        Some(format!("{auth}:{port}"))
    }
}

/// The host and port of an [`authority_of`].
fn host_and_port(authority: &str) -> Option<(&str, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    Some((host, port.parse().ok()?))
}

impl Confine {
    /// A proxy on a free loopback port that forwards only to `start_url`'s
    /// authority, or to every port of its host with `any_port`. A browser
    /// that refuses unknown certificates (not `opens_tls`) gets a tunnel for
    /// HTTPS, past the pool and the settings for a TLS host. The proxy works
    /// for the task of the thread that makes it.
    pub fn new(
        shared: &Arc<crate::net::Shared>,
        start_url: &str,
        any_port: bool,
        opens_tls: bool,
    ) -> std::io::Result<Confine> {
        let allow = authority_of(start_url)
            .ok_or_else(|| std::io::Error::other("start URL has no authority"))?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        Ok(Confine {
            shared: shared.clone(),
            ctx: SendContext::capture().for_browser(IDLE),
            listener,
            allow,
            any_port,
            opens_tls,
            pages: PageRules::default(),
            turned_away: Mutex::default(),
            stop: AtomicBool::new(false),
            reached: AtomicBool::new(false),
            failed: Mutex::new(None),
            forwarded: Mutex::new(Vec::new()),
            answers: Mutex::default(),
            redirects: Mutex::new(Vec::new()),
        })
    }

    /// This proxy with `pages` for what the browser's pages may do.
    pub fn with_rules(mut self, pages: PageRules) -> Confine {
        self.pages = pages;
        self
    }

    pub fn port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept in [`Confine::serve`].
        let _ = TcpStream::connect(("127.0.0.1", self.port()));
    }

    /// The requests forwarded, oldest first, once the crawl is over.
    pub fn take_forwarded(&self) -> Vec<Forwarded> {
        std::mem::take(&mut self.forwarded.lock())
    }

    /// The redirects the target answered with since this was last asked.
    pub fn take_redirects(&self) -> Vec<Redirect> {
        std::mem::take(&mut self.redirects.lock())
    }

    /// Why nothing the browser asked for reached the target, when nothing did.
    pub fn unreached(&self) -> Option<String> {
        if self.reached.load(Ordering::SeqCst) {
            return None;
        }
        self.failed.lock().clone()
    }

    fn admits(&self, authority: &str) -> bool {
        let host = |a| host_and_port(a).map(|x| x.0);
        authority == self.allow || self.any_port && host(authority) == host(&self.allow)
    }

    /// Whether the browser may open a connection to `authority`. What it asks
    /// for there is looked at in [`Confine::exchange`].
    fn reaches(&self, authority: &str) -> bool {
        if self.admits(authority) {
            return true;
        }
        let Some((host, port)) = host_and_port(authority) else {
            return false;
        };
        let named = || {
            let scope = self.shared.scope.lock();
            scope.has_includes() && scope.may_include_host(host, port)
        };
        // Inside a tunnel nothing could be looked at.
        if self.opens_tls && (self.pages.other_hosts || named()) {
            return true;
        }
        let mut turned_away = self.turned_away.lock();
        if turned_away.len() < MAX_TURNED_AWAY {
            turned_away.insert(host.to_string());
        }
        false
    }

    /// Whether `req` to a host that is not the target is sent: a file or data
    /// for a page, not a page itself, see [`PageRules::may_load`].
    fn may_fetch(&self, https: bool, authority: &str, req: &[u8]) -> bool {
        let headers = util::parse_http(req).headers;
        let page = util::get_header(&headers, "Sec-Fetch-Dest").map_or_else(
            || util::get_header(&headers, "Accept").is_some_and(|a| a.starts_with("text/html")),
            |dest| dest == "document",
        );
        let Forwarded { method, url, .. } = forwarded(https, authority, req);
        !page && self.pages.may_load(&self.shared, &method, &url)
    }

    /// The hosts the pages asked for and were refused.
    pub fn turned_away(&self) -> Vec<String> {
        self.turned_away.lock().iter().cloned().collect()
    }

    fn failed(&self, why: impl ToString) {
        *self.failed.lock() = Some(why.to_string());
    }

    /// A connection that carries bytes to `authority` itself, over the
    /// transport set for its host.
    fn dial(&self, authority: &str) -> Option<TcpStream> {
        let (host, port) = host_and_port(authority)?;
        let config = self.shared.upstream_for(host);
        // scope: only to the crawl target, see `admits`
        match upstream::connect_tls_target_for(&config, host, port, self.ctx.task_timeouts) {
            Ok(conn) => {
                self.reached.store(true, Ordering::SeqCst);
                Some(conn)
            }
            Err(e) => {
                self.failed(e);
                None
            }
        }
    }

    /// Accept and serve connections, each on its own scoped thread, until
    /// [`Confine::stop`]; returns once every connection has ended.
    pub fn serve(&self) {
        std::thread::scope(|scope| {
            for conn in self.listener.incoming() {
                if self.stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(conn) = conn {
                    scope.spawn(move || self.handle(conn));
                }
            }
        });
    }

    fn handle(&self, mut client: TcpStream) {
        // The pool and the stop are those of the crawl's task.
        let _context = self.ctx.install();
        let _ = client.set_read_timeout(Some(IDLE));
        let mut pending = Vec::new();
        while let Some(req) = next_request(&mut client, &mut pending) {
            let first = util::parse_http(&req).first;
            let target = first.split(' ').nth(1).unwrap_or("");
            if first.starts_with("CONNECT ") {
                let authority = target.to_ascii_lowercase();
                if self.reaches(&authority) {
                    self.connect(client, pending, &authority);
                } else {
                    refuse(&mut client);
                }
                return;
            }
            let authority = authority_of(target)
                .filter(|a| target.to_ascii_lowercase().starts_with("http://") && self.reaches(a));
            let Some(authority) = authority else {
                refuse(&mut client);
                return;
            };
            let req = util::remove_header(&req, "Proxy-Connection");
            let req = util::origin_form(&req);
            if !self.exchange(&mut client, false, &authority, &req) {
                return;
            }
        }
    }

    /// Serve a CONNECT to `authority`; `pending` came behind it.
    fn connect(&self, mut client: TcpStream, pending: Vec<u8>, authority: &str) {
        const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let established = self.opens_tls && client.write_all(ESTABLISHED).is_ok();
        if established {
            let mut first = [0];
            let first = match pending.first() {
                Some(byte) => *byte,
                None if matches!(client.peek(&mut first), Ok(1)) => first[0],
                None => return,
            };
            if first == TLS_HANDSHAKE {
                return self.serve_tls(Preloaded::new(pending, client), authority);
            }
        }
        // Bytes that cannot be looked at go to the target only.
        if !self.admits(authority) {
            return;
        }
        let Some(mut upstream) = self.dial(authority) else {
            if !established {
                bad_gateway(&mut client);
            }
            return;
        };
        // A tunnel may be quiet for as long as the page keeps it.
        for conn in [&client, &upstream] {
            let _ = conn.set_read_timeout(None);
        }
        if (established || client.write_all(ESTABLISHED).is_ok())
            && upstream.write_all(&pending).is_ok()
        {
            tunnel(client, upstream);
        }
    }

    /// The browser's HTTPS connection to `authority`, opened here.
    fn serve_tls(&self, client: Preloaded<TcpStream>, authority: &str) {
        let (host, port) = crate::net::split_h_p(authority, 443);
        let conn = (self.shared.mitm.server_config(&host))
            .and_then(|config| rustls::ServerConnection::new(config).map_err(|e| e.to_string()));
        let conn = match conn {
            Ok(conn) => conn,
            Err(e) => return self.failed(e),
        };
        let mut tls = rustls::StreamOwned::new(conn, client);
        let mut pending = Vec::new();
        while let Some(req) = next_request(&mut tls, &mut pending) {
            let upgrade = util::get_header(&util::parse_http(&req).headers, "Upgrade");
            if upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
                if !self.admits(authority) {
                    refuse(&mut tls);
                    break;
                }
                let mut client = Preloaded::new(pending, tls);
                self.websocket(&mut client, (&host, port), &req);
                tls = client.into_inner();
                break;
            }
            if !self.exchange(&mut tls, true, authority, &req) {
                break;
            }
        }
        tls.conn.send_close_notify();
        let _ = tls.flush();
    }

    /// Send one request of the browser and give it the answer. Whether the
    /// connection takes another one. No answer closes it: what the browser
    /// is given is recorded as the target's.
    fn exchange<S: ProxyIo>(
        &self,
        client: &mut S,
        https: bool,
        authority: &str,
        req: &[u8],
    ) -> bool {
        let own = (!self.pages.agent.is_empty())
            .then(|| util::replace_or_add_header(req, "User-Agent", &self.pages.agent));
        let req = own.as_deref().unwrap_or(req);
        // What another host answers is for the page, not for the crawl.
        let target = self.admits(authority);
        if !target && !self.may_fetch(https, authority, req) {
            refuse(client);
            return false;
        }
        let number = target
            .then(|| self.remember(https, authority, req))
            .flatten();
        let Some(place) = resource_pool::place(&self.shared, &self.ctx) else {
            return false;
        };
        let (host, port) = crate::net::split_h_p(authority, if https { 443 } else { 80 });
        let mut answer = Answer {
            client: &mut *client,
            place: Some(place),
            stop: &self.stop,
            streams: false,
        };
        let to = crate::net::SendTarget::new(&host, port, https);
        let up = crate::net::send_to(&self.shared, &self.ctx, to, req, Some(&mut answer));
        let streamed = answer.streams;
        drop(answer);
        let Some(resp) = up.resp else {
            if let Some(why) = up.error.filter(|_| target) {
                self.failed(why);
            }
            return false;
        };
        if target {
            self.reached.store(true, Ordering::SeqCst);
        }
        // Before the browser has the answer, and tells of what it leads to.
        if target && !self.any_port && util::parse_http(&resp).status.starts_with('3') {
            let redirect = Redirect::of(forwarded(https, authority, req), &resp);
            self.redirects.lock().extend(redirect);
        }
        resource_pool::run_pool_state(&self.shared).observe(&resp);
        // The browser speaks HTTP/1.1 here, whatever the site spoke (#2077).
        let resp = crate::net::response_as_http1(&resp);
        if let Some(number) = number.filter(|_| !streamed) {
            self.keep_answer(number, &resp);
        }
        !streamed
            && client.write_all(&resp).is_ok()
            && client.flush().is_ok()
            && up.reusable
            && crate::net::response_headers_allow_reuse(&resp)
            && crate::net::request_keeps_alive(req)
    }

    /// Pass a WebSocket over TLS on: the upgrade `req`, then the bytes of
    /// both sides as they are.
    fn websocket<S: ProxyIo>(&self, client: &mut S, (host, port): (&str, u16), req: &[u8]) {
        let Some(place) = resource_pool::place(&self.shared, &self.ctx) else {
            return;
        };
        let opened = crate::net::stream_client_connect(&self.shared, host, port, true, req);
        drop(place);
        match opened {
            Ok((mut server, head)) => {
                self.reached.store(true, Ordering::SeqCst);
                if client.write_all(&head).is_ok()
                    && client.flush().is_ok()
                    && util::parse_http(&head).status == "101"
                {
                    relay(client, &mut server, &self.stop);
                }
            }
            Err(e) => self.failed(e),
        }
    }

    /// Keep a request for [`Confine::take_forwarded`]. Not one of a browser whose
    /// DevTools report it whole (Chromium, which may reach any port).
    /// Its number there.
    fn remember(&self, https: bool, authority: &str, req: &[u8]) -> Option<usize> {
        let mut log = self.forwarded.lock();
        if self.any_port || log.len() >= MAX_FORWARDED {
            return None;
        }
        log.push(forwarded(https, authority, req));
        Some(log.len() - 1)
    }

    /// Keep the answer to the request with this number, if it is wanted.
    fn keep_answer(&self, number: usize, resp: &[u8]) {
        let answer = webprobe_codec::codec::readable_response(resp.to_vec());
        let mut log = self.forwarded.lock();
        if let Some(request) = log.get_mut(number)
            && self.answers.lock().wants(request, &answer)
        {
            request.answer = Some(answer);
        }
    }

    /// Whether answers were left out because the crawl had too many.
    pub fn left_answers_out(&self) -> bool {
        self.answers.lock().full
    }
}

/// The request `req` to `authority`, as [`Confine::take_forwarded`] tells it.
fn forwarded(https: bool, authority: &str, req: &[u8]) -> Forwarded {
    let req = webprobe_codec::codec::normalize_request(req);
    let parts = util::parse_http(&req);
    let path = parts.first.split(' ').nth(1).unwrap_or("/");
    let (scheme, port) = if https {
        ("https", ":443")
    } else {
        ("http", ":80")
    };
    let authority = authority.strip_suffix(port).unwrap_or(authority);
    Forwarded {
        method: parts.method.clone(),
        url: format!("{scheme}://{authority}{path}"),
        headers: (parts.headers.iter())
            .filter(|(k, _)| !hop_header(k))
            .cloned()
            .collect(),
        body: String::from_utf8_lossy(&req[parts.head_len.min(req.len())..]).into_owned(),
        answer: None,
    }
}

/// The answer to one request of the browser. A stream of events, or a body
/// too large to hold, goes on as it arrives; and since such a stream may last
/// as long as its page, it gives its place in the pool back once it has begun.
struct Answer<'a, S> {
    client: &'a mut S,
    place: Option<ScanPermit>,
    stop: &'a AtomicBool,
    streams: bool,
}

impl<S: Write> ResponseSink for Answer<'_, S> {
    fn head(&mut self, head: &[u8]) -> BodyMode {
        if !is_event_stream(head) {
            return BodyMode::Buffer;
        }
        self.place = None;
        self.streams = true;
        BodyMode::Stream
    }

    fn oversized(&mut self, _head: &[u8]) -> bool {
        self.streams = true;
        true
    }

    fn wire(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.client.write_all(bytes)?;
        self.client.flush()
    }

    fn payload(&mut self, _bytes: &[u8]) {}

    fn end(&mut self, _complete: bool) {}

    fn idle_timeout_ms(&self) -> Option<u64> {
        Some(STREAM_IDLE.as_millis() as u64)
    }

    fn cancelled(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn streamed(&self) -> bool {
        self.streams
    }
}

/// The browser's next request on `client`; None ends the connection.
fn next_request<S: ProxyIo>(client: &mut S, pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    match crate::net::read_client_request(client, pending, MAX_BODY).ok()? {
        ReadOutcome::Message(req) => Some(req),
        ReadOutcome::TooLarge(_) => {
            let _ = client.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            None
        }
        _ => None,
    }
}

fn bad_gateway(client: &mut TcpStream) {
    let _ = client
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

fn refuse(client: &mut impl Write) {
    let _ = client.write_all(
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 34\r\nConnection: close\r\n\r\nWebProbe: off-target host refused\n",
    );
}

/// Copy the bytes of two connections both ways until one closes or `stop`.
fn relay<C: ProxyIo, U: ProxyIo>(client: &mut C, server: &mut U, stop: &AtomicBool) {
    let _ = client.set_nonblocking_io(true);
    let _ = server.set_nonblocking_io(true);
    let mut chunk = [0u8; 16384];
    while !stop.load(Ordering::SeqCst) {
        let mut moved = false;
        for to_server in [true, false] {
            let read = if to_server {
                client.read(&mut chunk)
            } else {
                server.read(&mut chunk)
            };
            let sent = match read {
                Ok(0) => return,
                Ok(n) if to_server => crate::net::write_nonblocking(server, &chunk[..n]),
                Ok(n) => crate::net::write_nonblocking(client, &chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            };
            if sent.is_err() {
                return;
            }
            moved = true;
        }
        if !moved {
            let sockets: Vec<_> = [client.socket(), server.socket()]
                .into_iter()
                .flatten()
                .collect();
            crate::net::wait_readable(&sockets, Duration::from_millis(250));
        }
    }
}

/// Copy bytes both ways until either side closes.
fn tunnel(client: TcpStream, upstream: TcpStream) {
    let (Ok(c2), Ok(u2)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let (mut from, mut to) = (c2, u2);
            let _ = std::io::copy(&mut from, &mut to);
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
        let (mut from, mut to) = (upstream, client);
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Shared, platform_auth, read_request, read_response_head};
    use rustls::{ClientConnection, ServerConnection, StreamOwned};
    use std::io::Read;

    const PASSWORD: &str = "pass";

    #[test]
    fn authority_gets_the_scheme_default_port() {
        assert_eq!(
            authority_of("http://Example.com/a?b").as_deref(),
            Some("example.com:80")
        );
        assert_eq!(
            authority_of("https://example.com").as_deref(),
            Some("example.com:443")
        );
        assert_eq!(
            authority_of("http://127.0.0.1:3130/x").as_deref(),
            Some("127.0.0.1:3130")
        );
        assert_eq!(authority_of("http://[::1]/").as_deref(), Some("[::1]:80"));
        assert_eq!(
            authority_of("http://[::1]:8443/").as_deref(),
            Some("[::1]:8443")
        );
        assert_eq!(authority_of("/relative"), None);
    }

    fn origin() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        (l, p)
    }

    fn send(proxy: u16, raw: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    #[test]
    fn forwards_the_target_records_bodies_and_refuses_other_hosts() {
        let (l, port) = origin();
        let confine = Confine::new(
            &crate::net::Shared::in_memory(),
            &format!("http://127.0.0.1:{port}/"),
            false,
            true,
        )
        .unwrap();
        let proxy = confine.port();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            s.spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let head = String::from_utf8(read_request(&mut c).unwrap()).unwrap();
                assert!(head.starts_with("POST /api?x=1 HTTP/1.1\r\n"), "{head}");
                assert!(head.contains("Connection: close"), "{head}");
                assert!(
                    !head.to_ascii_lowercase().contains("proxy-connection"),
                    "{head}"
                );
                assert!(head.ends_with("\r\n\r\nk=v"), "{head}");
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            });
            let resp = send(
                proxy,
                &format!(
                    "POST http://127.0.0.1:{port}/api?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\nContent-Length: 3\r\n\r\nk=v"
                ),
            );
            assert!(resp.ends_with("ok"), "{resp}");
            let off = send(
                proxy,
                "GET http://other.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n",
            );
            assert!(off.starts_with("HTTP/1.1 403"), "{off}");
            let tunnel = send(proxy, "CONNECT other.example:443 HTTP/1.1\r\n\r\n");
            assert!(tunnel.starts_with("HTTP/1.1 403"), "{tunnel}");
            confine.stop();
        });
        assert_eq!(
            confine.take_forwarded(),
            vec![Forwarded {
                method: "POST".into(),
                url: format!("http://127.0.0.1:{port}/api?x=1"),
                headers: vec![],
                body: "k=v".into(),
                answer: Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()),
            }]
        );
        assert!(confine.take_redirects().is_empty());
    }

    /// What a page of `http://127.0.0.1:port/` gets from another host for each
    /// of `requests` ("METHOD" and a header), whether that host saw them, and
    /// what the crawl's proxy tells afterwards.
    fn from_another_host(
        other_hosts: bool,
        in_scope: bool,
        requests: &[(&str, &str)],
    ) -> (Vec<bool>, Vec<String>, usize) {
        let shared = crate::net::Shared::in_memory();
        if in_scope {
            let mut scope = shared.scope.lock();
            scope.push(crate::net::ScopeRule::include("127.0.0.1", false));
        }
        let (other, port) = origin();
        let confine = Confine::new(&shared, "http://target.test/", false, true)
            .unwrap()
            .with_rules(PageRules {
                other_hosts,
                ..PageRules::default()
            });
        let proxy = confine.port();
        let sent = std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            s.spawn(move || {
                for conn in other.incoming() {
                    let mut c = conn.unwrap();
                    let head = read_request(&mut c).unwrap();
                    if head.starts_with(b"GET /end ") {
                        break;
                    }
                    c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfile")
                        .unwrap();
                }
            });
            let sent = (requests.iter())
                .map(|(method, header)| {
                    let answer = send(
                        proxy,
                        &format!("{method} http://127.0.0.1:{port}/lib.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{header}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
                    );
                    assert!(answer.ends_with("file") || answer.starts_with("HTTP/1.1 403"), "{answer}");
                    answer.ends_with("file")
                })
                .collect();
            let mut end = TcpStream::connect(("127.0.0.1", port)).unwrap();
            end.write_all(b"GET /end HTTP/1.1\r\n\r\n").unwrap();
            confine.stop();
            sent
        });
        assert!(confine.unreached().is_none());
        (sent, confine.turned_away(), confine.take_forwarded().len())
    }

    #[test]
    fn another_host_is_asked_only_for_what_a_page_needs_and_only_when_allowed() {
        const SCRIPT: (&str, &str) = ("GET", "Sec-Fetch-Dest: script");
        const SENDS: (&str, &str) = ("POST", "Sec-Fetch-Dest: empty");
        const PAGE: (&str, &str) = ("GET", "Sec-Fetch-Dest: document");
        const OLD_PAGE: (&str, &str) = ("GET", "Accept: text/html,*/*");
        let all = [SCRIPT, SENDS, PAGE, OLD_PAGE];
        let refused = vec!["127.0.0.1".to_string()];
        assert_eq!(
            from_another_host(false, false, &all),
            (vec![false; 4], refused, 0)
        );
        assert_eq!(
            from_another_host(true, false, &all),
            (vec![true, false, false, false], vec![], 0)
        );
        // A host the target scope names is part of the test.
        assert_eq!(
            from_another_host(false, true, &all),
            (vec![true, true, false, false], vec![], 0)
        );
    }

    #[test]
    fn answers_are_kept_once_and_within_limits() {
        let request = forwarded(false, "a.test", b"GET /x HTTP/1.1\r\n\r\n");
        let answer = |kind: &str, body: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\n{body}").into_bytes()
        };
        let mut answers = Answers::default();
        assert!(answers.wants(&request, &answer("text/html", "start again")));
        assert!(!answers.wants(&request, &answer("text/html", "start again")));
        assert!(answers.wants(&request, &answer("text/html", "step two")));
        let large = "x".repeat(MAX_MEDIA + 1);
        assert!(!answers.wants(&request, &answer("image/png", &large)));
        assert!(!answers.full);
        assert!(answers.wants(&request, &answer("text/html", &large)));
        answers.bytes = MAX_ANSWERS;
        assert!(!answers.wants(&request, &answer("text/html", "more")));
        assert!(answers.full);
    }

    /// Obscura tells only where a redirect ends (crawl/redirects.rs).
    #[test]
    fn redirects_the_target_answers_with_are_kept() {
        let (l, port) = origin();
        let start = format!("http://127.0.0.1:{port}/");
        let shared = crate::net::Shared::in_memory();
        let confine = Confine::new(&shared, &start, false, true).unwrap();
        let proxy = confine.port();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            s.spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                read_request(&mut c).unwrap();
                c.write_all(b"HTTP/1.1 302 Found\r\nLocation: note\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            });
            let resp = send(
                proxy,
                &format!(
                    "POST {start}address HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: 3\r\n\r\nk=v"
                ),
            );
            assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
            confine.stop();
        });
        let kept = confine.take_redirects();
        assert_eq!(kept.len(), 1, "{kept:?}");
        let asked = &confine.take_forwarded()[0];
        assert_eq!(kept[0].sent.url, asked.url);
        let answer = asked.answer.as_deref().unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 302"), "{asked:?}");
        assert_eq!(kept[0].method, "GET");
        let note = format!("{start}note");
        assert!(
            crate::crawled_pages::same_address(&kept[0].to, &note),
            "{kept:?}"
        );
        assert!(confine.take_redirects().is_empty());
    }

    /// #1828: an upstream proxy gets the plain request in its own form and
    /// carries the tunnel a browser gets that wants no certificate of ours;
    /// the other ports of the target count as it.
    #[test]
    fn requests_and_tunnels_go_through_the_upstream_proxy() {
        let (l, port) = origin();
        let shared = crate::net::Shared::in_memory();
        *shared.egress.upstream.lock() = upstream::UpstreamConfig {
            kind: upstream::UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            ..Default::default()
        };
        let confine = Confine::new(&shared, "https://shop.test/", true, false).unwrap();
        let proxy = confine.port();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            let asked = s.spawn(move || {
                [(); 2].map(|()| {
                    let (mut c, _) = l.accept().unwrap();
                    let head = String::from_utf8(read_request(&mut c).unwrap()).unwrap();
                    c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                    head.lines().next().unwrap().to_string()
                })
            });
            send(
                proxy,
                "GET http://shop.test:8080/a HTTP/1.1\r\nHost: shop.test:8080\r\n\r\n",
            );
            let tunnel = send(proxy, "CONNECT shop.test:443 HTTP/1.1\r\n\r\n");
            assert!(tunnel.starts_with("HTTP/1.1 200"), "{tunnel}");
            assert_eq!(
                asked.join().unwrap(),
                [
                    "GET http://shop.test:8080/a HTTP/1.1",
                    "CONNECT shop.test:443 HTTP/1.1"
                ]
            );
            let off = send(proxy, "CONNECT shop.test.evil.example:443 HTTP/1.1\r\n\r\n");
            assert!(off.starts_with("HTTP/1.1 403"), "{off}");
            confine.stop();
        });
        assert_eq!(confine.unreached(), None);
    }

    /// The browser's TLS connection to localhost:`port` through `proxy`.
    fn browser(shared: &Shared, proxy: u16, port: u16) -> StreamOwned<ClientConnection, TcpStream> {
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(tcp, "CONNECT localhost:{port} HTTP/1.1\r\n\r\n").unwrap();
        let answer = read_response_head(&mut tcp).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(shared.mitm.ca_der()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        StreamOwned::new(ClientConnection::new(Arc::new(config), name).unwrap(), tcp)
    }

    /// #2077: a response kept as HTTP/2 reaches the browser as HTTP/1.1,
    /// and its connection takes the next request.
    #[test]
    fn a_browser_gets_http1_from_a_site_that_speaks_http2() {
        let shared = Shared::in_memory();
        crate::scan_config::set_keep_alive(&shared, true);
        let (port, accepted) = crate::net::h2_share_tests::lab(&shared, &["h2"]);
        let start = format!("https://localhost:{port}/");
        let confine = Confine::new(&shared, &start, false, true).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            let mut page = browser(&shared, confine.port(), port);
            let mut heads = Vec::new();
            for path in ["/a", "/b"] {
                write!(
                    page,
                    "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
                )
                .unwrap();
                let head = read_response_head(&mut page).unwrap_or_default();
                let mut body = [0; 2];
                let _ = page.read_exact(&mut body);
                heads.push((String::from_utf8(head).unwrap(), body == path.as_bytes()));
            }
            confine.stop();
            for (head, whole) in heads {
                assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
                assert!(whole, "{head:?}");
            }
        });
        // The lab offers HTTP/2 alone, so that is what it was asked in.
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    /// #1828: a site that wants a client certificate and a login gets both
    /// from the browser's requests, each of which has a place in the pool.
    #[test]
    fn https_requests_have_the_certificate_the_login_and_a_place_in_the_pool() {
        let (l, port) = origin();
        let shared = Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(shared.mitm.ca_der()).unwrap();
        *shared.egress.tls_roots.lock() = roots.clone();
        (shared.egress.client_certs.lock()).push(crate::net::ClientCertRule {
            host_pattern: "localhost".into(),
            cert_pem,
            key_pem,
            ..Default::default()
        });
        let login = platform_auth::Credential {
            destination_host: "localhost".into(),
            auth_type: "basic".into(),
            username: "user".into(),
            password: PASSWORD.into(),
            ..Default::default()
        };
        platform_auth::set(
            &shared,
            platform_auth::PlatformAuth {
                do_platform_authentication: true,
                prompt_on_authentication_failure: false,
                credentials: vec![login],
            },
        );
        let config = (shared.mitm)
            .server_config_with_client_auth("localhost", roots)
            .unwrap();
        let start = format!("https://localhost:{port}/");
        let confine = Confine::new(&shared, &start, false, true).unwrap();
        let served = std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            let served = s.spawn(|| {
                let mut served = Vec::new();
                for tcp in l.incoming().take(6) {
                    let tcp = tcp.unwrap();
                    // One left idle in WebProbe's pool is given up for the next.
                    tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let conn = ServerConnection::new(config.clone()).unwrap();
                    let mut tls = StreamOwned::new(conn, tcp);
                    while let Ok(req) = read_request(&mut tls) {
                        let req = String::from_utf8(req).unwrap();
                        let Some(first) = req.lines().next() else {
                            break;
                        };
                        let answer = if req.contains("\r\nAuthorization: Basic ") {
                            let placed = resource_pool::scan_permits(&shared).in_flight();
                            served.push((first.to_string(), placed));
                            "200 OK\r\nContent-Length: 2\r\n\r\nok"
                        } else {
                            "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n"
                        };
                        write!(tls, "HTTP/1.1 {answer}").unwrap();
                        tls.flush().unwrap();
                        if served.len() == 2 {
                            return served;
                        }
                    }
                }
                served
            });
            let mut page = browser(&shared, confine.port(), port);
            write!(page, "GET /a HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").unwrap();
            let head = read_response_head(&mut page).unwrap_or_default();
            let mut body = [0; 2];
            let _ = page.read_exact(&mut body);
            let _ = write!(
                page,
                "POST /b HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Length: 3\r\n\r\nk=v"
            );
            let mut second = Vec::new();
            let _ = page.read_to_end(&mut second);
            // A server still waiting ends, whatever went wrong.
            for _ in 0..6 {
                let _ = TcpStream::connect(("127.0.0.1", port));
            }
            confine.stop();
            assert!(
                head.starts_with(b"HTTP/1.1 200"),
                "{:?}",
                confine.unreached()
            );
            assert_eq!(&body, b"ok");
            assert!(second.ends_with(b"\r\n\r\nok"));
            served.join().unwrap()
        });
        let line = |request: &str| (format!("{request} HTTP/1.1"), 1);
        assert_eq!(served, [line("GET /a"), line("POST /b")]);
        assert_eq!(resource_pool::scan_permits(&shared).in_flight(), 0);
        let seen: Vec<_> = (confine.take_forwarded().into_iter())
            .map(|f| (f.method, f.url, f.body))
            .collect();
        let seen: Vec<_> = (seen.iter())
            .map(|(m, u, b)| (m.as_str(), u.strip_prefix(&start), b.as_str()))
            .collect();
        assert_eq!(seen, [("GET", Some("a"), ""), ("POST", Some("b"), "k=v")]);
    }

    /// An event stream goes on as it arrives. It may last as long as its
    /// page, so it leaves the pool to the other requests.
    #[test]
    fn an_event_stream_goes_on_and_gives_its_place_back() {
        let (l, port) = origin();
        let shared = Shared::in_memory();
        let start = format!("http://127.0.0.1:{port}/");
        let confine = Confine::new(&shared, &start, true, true).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            let (seen, was_seen) = std::sync::mpsc::channel::<()>();
            s.spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                read_request(&mut c).unwrap();
                c.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n",
                )
                .unwrap();
                let _ = was_seen.recv_timeout(Duration::from_secs(20));
            });
            let mut page = TcpStream::connect(("127.0.0.1", confine.port())).unwrap();
            page.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            write!(
                page,
                "GET {start}events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            .unwrap();
            let head = read_response_head(&mut page).unwrap_or_default();
            let mut event = [0; 9];
            let _ = page.read_exact(&mut event);
            let placed = resource_pool::scan_permits(&shared).in_flight();
            drop(seen);
            confine.stop();
            assert!(head.starts_with(b"HTTP/1.1 200"));
            assert_eq!(&event, b"data: 1\n\n");
            assert_eq!(placed, 0);
        });
    }

    /// A WebSocket over TLS is passed on both ways.
    #[test]
    fn a_secure_websocket_is_passed_on() {
        let (l, port) = origin();
        let shared = Shared::in_memory();
        let config = shared.mitm.server_config("localhost").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(shared.mitm.ca_der()).unwrap();
        *shared.egress.tls_roots.lock() = roots;
        let start = format!("https://localhost:{port}/");
        let confine = Confine::new(&shared, &start, true, true).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| confine.serve());
            s.spawn(move || {
                let tcp = l.accept().unwrap().0;
                let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
                read_request(&mut tls).unwrap();
                tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .unwrap();
                let mut said = [0; 2];
                tls.read_exact(&mut said).unwrap();
                tls.write_all(if &said == b"hi" { b"yo" } else { b"no" }).unwrap();
                tls.flush().unwrap();
            });
            let mut page = browser(&shared, confine.port(), port);
            write!(page, "GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
            let head = read_response_head(&mut page).unwrap_or_default();
            let _ = page.write_all(b"hi");
            let mut answer = [0; 2];
            let _ = page.read_exact(&mut answer);
            drop(page);
            confine.stop();
            assert!(
                head.starts_with(b"HTTP/1.1 101"),
                "{:?}",
                confine.unreached()
            );
            assert_eq!(&answer, b"yo");
        });
    }
}
