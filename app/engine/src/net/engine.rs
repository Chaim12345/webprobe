// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

tool_slot!(
    /// The embedded browser's private listener port; 0 until it is started.
    BrowserPort(std::sync::atomic::AtomicU16)
);

tool_slot!(
    /// (host, reason) pairs already reported as skipped for a streaming
    /// response: the Event log says it once per host and reason.
    StreamSkips(Mutex<std::collections::HashSet<(String, &'static str)>>)
);

/// The embedded browser's own listener. Burp's browser does not use the
/// user's proxy listener: it gets a private one on a random loopback port
/// (its process runs with --proxy-server=localhost:<random>), so it works
/// even when the configured port (8080) is taken by another tool and could
/// otherwise reach that tool instead. Traffic takes the same path as the main
/// listener (history, interception, scanner).
pub fn browser_listener(shared: &Arc<Shared>) -> Result<u16, NetError> {
    let browser_port: BrowserPort = shared.tool_state.get_or_insert();
    let p = browser_port.load(Ordering::SeqCst);
    if p != 0 {
        return Ok(p);
    }
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|source| NetError::BrowserListenerBind { source })?;
    let port = l
        .local_addr()
        .map_err(|source| NetError::BrowserListenerAddr { source })?
        .port();
    if let Err(existing) =
        browser_port.compare_exchange(0, port, Ordering::SeqCst, Ordering::SeqCst)
    {
        return Ok(existing);
    }
    let sh = shared.clone();
    webprobe_support::util::spawn_contained("net", move || {
        for stream in l.incoming().flatten() {
            let sh = sh.clone();
            spawn_connection(sh, stream);
        }
    });
    shared.log(&format!("Browser listener started on 127.0.0.1:{port}"));
    Ok(port)
}

/// Whether a request to this URL may be sent.
type Admits = Arc<dyn Fn(&str) -> bool + Send + Sync>;

tool_slot!(
    /// The check of each [`GuardedListener`], by its port.
    Guards(Mutex<std::collections::HashMap<u16, Admits>>)
);

/// A private proxy listener for one job, such as a page that an external
/// engine renders: like [`browser_listener`], but what its check does not
/// admit is not sent (#1885). It ends when this is dropped; the program that
/// uses it must have ended before.
pub struct GuardedListener {
    shared: Arc<Shared>,
    port: u16,
    stop: Arc<AtomicBool>,
}

impl GuardedListener {
    pub fn start(
        shared: &Arc<Shared>,
        admits: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Result<Self, NetError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|source| NetError::BrowserListenerBind { source })?;
        let port = listener
            .local_addr()
            .map_err(|source| NetError::BrowserListenerAddr { source })?
            .port();
        let guards: Guards = shared.tool_state.get_or_insert();
        guards.lock().insert(port, Arc::new(admits));
        let stop = Arc::new(AtomicBool::new(false));
        let (sh, stopped) = (shared.clone(), stop.clone());
        webprobe_support::util::spawn_contained("net", move || {
            for stream in listener.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                match stream {
                    Ok(stream) => spawn_connection(sh.clone(), stream),
                    Err(_) => std::thread::park_timeout(Duration::from_millis(50)),
                }
            }
        });
        Ok(Self {
            shared: shared.clone(),
            port,
            stop,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for GuardedListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the accept.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        let guards: Guards = self.shared.tool_state.get_or_insert();
        guards.lock().remove(&self.port);
    }
}

/// Whether the listener on `port` has a check that does not admit `url`.
pub(super) fn guard_refuses(shared: &Shared, port: u16, url: &str) -> bool {
    let guards: Guards = shared.tool_state.get_or_insert();
    let admits = guards.lock().get(&port).cloned();
    admits.is_some_and(|admits| !admits(url))
}

/// TLS pass through, "Apply to out-of-scope items": the connection can hold
/// nothing in scope and what is out of scope is not logged, so there is no
/// reason to decrypt it. Never where a request has to be read to refuse it: a
/// listener with a check of its own, or with out-of-scope requests dropped.
///
/// Nor when the client named an address: a scope of names cannot tell what is
/// behind it, and a client that knows of no proxy names the host in each
/// request.
fn passes_out_of_scope(shared: &Shared, listener: u16, host: &str, port: u16) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let edits = super::incoming_request_edits(shared);
    if !(edits.disable_out_of_scope_logging && edits.tls_pass_through_out_of_scope) {
        return false;
    }
    let guards: Guards = shared.tool_state.get_or_insert();
    let guarded = guards.lock().contains_key(&listener);
    if guarded || super::out_of_scope_requests(shared).drop_all {
        return false;
    }
    let scope = shared.scope.lock();
    scope.has_includes() && !scope.may_include_host(host, port)
}

tool_slot!(
    /// The hosts [`passes_out_of_scope`] let through, each named once in the
    /// event log: a browser opens many connections to the same few.
    PassedHosts(Mutex<std::collections::HashSet<String>>)
);

/// Hosts remembered in [`PassedHosts`]; past it they are named again.
const PASSED_HOSTS: usize = 4096;

/// Whether this is the first tunnel to `host`.
fn first_pass(shared: &Shared, host: &str) -> bool {
    let passed: PassedHosts = shared.tool_state.get_or_insert();
    let mut passed = passed.lock();
    if passed.len() >= PASSED_HOSTS {
        passed.clear();
    }
    passed.insert(host.to_ascii_lowercase())
}

pub fn start_proxy(shared: Arc<Shared>) {
    // AR-05: live passive audits get their own thread from here on.
    start_passive_worker(&shared);
    start_extra_listeners(shared.clone());
    webprobe_support::util::spawn_contained("net", move || {
        loop {
            shared.listen.restart.store(false, Ordering::SeqCst);
            if shared.listen.held.load(Ordering::SeqCst) {
                std::thread::park_timeout(Duration::from_millis(50));
                continue;
            }
            if shared.listen.off.load(Ordering::SeqCst) {
                std::thread::park_timeout(Duration::from_millis(250));
                continue;
            }
            let addr = format!(
                "{}:{}",
                shared.listen.primary_bind(),
                shared.listen.proxy_port.load(Ordering::SeqCst)
            );
            let listener = TcpListener::bind(&addr);
            match listener {
                Ok(l) => {
                    // Port 0 asks the system for a free port. Publish the
                    // one it gave before reporting the listener as running,
                    // so whoever reads `proxy_port` reaches this listener.
                    let addr = match l.local_addr() {
                        Ok(bound) => {
                            shared
                                .listen
                                .proxy_port
                                .store(bound.port(), Ordering::SeqCst);
                            shared
                                .listen
                                .bound_port
                                .store(bound.port(), Ordering::SeqCst);
                            bound.to_string()
                        }
                        Err(_) => addr,
                    };
                    shared.listen.running.store(true, Ordering::SeqCst);
                    shared.log(&format!(
                        "Proxy listener started on {addr}, intercept is {}",
                        {
                            if shared.intercept.on.load(Ordering::SeqCst) {
                                "on"
                            } else {
                                "off"
                            }
                        }
                    ));
                    // Non-blocking accept, so a restart (port change, restored
                    // project) takes effect at once; a blocking accept only saw
                    // the flag after the next client connected.
                    let _ = l.set_nonblocking(true);
                    let mut readiness = super::accept_wait::Readiness::new(&l).ok();
                    if readiness.is_none() {
                        shared.log("Proxy readiness unavailable; using polling fallback");
                    }
                    let mut errors = super::accept_wait::AcceptErrors::default();
                    loop {
                        if shared.listen.restart.load(Ordering::SeqCst) {
                            break;
                        }
                        match l.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let sh = shared.clone();
                                spawn_connection(sh, stream);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                if let Some(wait) = &mut readiness {
                                    if wait.wait(Duration::from_millis(50)).is_err() {
                                        // Preserve service if the OS poller fails. Dropping
                                        // unregisters the borrowed listener before reuse.
                                        readiness = None;
                                        shared
                                            .log("Proxy readiness failed; using polling fallback");
                                        webprobe_support::io_traits::fallback_pause(
                                            Duration::from_millis(50),
                                        );
                                    }
                                } else {
                                    webprobe_support::io_traits::fallback_pause(
                                        Duration::from_millis(50),
                                    );
                                }
                            }
                            Err(e) => errors.handle(&e, &|line| shared.log(line)),
                        }
                    }
                    shared.listen.bound_port.store(0, Ordering::SeqCst);
                    shared.listen.running.store(false, Ordering::SeqCst);
                    shared.log("Proxy listener stopped for restart");
                    // fall through and rebind below (flag cleared at loop top via check)
                }
                Err(e) => {
                    shared.listen.bound_port.store(0, Ordering::SeqCst);
                    shared.listen.running.store(false, Ordering::SeqCst);
                    shared.log(&format!(
                        "Proxy listener bind failed on {addr}: {e}; waiting for restart command"
                    ));
                    // Burp alerts on this; a silent failure leaves the user
                    // browsing through nothing.
                    webprobe_support::notice::toast(
                        webprobe_support::notice::Level::Error,
                        format!(
                            "Failed to start proxy service on {addr}. Check whether another service is already using this port. ({e})"
                        ),
                    );
                    // wait for a restart command instead of exiting
                    while !shared.listen.restart.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            // Short delay so the old socket closes before rebinding on the next pass;
            // the loop top clears the restart flag.
            std::thread::sleep(Duration::from_millis(250));
        }
    });
}

/// Replace the extra listener set. Validates entries (non-empty bind, port
/// 1..=65535, no duplicate bind:port). Returns an error message on rejection.
pub fn set_listeners(shared: &Arc<Shared>, specs: Vec<ListenerSpec>) -> Result<(), NetError> {
    let mut seen = std::collections::HashSet::new();
    for s in &specs {
        if s.bind.trim().is_empty() {
            return Err(NetError::EmptyBind);
        }
        if s.port == 0 {
            return Err(NetError::InvalidPort);
        }
        if !seen.insert((s.bind.clone(), s.port)) {
            return Err(NetError::DuplicateListener {
                bind: s.bind.clone(),
                port: s.port,
            });
        }
    }
    *shared.listen.all.lock() = specs
        .into_iter()
        .map(|s| Arc::new(ListenerState::new(s)))
        .collect();
    // Bump the generation so the supervisor spawns workers for the new set and
    // the old workers exit. History and in-flight connections are untouched.
    shared.listen.generation.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

/// Switch the listener shown at `row` of the listener table (0 = primary,
/// 1.. = extra listeners) on or off.
pub fn set_listener_enabled(shared: &Arc<Shared>, row: usize, on: bool) -> Result<(), NetError> {
    let Some(extra) = row.checked_sub(1) else {
        shared.listen.off.store(!on, Ordering::SeqCst);
        shared.listen.restart.store(true, Ordering::SeqCst);
        return Ok(());
    };
    let mut specs = listener_specs(shared);
    if let Some(spec) = specs.get_mut(extra) {
        spec.enabled = on;
    }
    set_listeners(shared, specs)
}

/// The extra listeners' configuration, for editing and re-applying with
/// `set_listeners`.
pub fn listener_specs(shared: &Arc<Shared>) -> Vec<ListenerSpec> {
    listener_specs_of(shared)
}

/// [`listener_specs`] for a plain `&Shared` (the settings snapshot
/// captures listeners without an `Arc` at hand).
pub fn listener_specs_of(shared: &Shared) -> Vec<ListenerSpec> {
    shared
        .listen
        .all
        .lock()
        .iter()
        .map(|l| ListenerSpec {
            http2: l.http2.load(Ordering::SeqCst),
            ..l.spec.clone()
        })
        .collect()
}

/// "Support HTTP/2" of the listener on `port`: an extra listener's own
/// option, else the primary listener's (also the embedded browser's).
pub fn listener_supports_http2(shared: &Shared, port: Option<u16>) -> bool {
    let extra = port.and_then(|p| {
        shared
            .listen
            .all
            .lock()
            .iter()
            .find(|l| l.spec.port == p)
            .map(|l| l.http2.load(Ordering::SeqCst))
    });
    extra.unwrap_or_else(|| shared.listen.http2.load(Ordering::SeqCst))
}

/// Set "Support HTTP/2" of the listener shown at `row` of the listener
/// table (0 = primary, 1.. = extra listeners).
pub fn set_listener_http2(shared: &Shared, row: usize, on: bool) {
    if row == 0 {
        shared.listen.http2.store(on, Ordering::SeqCst);
    } else if let Some(l) = shared.listen.all.lock().get(row - 1) {
        l.http2.store(on, Ordering::SeqCst);
    }
}

/// Listener status for the UI: primary listener plus extras, each as
/// (address, running, last error).
pub fn listener_status(shared: &Arc<Shared>) -> Vec<(String, bool, Option<String>)> {
    let mut out = vec![(
        format!(
            "{}:{}",
            shared.listen.primary_bind(),
            shared.listen.proxy_port.load(Ordering::SeqCst)
        ),
        shared.listen.running.load(Ordering::SeqCst),
        None,
    )];
    for l in shared.listen.all.lock().iter() {
        out.push((
            format!("{}:{}", l.spec.bind, l.spec.port),
            l.running.load(Ordering::SeqCst),
            l.error.lock().clone(),
        ));
    }
    out
}

pub fn listener_worker(shared: Arc<Shared>, state: Arc<ListenerState>, r#gen: u64) {
    loop {
        if shared.listen.generation.load(Ordering::SeqCst) != r#gen {
            break;
        }
        let addr = format!("{}:{}", state.spec.bind, state.spec.port);
        match TcpListener::bind(&addr) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                state.running.store(true, Ordering::SeqCst);
                *state.error.lock() = None;
                shared.log(&format!("Proxy listener started on {addr}"));
                // Wait on the listener's readiness, as the main listener
                // does, instead of polling accept every 100 ms (AR-06).
                let mut readiness = super::accept_wait::Readiness::new(&l).ok();
                let mut errors = super::accept_wait::AcceptErrors::default();
                loop {
                    if shared.listen.generation.load(Ordering::SeqCst) != r#gen {
                        break;
                    }
                    match l.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(webprobe_support::dns::socket_timeout(
                                webprobe_support::dns::read_timeout_ms(),
                            ));
                            let sh = shared.clone();
                            spawn_connection(sh, stream);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // A bounded wait, so a generation change is still
                            // seen; the fallback pause only when the poller
                            // is unavailable.
                            let woke = readiness
                                .as_mut()
                                .is_some_and(|wait| wait.wait(Duration::from_millis(100)).is_ok());
                            if !woke {
                                readiness = None;
                                webprobe_support::io_traits::fallback_pause(Duration::from_millis(
                                    100,
                                ));
                            }
                            continue;
                        }
                        Err(e) => errors.handle(&e, &|line| shared.log(line)),
                    }
                }
                state.running.store(false, Ordering::SeqCst);
            }
            Err(e) => {
                state.running.store(false, Ordering::SeqCst);
                *state.error.lock() = Some(e.to_string());
                shared.log(&format!("Proxy listener bind failed on {addr}: {e}"));
                webprobe_support::notice::toast(
                    webprobe_support::notice::Level::Error,
                    format!("Listener {addr} failed: {e}"),
                );
                // Wait for a configuration change before retrying.
                while shared.listen.generation.load(Ordering::SeqCst) == r#gen {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    state.running.store(false, Ordering::SeqCst);
}

/// Supervisor for the extra listeners: spawns workers for the current set and
/// lets them exit when the generation changes. The new ones start when the old
/// ones have ended: until then a port that is in both sets is taken, and the
/// listener on it would stay down.
pub fn start_extra_listeners(shared: Arc<Shared>) {
    webprobe_support::util::spawn_contained("net", move || {
        let mut spawned_gen = u64::MAX;
        let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
        loop {
            if shared.listen.generation.load(Ordering::SeqCst) != spawned_gen
                && !shared.listen.held.load(Ordering::SeqCst)
            {
                for worker in workers.drain(..) {
                    let _ = worker.join();
                }
                // Read again: the set may have changed meanwhile.
                let r#gen = shared.listen.generation.load(Ordering::SeqCst);
                spawned_gen = r#gen;
                let specs: Vec<Arc<ListenerState>> = shared.listen.all.lock().clone();
                for st in specs.into_iter().filter(|st| st.spec.enabled) {
                    let sh = shared.clone();
                    workers.push(webprobe_support::util::spawn_contained("net", move || {
                        listener_worker(sh, st, r#gen)
                    }));
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
}

/// Most client connections handled at once, across all listeners. Each one
/// is a thread; beyond this a flood (or a runaway client) would exhaust
/// threads and memory, so further connections get a 503 and are closed.
pub const MAX_CONNECTIONS: usize = 1024;

/// Handle a client connection on its own thread, within [`MAX_CONNECTIONS`].
pub fn spawn_connection(shared: Arc<Shared>, mut stream: TcpStream) {
    let admitted = stream_limit_check(&shared, &mut stream, MAX_CONNECTIONS);
    spawn_connection_limited(shared, admitted, stream);
}

/// Reserve a connection slot; on refusal answer 503 and say so.
pub fn stream_limit_check(shared: &Shared, stream: &mut TcpStream, limit: usize) -> bool {
    let taken = shared.conn.active.fetch_add(1, Ordering::SeqCst);
    if taken >= limit {
        shared.conn.active.fetch_sub(1, Ordering::SeqCst);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let body = "WebProbe: too many connections at once";
        let answer = format!(
            "HTTP/1.1 503 Service Unavailable\r\nX-WebProbe-Error: busy\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(answer.as_bytes());
        return false;
    }
    true
}

pub fn spawn_connection_limited(shared: Arc<Shared>, admitted: bool, stream: TcpStream) {
    if !admitted {
        shared.log(&format!(
            "Refused a connection: {MAX_CONNECTIONS} already open"
        ));
        return;
    }
    struct Slot(Arc<Shared>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.conn.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let counter = shared.clone();
    let spawned = webprobe_support::util::try_spawn_named("proxy-conn", move || {
        let _slot = Slot(shared.clone());
        handle_conn(shared, stream);
    });
    if spawned.is_err() {
        // The closure (and its slot) was never run.
        counter.conn.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The upstream target for a request on this connection: the listener's
/// redirect when one is set, otherwise the host the request names.
/// The listener port a client connection came in on (history "Listener
/// port"): the connection's own local port, read from the stream (an h2
/// stream carries its connection's), the main listener when the stream has
/// no address. Read from the connection, not a thread-local (chunk 0).
pub fn listener_port<S: ProxyIo + ?Sized>(stream: &S, shared: &Shared) -> u16 {
    stream
        .conn_addrs()
        .map(|(local, _)| local.port())
        .unwrap_or_else(|| shared.listen.proxy_port.load(Ordering::SeqCst))
}

/// Where the requests of a client's connection go (#2358).
#[derive(Clone, Copy)]
pub(super) struct Origin<'a> {
    /// The host of the client's CONNECT. None on a connection that is no
    /// tunnel, or of a client that knows of no proxy: each request says.
    pub host: Option<&'a str>,
    /// The port of the tunnel, or the one a Host header without one means.
    pub port: u16,
    pub https: bool,
}

impl Origin<'_> {
    /// The host and port this request goes to.
    pub fn target(&self, request: &util::HttpParts) -> (String, u16) {
        match self.host {
            Some(host) => (host.to_string(), self.port),
            None => request_target(request, self.port),
        }
    }

    /// What history needs of a request that is not sent on.
    fn annotations(&self, request: &[u8]) -> webprobe_support::ext::Annotations {
        webprobe_support::ext::Annotations {
            origin: Some(self.target(&util::parse_http(request))),
            ..Default::default()
        }
    }
}

pub fn upstream_target(shared: &Shared, listener: u16, host: &str, port: u16) -> (String, u16) {
    match shared.listen.redirects.lock().get(&listener) {
        Some(to) => to.applied(host, port),
        None => (host.to_string(), port),
    }
}

/// Whether the listener's redirect asks for TLS to the server, whatever the
/// client used ("Force use of TLS").
pub(super) fn redirect_forces_tls(shared: &Shared, listener: u16) -> bool {
    let redirects = shared.listen.redirects.lock();
    redirects.get(&listener).is_some_and(|to| to.force_tls)
}

/// Whether a request for `host:port` that came in on `stream` would be sent
/// to the very listener it came from, and so go round until the connections
/// run out.
fn leads_here<S: ProxyIo>(shared: &Shared, stream: &S, host: &str, port: u16) -> bool {
    let (host, port) = upstream_target(shared, listener_port(stream, shared), host, port);
    is_own_listener(shared, stream, &host, port)
}

/// Whether `host:port` is the listener `stream` came in on.
fn is_own_listener<S: ProxyIo>(shared: &Shared, stream: &S, host: &str, port: u16) -> bool {
    let Some((local, _)) = stream.conn_addrs() else {
        return false;
    };
    if port != local.port()
        || shared.upstream_for(host).kind != webprobe_upstream::upstream::UpstreamKind::None
    {
        return false;
    }
    let name = host.trim_start_matches('[').trim_end_matches(']');
    let wait = webprobe_support::dns::connect_timeout_ms();
    let here = local.ip().to_canonical();
    webprobe_support::dns::resolve(name, port, wait).is_ok_and(|addresses| {
        addresses.iter().any(|to| {
            let to = to.ip().to_canonical();
            to == here || to.is_unspecified()
        })
    })
}

/// The send context of a proxied request: the thread's own, with the
/// Proxy's keep-alive switch (Burp's `proxy.miscellaneous.use_http1_keep_alive`,
/// on by default) deciding connection reuse unless the context already
/// carries a choice. The other tools keep following the project's
/// `http.http1.enable_keep_alive`.
fn proxy_send_context(shared: &Shared) -> SendContext {
    let mut ctx = SendContext::capture();
    let misc = super::incoming_request_edits(shared);
    let keep = misc.use_http1_keep_alive;
    // HTTP/1.0 to the server needs an HTTP/1 connection.
    let want_h2 = misc.http10_to_server.then_some(false);
    match ctx.http2.as_mut() {
        Some(choice) => {
            if choice.want_h2.is_none() {
                choice.want_h2 = want_h2;
            }
            choice.reuse.h1.get_or_insert(keep);
            choice.reuse.h2.get_or_insert(keep);
            choice.reuse.client_header = !misc.set_connection_header_on_requests;
        }
        None => {
            ctx.http2 = Some(super::Http2Choice {
                want_h2,
                // As with no choice at all: no Connection header over HTTP/2.
                strip_connection: true,
                force_h2: false,
                force_h3: false,
                reuse: super::ConnReuse {
                    h1: Some(keep),
                    h2: Some(keep),
                    client_header: !misc.set_connection_header_on_requests,
                },
            });
        }
    }
    ctx
}

/// The narrow inbound guard at the forwarding boundary. A request whose
/// framing is ambiguous (see `strict_request::inbound_ambiguity`) gets
/// 400 and the connection closes before any upstream bytes are sent. The
/// bytes received go to history verbatim with the reason as the note.
fn refuse_ambiguous<W: ProxyIo>(
    shared: &Shared,
    client: &mut W,
    captured: &[u8],
    why: webprobe_primitives::strict_request::RequestFramingError,
    origin: Origin<'_>,
) {
    let body = "WebProbe: ambiguous request framing.";
    let resp = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let _ = client.write_all(&resp);
    let _ = client.flush();
    let ann = origin.annotations(captured);
    super::hist::record_entry_verbatim(
        shared,
        captured,
        Some(webprobe_support::body::Body::from(resp)),
        Some(format!("Rejected before forwarding: {why:?}")),
        origin.port,
        origin.https,
        listener_port(&*client, shared),
        false,
        &ann,
        false,
        Default::default(),
    );
    shared.log(&format!("Refused ambiguous request framing: {why:?}"));
}

/// An incomplete or malformed request is captured for history exactly as
/// received, with the reason, and never forwarded.
fn capture_unforwardable(
    shared: &Shared,
    listener: u16,
    bytes: &[u8],
    origin: Origin<'_>,
    why: &str,
) {
    if bytes.is_empty() {
        return;
    }
    let ann = origin.annotations(bytes);
    super::hist::record_entry_verbatim(
        shared,
        bytes,
        None,
        Some(why.to_string()),
        origin.port,
        origin.https,
        listener,
        false,
        &ann,
        false,
        Default::default(),
    );
    shared.log(&format!("Not forwarded: {why}"));
}

const INCOMPLETE: &str = "Incomplete request: the client closed before the message ended";
const MALFORMED: &str = "Malformed chunked request body";

/// Drop leftovers that are only CR, LF or space (a harmless trailing CRLF
/// after a body); they are not a request.
fn discard_blank(pending: &mut Vec<u8>) {
    if !pending.is_empty() && pending.iter().all(|b| matches!(b, b'\r' | b'\n' | b' ')) {
        pending.clear();
    }
}

pub fn handle_conn(shared: Arc<Shared>, stream: TcpStream) {
    let _ = stream.set_write_timeout(webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms(),
    ));
    let _ = stream.set_read_timeout(webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms(),
    ));
    let mut first = [0u8; 1];
    match stream.peek(&mut first) {
        Ok(1) if first[0] == TLS_HANDSHAKE => super::direct_tls::serve(shared, stream),
        Ok(1) => serve_plain(shared, stream, Vec::new(), None),
        // Closed, or silent for too long.
        _ => {}
    }
}

/// The type of a TLS record that starts a handshake: its first byte.
const TLS_HANDSHAKE: u8 = 0x16;

/// Cleartext request serving for direct proxy traffic and cleartext CONNECT
/// tunnels alike: pipelined requests under strict framing, intercept,
/// WebSocket upgrades. Bytes read past one request belong to the next
/// pipelined request: they are carried into the next read, not dropped or
/// forwarded unmanaged.
///
/// Where a request goes ([`Origin`], #2358): in a tunnel to the CONNECT
/// authority, else to the address in its request line, and only for a client
/// that knows of no proxy to its Host header. What the header says is part of
/// the message, and may be what is being tested. The request passes the same
/// admission, redirect, upstream and extension controls in a tunnel as out of
/// it. History records the origin the client asked for even when
/// a configured listener redirect transports the bytes elsewhere: the
/// redirect target is transport-only and never becomes the history host.
/// An extension-dropped request is not an origin exchange: it gets the
/// local drop page and no history entry; that policy is unchanged here.
/// There is no second-destination fallback after a failed send. This is
/// distinct from the opaque byte relay for tls_bypass hosts, which forwards to the
/// CONNECT authority without parsing inner traffic. The proxy has no
/// destination ACL beyond this explicit-proxy trust model; target scope
/// restricts scanner and other tool traffic, not proxy egress.
fn serve_plain(
    shared: Arc<Shared>,
    mut stream: TcpStream,
    mut pending: Vec<u8>,
    tunnel: Option<(String, u16)>,
) {
    let origin = Origin {
        host: tunnel.as_ref().map(|(host, _)| host.as_str()),
        port: tunnel.as_ref().map_or(80, |(_, port)| *port),
        https: false,
    };
    loop {
        discard_blank(&mut pending);
        let req = match read_client_request(&mut stream, &mut pending, body_limit(&shared)) {
            Ok(ReadOutcome::Message(r)) => r,
            Ok(ReadOutcome::Ambiguous(why, b)) => {
                refuse_ambiguous(&shared, &mut stream, &b, why, origin);
                // Unread request bytes would turn the close into a RST that
                // can cost the client the 400: FIN first, drain what is
                // already in flight, do not wait for more.
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_nonblocking(true);
                let mut sink = [0u8; 8192];
                while stream.read(&mut sink).map(|n| n > 0).unwrap_or(false) {}
                return;
            }
            Ok(ReadOutcome::TooLarge(b)) => {
                if !super::large_body::serve(&shared, &mut stream, &b, origin, &mut pending) {
                    continue;
                }
                let _ = stream.shutdown(std::net::Shutdown::Write);
                super::large_body::drain_client(&mut stream);
                return;
            }
            Ok(ReadOutcome::Incomplete(b)) => {
                capture_unforwardable(
                    &shared,
                    listener_port(&stream, &shared),
                    &b,
                    origin,
                    INCOMPLETE,
                );
                return;
            }
            Ok(ReadOutcome::Malformed(b)) => {
                capture_unforwardable(
                    &shared,
                    listener_port(&stream, &shared),
                    &b,
                    origin,
                    MALFORMED,
                );
                return;
            }
            Ok(ReadOutcome::Eof) | Err(_) => return,
        };
        let parts = util::parse_http(&req);

        if parts.method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = split_host_port(parts.path.trim(), 443);
            handle_connect_pending(shared, stream, host, port, pending);
            return;
        }

        let (req, req_state, received) = receive_request(&shared, &stream, req, origin);
        let Some(req) = req else { return };
        let is_ws = util::get_header(&parts.headers, "Upgrade")
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        let (host, port) = &received.own;
        if is_ws && !leads_here(&shared, &stream, host, *port) {
            // Early frames read past the upgrade head replay before the relay.
            let mut client = Preloaded::new(pending, stream);
            let to = SendTarget::new(host, *port, false);
            handle_websocket(&shared, &mut client, req, to);
            return;
        }
        // An extension drop page ends the exchange with Connection: close;
        // buffered pipelined follow-ups must not be served after it. Drain
        // anything already in flight so the client sees a clean FIN, not a
        // RST that could cost it the page.
        let port = origin.port;
        let received = Some(received);
        if upstream_and_deliver(&shared, &mut stream, req, port, false, req_state, received) {
            let _ = stream.shutdown(std::net::Shutdown::Write);
            pending.clear();
            // Drain bytes already delivered so the close is a clean FIN, not
            // a RST that could cost the client the page; do not wait for more.
            let _ = stream.set_nonblocking(true);
            let mut sink = [0u8; 8192];
            while stream.read(&mut sink).map(|n| n > 0).unwrap_or(false) {}
            return;
        }
        // Persistent connection: the response was complete and self-delimited
        // and both sides allow reuse, so the next request is read (bounded by
        // the idle read timeout), however the client segmented them.
    }
}

/// Plaintext rustls has decrypted but not yet handed out belongs to the next
/// pipelined request: move it into `pending` so the exchange loop sees it.
/// The reader only drains the internal buffer; it never touches the socket.
fn drain_tls_plaintext<S: Read + Write>(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, S>,
    pending: &mut Vec<u8>,
) {
    let mut reader = tls.conn.reader();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
}

/// Copy bytes both ways until both directions have closed (SSL pass-through
/// tunnel).
///
/// The sockets keep the read and write timeouts of a normal exchange, but in
/// a tunnel silence is not a failure: a push connection or an idle WebSocket
/// says nothing for minutes. While both directions are open a timeout only
/// means "nothing yet". Once one side has closed, the other gets one timeout
/// of silence to finish, so a peer that never closes does not hold the
/// tunnel. A peer that is gone without a word is found by TCP keep-alive.
pub fn relay_tunnel(client: &TcpStream, upstream: &mut TcpStream) {
    relay_tunnel_while(client, upstream, &|| true);
}

/// [`relay_tunnel`] that ends when the client sends something and `may_pass`
/// no longer holds. What the client sent then goes nowhere: it connects again
/// and is served by the rules of that moment.
fn relay_tunnel_while(client: &TcpStream, upstream: &mut TcpStream, may_pass: &dyn Fn() -> bool) {
    webprobe_support::io_traits::keep_alive(client);
    webprobe_support::io_traits::keep_alive(upstream);
    let up_reader = upstream.try_clone();
    let mut client_writer = match client.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut up_writer = match upstream.try_clone() {
        Ok(u) => u,
        Err(_) => return,
    };
    let mut client_reader = match client.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let one_ended = Arc::new(AtomicBool::new(false));
    let down_ended = one_ended.clone();
    let t = webprobe_support::util::spawn_contained("net", move || {
        if let Ok(mut up) = up_reader {
            copy_until_closed(&mut up, &mut client_writer, &down_ended, &|| true);
        }
        down_ended.store(true, Ordering::Release);
        let _ = client_writer.shutdown(std::net::Shutdown::Write);
    });
    let stopped = copy_until_closed(&mut client_reader, &mut up_writer, &one_ended, may_pass);
    one_ended.store(true, Ordering::Release);
    if stopped {
        // Both ways at once: this also ends the other thread's read.
        let _ = upstream.shutdown(std::net::Shutdown::Both);
        let _ = client.shutdown(std::net::Shutdown::Both);
    }
    let _ = up_writer.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    let _ = client.shutdown(std::net::Shutdown::Both);
}

/// One direction of [`relay_tunnel`]: copy until `from` ends, a socket
/// fails, or a wait that began after the other direction had ended runs out.
/// True when it ended because `may_pass` did not hold for what was read.
fn copy_until_closed(
    from: &mut impl Read,
    to: &mut impl Write,
    other_ended: &AtomicBool,
    may_pass: &dyn Fn() -> bool,
) -> bool {
    // Whether an I/O call that failed with `kind` is made again.
    let again = |kind: std::io::ErrorKind, last_wait: bool| match kind {
        std::io::ErrorKind::Interrupted => true,
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => !last_wait,
        _ => false,
    };
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let last_wait = other_ended.load(Ordering::Acquire);
        let n = match from.read(&mut buf) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(e) if again(e.kind(), last_wait) => continue,
            Err(_) => return false,
        };
        if !may_pass() {
            return true;
        }
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let last_wait = other_ended.load(Ordering::Acquire);
            match to.write(rest) {
                Ok(0) => return false,
                Ok(n) => rest = &rest[n..],
                Err(e) if again(e.kind(), last_wait) => {}
                Err(_) => return false,
            }
        }
    }
}

pub fn handle_connect(shared: Arc<Shared>, stream: TcpStream, host: String, port: u16) {
    handle_connect_pending(shared, stream, host, port, Vec::new());
}

/// [`handle_connect`] with bytes already read past the CONNECT head (the
/// start of the TLS handshake when the client did not wait for the 200).
pub fn handle_connect_pending(
    shared: Arc<Shared>,
    stream: TcpStream,
    host: String,
    port: u16,
    pending: Vec<u8>,
) {
    serve_tunnel(shared, stream, host, port, pending, Opened::ByConnect);
}

/// How a client came to speak TLS to the proxy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Opened {
    /// It sent CONNECT, and waits for the answer.
    ByConnect,
    /// It started TLS at once: it knows of no proxy, and an HTTP answer
    /// would not be read as one.
    Directly,
}

impl Opened {
    /// Answer CONNECT. False when the client is gone.
    fn answer(self, stream: &mut TcpStream, answer: &[u8]) -> bool {
        self == Self::Directly || stream.write_all(answer).is_ok()
    }
}

const TUNNEL_OPEN: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const TUNNEL_FAILED: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";

/// Serve a client that speaks, or is about to speak, to `host` on `port`.
/// `pending` is what was read from it already.
pub(super) fn serve_tunnel(
    shared: Arc<Shared>,
    mut stream: TcpStream,
    host: String,
    port: u16,
    pending: Vec<u8>,
    opened: Opened,
) {
    // SSL pass-through: matching hosts get a byte-relay tunnel, not MITM.
    let bypassed = super::tls_pass::passes(&shared.egress.tls_bypass.lock(), &host, port);
    let listener = stream.local_addr().map_or(0, |a| a.port());
    if bypassed || passes_out_of_scope(&shared, listener, &host, port) {
        // A client that knows of no proxy goes where the listener sends it,
        // and never back to the listener.
        let (to, to_port) = match opened {
            Opened::ByConnect => (host.clone(), port),
            Opened::Directly => upstream_target(&shared, listener, &host, port),
        };
        if opened == Opened::Directly && is_own_listener(&shared, &stream, &to, to_port) {
            shared.log(&format!(
                "TLS pass-through to {to}:{to_port} leads back to this listener; closed"
            ));
            return;
        }
        let config = shared.upstream_for(&to);
        // scope: TLS pass-through, no request can be seen
        let mut upstream = match webprobe_upstream::upstream::connect_target(&config, &to, to_port)
        {
            Ok(s) => s,
            Err(e) => {
                shared.log(&format!(
                    "pass-through connect to {to}:{to_port} failed: {e}"
                ));
                opened.answer(&mut stream, TUNNEL_FAILED);
                return;
            }
        };
        if !opened.answer(&mut stream, TUNNEL_OPEN) {
            return;
        }
        if !pending.is_empty() {
            // The client already sent the start of the TLS handshake.
            if upstream.write_all(&pending).is_err() {
                return;
            }
        }
        if bypassed {
            shared.log(&format!("TLS pass-through tunnel to {host}:{port}"));
            relay_tunnel(&stream, &mut upstream);
            return;
        }
        if first_pass(&shared, &host) {
            shared.log(&format!(
                "TLS pass-through tunnel to {host}:{port}: out of scope; later ones to this host are not listed"
            ));
        }
        relay_tunnel_while(&stream, &mut upstream, &|| {
            passes_out_of_scope(&shared, listener, &host, port)
        });
        return;
    }
    // A CONNECT tunnel is not always TLS: a ws:// or plain-HTTP client
    // tunnelled to a cleartext port sends a plain request. A TLS handshake
    // starts with record type 0x16; read-ahead bytes that are not one are
    // served as plain HTTP.
    let cleartext = pending.first().map(|first| *first != 0x16);
    let tunnel = (opened == Opened::ByConnect).then(|| (host.clone(), port));
    if cleartext == Some(true) {
        if !opened.answer(&mut stream, TUNNEL_OPEN) {
            return;
        }
        shared.log(&format!(
            "CONNECT tunnel to {host}:{port} carries cleartext; serving as plain HTTP"
        ));
        serve_plain(shared, stream, pending, tunnel);
        return;
    }
    let local_port = stream.local_addr().ok().map(|a| a.port());
    let config = match listener_tls_config(
        &shared,
        local_port.unwrap_or_else(|| shared.listen.proxy_port.load(Ordering::SeqCst)),
        &host,
        listener_supports_http2(&shared, local_port),
    ) {
        Ok(config) => config,
        Err(e) => {
            shared.log(&format!("HTTPS certificate for {host} failed: {e}"));
            opened.answer(&mut stream, TUNNEL_FAILED);
            return;
        }
    };
    if !opened.answer(&mut stream, TUNNEL_OPEN) {
        return;
    }
    // With no read-ahead bytes a cleartext tunneller speaks only after the
    // 200. Peek once: anything that is not a TLS handshake record (type
    // 0x16) is served as a plain request, the same as a direct connection.
    if cleartext.is_none() {
        let mut first = [0u8; 1];
        if matches!(stream.peek(&mut first), Ok(1)) && first[0] != 0x16 {
            shared.log(&format!(
                "CONNECT tunnel to {host}:{port} carries cleartext; serving as plain HTTP"
            ));
            serve_plain(shared, stream, Vec::new(), tunnel);
            return;
        }
    }
    let conn = match rustls::ServerConnection::new(config) {
        Ok(conn) => conn,
        Err(e) => {
            shared.log(&format!("HTTPS server setup for {host}:{port} failed: {e}"));
            return;
        }
    };
    if pending.is_empty() {
        serve_mitm_conn(shared, conn, stream, &host, port, opened);
    } else {
        // Handshake bytes read ahead replay before the socket is touched.
        serve_mitm_conn(
            shared,
            conn,
            Preloaded::new(pending, stream),
            &host,
            port,
            opened,
        );
    }
}

/// TLS pass through, "Automatically add entries on client TLS negotiation
/// failure": the client refused the handshake (a certificate it does not
/// trust or pin), so its next connection to `host` on `port` is tunnelled
/// untouched. Other ports of the host stay read.
fn pass_through_after_failure(shared: &Shared, host: &str, port: u16) {
    if !super::incoming_request_edits(shared).tls_pass_through_auto_add {
        return;
    }
    let mut hosts = shared.egress.tls_bypass.lock();
    if super::tls_pass::passes(&hosts, host, port) {
        return;
    }
    let line = super::tls_pass::line_for(host, port);
    hosts.push(line.clone());
    drop(hosts);
    shared.log(&format!(
        "{line} added to TLS pass through after a client TLS negotiation failure"
    ));
    shared.wake();
}

/// HTTPS interception over the negotiated TLS connection: HTTP/2 when the
/// client picked it by ALPN, otherwise one exchange per request, pipelined
/// requests included.
fn serve_mitm_conn<S: ProxyIo>(
    shared: Arc<Shared>,
    conn: rustls::ServerConnection,
    sock: S,
    host: &str,
    port: u16,
    opened: Opened,
) {
    let origin = Origin {
        host: (opened == Opened::ByConnect).then_some(host),
        port,
        https: true,
    };
    let mut tls = rustls::StreamOwned::new(conn, sock);
    // The client chose HTTP/2 by ALPN: serve the connection's streams.
    if let Err(e) = tls.conn.complete_io(&mut tls.sock)
        && tls.conn.is_handshaking()
        && e.kind() == std::io::ErrorKind::InvalidData
    {
        shared.log(&format!(
            "HTTPS client handshake for {host}:{port} failed: {e}"
        ));
        pass_through_after_failure(&shared, host, port);
        return;
    }
    if tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        serve_h2_client(shared, tls, host.to_string(), port, opened);
        return;
    }
    // Pipelined HTTPS requests: bytes past one request carry into the next.
    // Unlike handle_conn there is no peek for later packets here: a
    // non-blocking probe read could consume a partially arrived request.
    // Plaintext rustls has already decrypted is drained into `pending` after
    // every read instead: at the 8192-byte chunk boundary the first request
    // fills the last read exactly, and without the drain the next request
    // would sit inside rustls while the connection closes.
    let mut pending: Vec<u8> = Vec::new();
    let mut first_request = true;
    loop {
        discard_blank(&mut pending);
        let req = match read_client_request(&mut tls, &mut pending, body_limit(&shared)) {
            Ok(ReadOutcome::Message(req)) => req,
            Ok(ReadOutcome::Eof) => return,
            Ok(ReadOutcome::Ambiguous(why, b)) => {
                refuse_ambiguous(&shared, &mut tls, &b, why, origin);
                tls.conn.send_close_notify();
                let _ = tls.flush();
                return;
            }
            Ok(ReadOutcome::TooLarge(b)) => {
                if !super::large_body::serve(&shared, &mut tls, &b, origin, &mut pending) {
                    first_request = false;
                    drain_tls_plaintext(&mut tls, &mut pending);
                    continue;
                }
                tls.conn.send_close_notify();
                let _ = tls.flush();
                super::large_body::drain_client(&mut tls);
                return;
            }
            Ok(ReadOutcome::Incomplete(b)) => {
                capture_unforwardable(
                    &shared,
                    listener_port(&tls, &shared),
                    &b,
                    origin,
                    INCOMPLETE,
                );
                return;
            }
            Ok(ReadOutcome::Malformed(b)) => {
                capture_unforwardable(&shared, listener_port(&tls, &shared), &b, origin, MALFORMED);
                return;
            }
            Err(e) => {
                // An idle persistent connection timing out is not a failure.
                if first_request {
                    shared.log(&format!(
                        "HTTPS client handshake/request for {host}:{port} failed: {e}"
                    ));
                }
                return;
            }
        };
        first_request = false;
        drain_tls_plaintext(&mut tls, &mut pending);
        let (req, req_state, received) = receive_request(&shared, &tls, req, origin);
        let Some(req) = req else { return };
        let ws_parts = util::parse_http(&req);
        let is_ws = util::get_header(&ws_parts.headers, "Upgrade")
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        let (to, to_port) = received.own.clone();
        if is_ws && !leads_here(&shared, &tls, &to, to_port) {
            // Frames read past the upgrade head replay before the relay.
            let mut client = Preloaded::new(std::mem::take(&mut pending), tls);
            let to = SendTarget::new(&to, to_port, true);
            handle_websocket(&shared, &mut client, req, to);
            let mut tls = client.into_inner();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            return;
        }
        // An extension drop page ends the connection (Connection: close).
        let received = Some(received);
        if upstream_and_deliver(&shared, &mut tls, req, port, true, req_state, received) {
            break;
        }
    }
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

/// An HTTPS client that negotiated h2: every stream runs the proxy's
/// per-request pipeline (intercept, match and replace, extensions,
/// history, streaming) on its own thread; `h2_server` frames the results.
pub(super) fn serve_h2_client<S: ProxyIo>(
    shared: Arc<Shared>,
    mut tls: rustls::StreamOwned<rustls::ServerConnection, S>,
    host: String,
    port: u16,
    opened: Opened,
) {
    if tls.get_ref().set_nonblocking_io(true).is_err() {
        return;
    }
    shared.log(&format!("HTTP/2 client connection for {host}:{port}"));
    // One captured context for every stream: the same listener port, tool,
    // protocol choice and SNI the connection thread had (AR-04: the h2
    // stream threads no longer re-seed a single thread-local by hand).
    let stream_ctx = SendContext::capture();
    // The connection's addresses, for each stream's listener and client.
    let addrs = tls.get_ref().conn_addrs();
    let pipeline_shared = Arc::clone(&shared);
    let limit = body_limit(&shared);
    let handler: webprobe_h2::h2_server::Handler = Arc::new(
        move |req: Vec<u8>, mut out: webprobe_h2::h2_server::ResponseWriter| {
            let _context = stream_ctx.install();
            let mut io = H2Stream {
                out: &mut out,
                addrs,
            };
            let origin = Origin {
                host: (opened == Opened::ByConnect).then_some(host.as_str()),
                port,
                https: true,
            };
            let head = webprobe_support::util::find_head_end(&req).unwrap_or(req.len());
            if io.out.has_more_body() || req.len() - head > limit {
                // A stream has one request: nothing comes behind its body.
                let mut behind = Vec::new();
                super::large_body::serve(&pipeline_shared, &mut io, &req, origin, &mut behind);
                return;
            }
            // A reset or closed stream flips the writer's closed flag.
            let (req, state, received) = receive_request(&pipeline_shared, &io, req, origin);
            let Some(req) = req else { return };
            let received = Some(received);
            // h2 frames each stream independently; the close flag is h1-only.
            let _ =
                upstream_and_deliver(&pipeline_shared, &mut io, req, port, true, state, received);
        },
    );
    webprobe_h2::h2_server::serve_holding(&mut tls, limit, handler);
    tls.conn.send_close_notify();
    let _ = tls.get_ref().set_nonblocking_io(false);
    let _ = tls.flush();
}

/// The Proxy's response sink: a streaming response is written to the
/// client as it arrives, and kept for history in a bounded [`Tee`] when
/// "Store streaming responses" is on.
///
/// [`Tee`]: webprobe_support::streaming::Tee
pub struct ProxySink<'a, W: Read + Write> {
    client: &'a mut W,
    /// Interim responses are passed on.
    interim: bool,
    /// The proxy has told the client to go on (`tell_to_go_on`): the
    /// server's own `100 Continue` is the second one.
    told: bool,
    /// A request body that is still on its way from the client.
    upload: Option<&'a mut super::large_body::Upload>,
    url: String,
    settings: webprobe_support::streaming::StreamSettings,
    head: Option<Vec<u8>>,
    /// It streams for its size only (#1826).
    large: bool,
    tee: Option<webprobe_support::streaming::Tee>,
    wired: usize,
    complete: bool,
    client_gone: bool,
}

/// A streamed response, for history.
pub struct Streamed {
    head: Vec<u8>,
    message: webprobe_support::body::Body,
    note: String,
    stored: bool,
    large: bool,
    /// The whole response reached the client intact.
    clean: bool,
}

impl<'a, W: Read + Write> ProxySink<'a, W> {
    fn new(
        shared: &Shared,
        client: &'a mut W,
        request: &[u8],
        url: &str,
        upload: Option<&'a mut super::large_body::Upload>,
    ) -> Self {
        let head = webprobe_support::util::find_head_end(request).unwrap_or(request.len());
        let head = String::from_utf8_lossy(&request[..head]).to_ascii_lowercase();
        // An HTTP/1.0 client must not be sent one (RFC 9110 15.2).
        let old = head.lines().next().is_some_and(|l| l.ends_with("http/1.0"));
        ProxySink {
            client,
            interim: !old && super::interim::passes(shared),
            told: super::http_io::expects_continue(&head),
            upload,
            url: url.to_string(),
            settings: shared.streaming().lock().clone(),
            head: None,
            large: false,
            tee: None,
            wired: 0,
            complete: false,
            client_gone: false,
        }
    }

    /// From here on the response goes to the client as it arrives.
    fn begin(&mut self, head: &[u8]) {
        self.head = Some(head.to_vec());
        if self.settings.store {
            let mut tee = webprobe_support::streaming::Tee::new();
            tee.push(&if self.settings.strip_chunked {
                webprobe_support::streaming::unframed_head(head)
            } else {
                head.to_vec()
            });
            self.tee = Some(tee);
        }
    }

    /// The streamed response, when this one was streaming.
    fn finish(self) -> Option<Streamed> {
        let head = self.head?;
        let stored = self.tee.is_some();
        let (message, cut) = match self.tee {
            Some(t) => {
                let cut = t.truncated();
                (t.finish(), cut)
            }
            None => (
                webprobe_support::body::Body::from(webprobe_support::streaming::unframed_head(
                    &head,
                )),
                false,
            ),
        };
        let mut note = if self.large {
            LARGE_RESPONSE.to_string()
        } else {
            String::from("Streaming response")
        };
        if !stored {
            note.push_str(" (not stored)");
        } else if cut {
            note.push_str(" (stored copy cut at the size limit)");
        }
        if self.client_gone {
            note.push_str("; client closed it");
        } else if !self.complete {
            note.push_str("; ended early");
        }
        Some(Streamed {
            head,
            message,
            note,
            stored,
            large: self.large,
            clean: self.complete && !self.client_gone,
        })
    }
}

impl<W: Read + Write> webprobe_support::streaming::ResponseSink for ProxySink<'_, W> {
    fn send_body(
        &mut self,
        server: &mut dyn Write,
    ) -> Result<bool, webprobe_support::streaming::BodyError> {
        match self.upload.as_deref_mut() {
            Some(upload) => upload.pass_on(self.client, server),
            None => Ok(true),
        }
    }

    fn sends_body(&self) -> bool {
        self.upload.is_some()
    }

    /// RFC 9110 15.2: "A proxy MUST forward 1xx responses unless the proxy
    /// itself requested the generation of the 1xx response." Burp does so too,
    /// unless it is told to remove them.
    fn interim(&mut self, head: &[u8]) {
        let go_on = head
            .split(|b| *b == b' ')
            .nth(1)
            .is_some_and(|c| c.starts_with(b"100"));
        if !self.interim || (go_on && std::mem::take(&mut self.told)) {
            return;
        }
        // A client that is gone shows when the response is written.
        let sent = self
            .client
            .write_all(&super::tool_log::response_as_http1(head));
        let _ = sent.and_then(|()| self.client.flush());
    }

    fn head(&mut self, head: &[u8]) -> webprobe_support::streaming::BodyMode {
        if webprobe_support::streaming::decide(&self.url, head, &self.settings)
            == webprobe_support::streaming::Decision::Buffered
        {
            return webprobe_support::streaming::BodyMode::Buffer;
        }
        self.begin(head);
        webprobe_support::streaming::BodyMode::Stream
    }

    /// #1826: a body too large to hold goes on to the client all the same.
    /// History keeps its first part whatever the streaming settings say,
    /// which are about responses that do not end.
    fn oversized(&mut self, head: &[u8]) -> bool {
        self.large = true;
        self.settings.store = true;
        self.settings.strip_chunked = true;
        self.begin(head);
        true
    }

    fn streamed(&self) -> bool {
        self.head.is_some() || self.upload.as_ref().is_some_and(|u| u.started())
    }

    fn wire(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.wired += 1;
        // Without stripping, the stored copy is the body as it was framed.
        if !self.settings.strip_chunked
            && self.wired > 1
            && let Some(t) = self.tee.as_mut()
        {
            t.push(bytes);
        }
        let sent = self
            .client
            .write_all(bytes)
            .and_then(|()| self.client.flush());
        self.client_gone = sent.is_err();
        sent
    }

    fn payload(&mut self, bytes: &[u8]) {
        if self.settings.strip_chunked
            && let Some(t) = self.tee.as_mut()
        {
            t.push(bytes);
        }
    }

    fn end(&mut self, complete: bool) {
        self.complete = complete;
    }
}

/// The history note of a response that was too large to hold.
const LARGE_RESPONSE: &str = "Larger than 64 MB: passed on as it arrived";
const _: () = assert!(webprobe_codec::codec::MAX_BODY == 64 * 1024 * 1024);

/// A streaming response passes through unmodified, as in Burp, and so does
/// one too large to hold (`large`): say once per host and reason that
/// response interception, response match-and-replace or extension response
/// handlers did not apply to it.
pub fn report_stream_skips(shared: &Shared, asked: &Asked<'_>, head: &[u8], large: bool) {
    let host = asked.host;
    let mut reasons: Vec<&'static str> = Vec::new();
    if shared.intercept.on.load(Ordering::SeqCst) {
        let rules = shared.intercept.response_rules.lock().clone();
        if asked.state.hold_response || rules.hold(shared, head, asked) {
            reasons.push("response interception");
        }
    }
    if shared.mr.response.lock().iter().any(|r| r.enabled) {
        reasons.push("response match and replace rules");
    }
    if super::response_modification(shared).any() {
        reasons.push("response modification rules");
    }
    if super::incoming_request_edits(shared).connection_close_on_responses {
        reasons.push("Connection: close on responses");
    }
    if super::incoming_request_edits(shared).http10_to_client {
        reasons.push("HTTP/1.0 in responses to the client");
    }
    if !shared.ext_hooks.lock().active_hooks().is_empty() {
        reasons.push("extension response handlers");
    }
    let which = if large {
        "Responses over 64 MB"
    } else {
        "Streaming responses"
    };
    for reason in reasons {
        let skips: StreamSkips = shared.tool_state.get_or_insert();
        if skips
            .lock()
            .insert((format!("{which} from {host}"), reason))
        {
            shared.log(&format!(
                "{which} from {host} pass straight through: {reason} did not apply to them"
            ));
        }
    }
}

/// Whether the client's request leaves the connection open (RFC 9112 §9.3).
pub(crate) fn request_keeps_alive(req: &[u8]) -> bool {
    let parts = util::parse_http(req);
    let conn = util::get_header(&parts.headers, "Connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    if parts.first.trim_end().ends_with("HTTP/1.0") {
        conn.contains("keep-alive")
    } else {
        !conn.contains("close")
    }
}

/// A streamed response's head allows more requests after it: HTTP/1.1,
/// self-delimited (not read-until-close), no `Connection: close`.
pub(super) fn stream_head_reusable(head: &[u8], method: &str) -> bool {
    let parts = util::parse_http(head);
    if !parts.first.starts_with("HTTP/1.1") {
        return false;
    }
    let close = util::get_header(&parts.headers, "Connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);
    !close
        && !matches!(
            webprobe_codec::codec::response_body_kind(head, method),
            webprobe_codec::codec::BodyKind::UntilEof
        )
}

/// The proxy listener this connection arrived on, named as the Proxy
/// Listeners UI names it: the listener's configured bind address and port
/// ("127.0.0.1:8080"). The accepted socket's local address only says which
/// interface answered - for a wildcard listener (0.0.0.0) that is the
/// reached interface, not the shown bind - so the address comes from the
/// listener set, matched by port. The primary listener binds loopback, so
/// an unmatched port is "127.0.0.1:<port>". A stream with no socket of its
/// own falls back to the main listener's port (#880, #895 review); an
/// HTTP/2 stream carries its connection's addresses.
///
/// Two listeners can share a port on different binds: the one whose bind is
/// the address the connection reached wins, then a wildcard bind on that
/// port, then the first on the port (#897).
pub(crate) fn listener_name<S: ProxyIo>(stream: &S, shared: &Shared) -> String {
    let local = stream.conn_addrs().map(|(local, _)| local);
    let port = local
        .map(|a| a.port())
        .unwrap_or_else(|| shared.listen.proxy_port.load(Ordering::SeqCst));
    let reached = local.map(|a| a.ip().to_canonical());
    // The primary listener (always loopback) and the extra listeners, as
    // (bind, port); the primary is not in `listen.all` (#1095 review).
    let primary_port = shared.listen.proxy_port.load(Ordering::SeqCst);
    let binds: Vec<(String, u16)> = std::iter::once(("127.0.0.1".to_string(), primary_port))
        .chain(
            shared
                .listen
                .all
                .lock()
                .iter()
                .map(|l| (l.spec.bind.clone(), l.spec.port)),
        )
        .filter(|(_, p)| *p == port)
        .collect();
    // A bind's addresses: an IP literal as it is; a host name resolved the
    // way the listener's own bind resolved it (#1095 review).
    let bind_ips = |bind: &str| -> Vec<std::net::IpAddr> {
        match bind.parse::<std::net::IpAddr>() {
            Ok(ip) => vec![ip.to_canonical()],
            Err(_) => std::net::ToSocketAddrs::to_socket_addrs(&(bind, port))
                .map(|it| it.map(|a| a.ip().to_canonical()).collect())
                .unwrap_or_default(),
        }
    };
    let extras = || binds.iter().skip(usize::from(primary_port == port));
    reached
        .and_then(|ip| binds.iter().find(|(b, _)| bind_ips(b).contains(&ip)))
        .or_else(|| extras().find(|(b, _)| bind_ips(b).iter().any(|ip| ip.is_unspecified())))
        .or_else(|| extras().next())
        .map(|(b, p)| format!("{b}:{p}"))
        .unwrap_or_else(|| format!("127.0.0.1:{port}"))
}

/// The proxied client's IP address, the connection's peer, for
/// InterceptedHttpMessage.sourceIpAddress (#885). An HTTP/2 stream reports
/// its connection's peer; empty only when no address is known.
pub(crate) fn client_ip<S: ProxyIo>(stream: &S) -> String {
    stream
        .conn_addrs()
        .map(|(_, peer)| peer.ip().to_canonical().to_string())
        .unwrap_or_default()
}

/// The host InterceptedHttpMessage.destinationIpAddress resolves (#885):
/// the host the exchange really goes to, after a listener redirect. Empty
/// when an upstream proxy carries the exchange, since the proxy resolves
/// the target and WebProbe never learns the address.
pub(crate) fn destination_host(shared: &Shared, up_host: &str) -> String {
    match shared.upstream_for(up_host).kind {
        webprobe_upstream::upstream::UpstreamKind::None => up_host.to_string(),
        _ => String::new(),
    }
}

/// An HTTP/2 stream's writer with the addresses of the connection it runs
/// on, so the hooks see the same listener and client as on HTTP/1 (#1095
/// review).
struct H2Stream<'a> {
    out: &'a mut webprobe_h2::h2_server::ResponseWriter,
    addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
}

impl std::io::Read for H2Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.out.read(buf)
    }
}

impl std::io::Write for H2Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

impl ProxyIo for H2Stream<'_> {
    fn set_nonblocking_io(&self, nonblocking: bool) -> std::io::Result<()> {
        self.out.set_nonblocking_io(nonblocking)
    }
    fn peer_closed(&self) -> bool {
        self.out.peer_closed()
    }
    fn conn_addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        self.addrs
    }
}

/// #942: the request as it entered the proxy's rule chain, in history's
/// form, when what went on differs from it.
fn original_request(received: &[u8], sent: &[u8]) -> Option<webprobe_support::body::Body> {
    (received != sent).then(|| webprobe_codec::codec::normalize_request(received).into())
}

/// What the extensions' "received" proxy handlers made of a request before
/// interception (#1863).
pub struct Received {
    /// None when no handler ran.
    ann: Option<webprobe_support::ext::Annotations>,
    /// The request as it came, when a handler changed it.
    before: Option<Vec<u8>>,
    /// Match and replace has run: before interception, so that the user sees
    /// what it made of the request and has the last word (#2360).
    ruled: bool,
    /// Where it goes: what the client asked for ([`Origin`]), or the user
    /// with "Edit target". Another Host header does not move it, whoever
    /// writes it (#2358).
    own: (String, u16),
    dropped: bool,
}

impl Received {
    /// A request to this host and port that no handler has seen.
    pub(super) fn to(own: (String, u16)) -> Self {
        Received {
            ann: None,
            before: None,
            ruled: false,
            own,
            dropped: false,
        }
    }
}

/// A client's request up to the user's verdict: Burp's edits of incoming
/// requests, match and replace, the extensions' "received" handlers, then
/// interception, which follows what they decided. None for the request: the
/// user dropped it.
fn receive_request<S: ProxyIo>(
    shared: &Shared,
    stream: &S,
    req: Vec<u8>,
    origin: Origin<'_>,
) -> (Option<Vec<u8>>, ReqState, Received) {
    let arrived = super::incoming_request(shared, req);
    let own = origin.target(&util::parse_http(&arrived));
    let service = webprobe_support::ext::HttpService::new(&own.0, own.1, origin.https);
    let mut req = if is_own_page(shared, stream, &own.0, own.1) {
        arrived.clone()
    } else {
        request_rules_applied(shared, &own.0, own.1, origin.https, &arrived)
    };
    let changed = req != arrived;
    let mut received =
        extensions_receive(shared, stream, &service, &mut req).unwrap_or_else(|| Received::to(own));
    received.ruled = true;
    if changed {
        received.before = Some(arrived);
    }
    if received.dropped {
        return (Some(req), ReqState::default(), received);
    }
    let said = received.ann.as_ref();
    let decided = said.and_then(|ann| ann.intercept);
    let to = said.and_then(|ann| ann.service.clone()).unwrap_or(service);
    let alive = || !client_gone(stream);
    let (held, state, target) = super::hold_request(
        shared,
        req,
        &to,
        listener_port(stream, shared),
        decided,
        &alive,
    );
    if let Some((host, port)) = target {
        // The user has the last word, also over a handler's service.
        let (up_host, _) = upstream_target(shared, listener_port(stream, shared), &host, port);
        if let Some(ann) = &mut received.ann {
            ann.service = None;
            ann.destination_host = destination_host(shared, &up_host);
        }
        received.own = (host, port);
    }
    let req = match held {
        Ok(req) => Some(req),
        Err(dropped) => {
            keep_dropped(shared, stream, &dropped, origin, &received);
            None
        }
    };
    (req, state, received)
}

/// History's note for a `what` that interception held and did not pass on.
fn held_back<S: ProxyIo>(what: &str, client: &S) -> String {
    if client_gone(client) {
        format!("{what} held in interception when the client closed the connection")
    } else {
        format!("{what} dropped in interception")
    }
}

/// The history row of a request that was held and dropped, as Burp keeps
/// one: it was not sent.
fn keep_dropped<S: ProxyIo>(
    shared: &Shared,
    stream: &S,
    dropped: &[u8],
    origin: Origin<'_>,
    received: &Received,
) {
    let (host, port) = &received.own;
    if is_own_page(shared, stream, host, *port) {
        return;
    }
    let listener = listener_port(stream, shared);
    let mut ann = received.ann.clone().unwrap_or_else(|| {
        let (up_host, _) = upstream_target(shared, listener, host, *port);
        proxy_annotations(shared, stream, &up_host)
    });
    ann.origin = Some(received.own.clone());
    let before = received.before.as_deref();
    record(
        shared,
        dropped,
        None,
        Some(held_back("Request", stream)),
        origin.port,
        origin.https,
        listener,
        false,
        &ann,
        Originals {
            req: before.and_then(|before| original_request(before, dropped)),
            ..Default::default()
        },
    );
}

/// Whether the proxy answers a request for this host itself.
fn is_own_page<S: ProxyIo>(shared: &Shared, stream: &S, host: &str, port: u16) -> bool {
    ["webprobe", "burpsuite"]
        .iter()
        .any(|own| host.eq_ignore_ascii_case(own))
        || leads_here(shared, stream, host, port)
}

/// Run the "received" proxy handlers. None when no extension is on, and for
/// what they do not see here: the proxy's own pages, and a WebSocket upgrade,
/// whose handlers run with the handshake.
fn extensions_receive<S: ProxyIo>(
    shared: &Shared,
    stream: &S,
    service: &webprobe_support::ext::HttpService,
    req: &mut Vec<u8>,
) -> Option<Received> {
    if shared.ext_hooks.lock().active_hooks().is_empty() {
        return None;
    }
    let (host, port) = (&service.host, service.port);
    let parts = util::parse_http(req);
    let upgrade = util::get_header(&parts.headers, "Upgrade");
    if upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || is_own_page(shared, stream, host, port)
    {
        return None;
    }
    let (up_host, _) = upstream_target(shared, listener_port(stream, shared), host, port);
    let mut ann = proxy_annotations(shared, stream, &up_host);
    ann.received = true;
    let before = req.clone();
    let passed = shared.ext_request_received(service, &path_of(&parts), req, &mut ann);
    Some(Received {
        ann: Some(ann),
        before: (before != *req).then_some(before),
        ruled: false,
        own: (host.clone(), port),
        dropped: !passed,
    })
}

/// What the proxy hooks are told of an exchange: the listener it came in on
/// (#880), the client, and where it really goes, after a listener redirect
/// (#885).
fn proxy_annotations<S: ProxyIo>(
    shared: &Shared,
    stream: &S,
    up_host: &str,
) -> webprobe_support::ext::Annotations {
    webprobe_support::ext::Annotations {
        listener: listener_name(stream, shared),
        source_ip: client_ip(stream),
        destination_host: destination_host(shared, up_host),
        split_stages: true,
        ..Default::default()
    }
}

/// Send a request that passed interception on its way and give the client the
/// answer. `received`: what the "received" handlers made of it, None when
/// they did not run. True when the client's connection is to be closed.
pub fn upstream_and_deliver<S: ProxyIo>(
    shared: &Shared,
    stream: &mut S,
    req: Vec<u8>,
    default_port: u16,
    use_tls: bool,
    req_state: ReqState,
    received: Option<Received>,
) -> bool {
    let origin = (default_port, use_tls);
    deliver(shared, stream, req, origin, req_state, received, None)
}

/// [`upstream_and_deliver`]; with an `upload`, `req` is the head alone and
/// the body is still on its way from the client (#1826).
pub(super) fn deliver<S: ProxyIo>(
    shared: &Shared,
    stream: &mut S,
    req: Vec<u8>,
    (default_port, use_tls): (u16, bool),
    req_state: ReqState,
    received: Option<Received>,
    mut upload: Option<&mut super::large_body::Upload>,
) -> bool {
    let (received_ann, before, own, dropped, ruled) = match received {
        Some(r) => (r.ann, r.before, Some(r.own), r.dropped, r.ruled),
        None => (None, None, None, false, false),
    };
    // The request as it came, for history's original.
    let arrived: &[u8] = before.as_deref().unwrap_or(&req);
    let was_edited = req_state.edited;
    let client_keeps = request_keeps_alive(&req);
    let parts = util::parse_http(&req);
    let (host, port) = own.unwrap_or_else(|| request_target(&parts, default_port));

    // Burp's "Show response in browser" / "Request in browser" URLs, under
    // http://webprobe and with a random name.
    let web_interface = !incoming_request_edits(shared).disable_web_interface;
    if !web_interface
        && (host.eq_ignore_ascii_case("webprobe") || host.eq_ignore_ascii_case("burpsuite"))
    {
        // Said once a run: a browser asks for the page, its icon and more.
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, Ordering::SeqCst) {
            shared.log(&format!(
                "The web interface is disabled (Proxy settings): {host} is not answered here"
            ));
        }
    }
    if web_interface
        && host.eq_ignore_ascii_case("webprobe")
        && let Some(resp) = browser_link_response(shared, &path_of(&parts))
    {
        let _ = stream.write_all(&super::tool_log::response_as_http1(&resp));
        let _ = stream.flush();
        shared.log("Served a stored message for the browser");
        return true;
    }
    // The proxy's own address is answered as its name is.
    let own_address = leads_here(shared, stream, &host, port);
    if own_address && !web_interface {
        let page = super::error_page::error_response(
            super::error_page::NO_RESPONSE,
            !parts.method.eq_ignore_ascii_case("HEAD"),
        );
        let _ = stream.write_all(&page);
        let _ = stream.flush();
        shared.log(&format!(
            "{host}:{port} is this proxy's own address: the request was not sent"
        ));
        return true;
    }
    // Burp answers `http://burpsuite` itself: the browser must already be
    // proxying through the listener, and the page it returns is where the CA
    // certificate is downloaded. WebProbe does the same at http://webprobe.
    if web_interface
        && let Some(resp) = webprobe_setup_page::setup_page::local_response(
            if own_address { "webprobe" } else { &host },
            &path_of(&parts),
            shared.listen.proxy_port.load(Ordering::SeqCst),
            shared.mitm.ca_pem(),
            &shared.mitm.ca_der(),
        )
    {
        let _ = stream.write_all(&resp);
        let _ = stream.flush();
        let status = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        // Not recorded: Burp keeps http://burpsuite out of Proxy history and
        // the scanner (live 52685: history stays empty, live audit 0 issues).
        shared.log(&format!(
            "Served the local setup page for {host} -> {status}"
        ));
        return true;
    }
    // "Request in browser": the stored request goes out in place of the
    // browser's, or the browser's with the stored cookies.
    let repeated = apply_repeat_session(shared, &req, &host, port, use_tls);
    let parts = repeated.as_deref().map_or(parts, util::parse_http);
    let req_in: &[u8] = repeated.as_deref().unwrap_or(&req);
    // Match and replace ran before interception (`receive_request`, #2360),
    // except for a stored request that has just taken the browser's place and
    // one whose body is still on its way. Session rules come after it, and
    // neither sees a request an extension dropped on arrival.
    let ruled = ruled && repeated.is_none();
    let came_in_on = listener_port(&*stream, shared);
    let (up_host, up_port) = upstream_target(shared, came_in_on, &host, port);
    let mut ann = received_ann.unwrap_or_else(|| proxy_annotations(shared, stream, &up_host));
    ann.origin = Some((host.clone(), port));
    // A request that a rule stopped never went upstream. History says so, and
    // the connection is closed: it may be out of step with what follows.
    let stopped = |request: &[u8], why: String, ann: &webprobe_support::ext::Annotations| {
        shared.log(&why);
        record(
            shared,
            request,
            None,
            Some(why),
            default_port,
            use_tls,
            came_in_on,
            was_edited,
            ann,
            Originals {
                req: original_request(arrived, request),
                ..Default::default()
            },
        );
    };
    let session = if dropped {
        Ok(req_in.to_vec())
    } else {
        apply_session_rules_at(shared, req_in, (&host, port, use_tls))
    };
    let req_session = match session {
        Ok(request) => request,
        Err(error) => {
            stopped(req_in, error.0, &ann);
            return true;
        }
    };
    // #939: with "Only apply to in-scope items", out-of-scope traffic
    // passes both rule lists untouched.
    let mr_on = !dropped && mr_applies(shared, &host, port, use_tls, &req_session);
    let mut req_out = if dropped || ruled {
        req_session.clone()
    } else {
        request_rules_applied(shared, &host, port, use_tls, &req_session)
    };
    // #2025: a "sign request" rule for the Proxy signs what the session
    // rules and match and replace have left.
    if !dropped {
        match sign_proxied_at(shared, &req_out, (&host, port, use_tls)) {
            Ok(Some(signed)) => req_out = signed,
            Ok(None) => {}
            Err(error) => {
                // Not sent unsigned.
                stopped(&req_out, error.0, &ann);
                return true;
            }
        }
    }
    // The "to be sent" hooks run after the built-in chain (session rules,
    // M&R); the "received" ones ran before interception.
    // Burp returns a local HTML error page when an extension drops a request;
    // this is not an origin success, and must not initiate an upstream request.
    let own_service = webprobe_support::ext::HttpService::new(&host, port, use_tls);
    let service = ann.service.clone().unwrap_or_else(|| own_service.clone());
    if service != own_service {
        ann.destination_host = destination_host(shared, &service.host);
    }
    let proxied = !dropped
        && shared.ext_handle_request(
            &service,
            &parts.method,
            &path_of(&parts),
            &mut req_out,
            &mut ann,
        );
    // Where a proxy handler sent it (#1863), else its own server or what the
    // listener redirects to. As with a redirect, history shows the request's
    // own host.
    let service = ann.service.clone().unwrap_or_else(|| own_service.clone());
    let moved = service != own_service;
    let (up_host, up_port) = if moved {
        (service.host.clone(), service.port)
    } else {
        (up_host, up_port)
    };
    if moved && is_own_listener(shared, stream, &up_host, up_port) {
        let page = super::error_page::error_response(
            super::error_page::NO_RESPONSE,
            !parts.method.eq_ignore_ascii_case("HEAD"),
        );
        let _ = stream.write_all(&page);
        let _ = stream.flush();
        shared.log(&format!(
            "An extension sent {host}:{port} to this proxy's own address: the request was not sent"
        ));
        return true;
    }
    // #831, #1383: "Drop all out-of-scope requests", as Burp 2026.7.1 does
    // it (qa/burp-captures-2026-12-09/scope-drop/): the proxy handlers see
    // the request, then it is dropped. No HTTP handler runs, nothing goes
    // upstream, the client gets the "No response received from remote
    // server." page and Proxy history keeps the request without a
    // response. A proxy handler's own answer does not reach the client.
    if let Some(why) = super::out_of_scope::proxied_drop(
        shared,
        came_in_on,
        service.secure,
        &service.host,
        service.port,
        &req_out,
    ) {
        let page = super::error_page::error_response(
            super::error_page::NO_RESPONSE,
            !parts.method.eq_ignore_ascii_case("HEAD"),
        );
        let _ = stream.write_all(&page);
        let _ = stream.flush();
        record(
            shared,
            &req_out,
            None,
            None,
            default_port,
            use_tls,
            listener_port(&*stream, shared),
            was_edited,
            &ann,
            Originals {
                req: original_request(arrived, &req_out),
                resp: None,
                timing: None,
            },
        );
        shared.log(&why);
        return true;
    }
    if !proxied {
        // An HTTP handler's spoof: the browser gets the handler's response
        // byte for byte, nothing goes upstream, and no response rule, hook
        // or interception runs on it (Burp 2026.7,
        // qa/burp-captures-2026-12-09/spoof/).
        if let Some(spoofed) = ann.spoofed_response.take() {
            // One taken from an HTTP/2 exchange says so in its status line.
            let _ = stream.write_all(&super::tool_log::response_as_http1(&spoofed));
            let _ = stream.flush();
            record(
                shared,
                &req_out,
                Some(spoofed),
                None,
                default_port,
                use_tls,
                listener_port(&*stream, shared),
                was_edited,
                &ann,
                Originals {
                    req: original_request(arrived, &req_out),
                    resp: None,
                    timing: None,
                },
            );
            shared.log(&format!(
                "Answered {} {host}:{port}{} with a response an extension supplied",
                parts.method,
                path_of(&parts)
            ));
            return true;
        }
        // Burp's error page (HEAD gets the headers only), and the request
        // stays in Proxy history without a response (golden montoya-proxy).
        let page = super::error_page::error_response(
            super::error_page::REQUEST_DROPPED,
            !parts.method.eq_ignore_ascii_case("HEAD"),
        );
        let _ = stream.write_all(&page);
        let _ = stream.flush();
        record(
            shared,
            &req_out,
            None,
            None,
            default_port,
            use_tls,
            listener_port(&*stream, shared),
            was_edited,
            &ann,
            Originals {
                req: original_request(arrived, &req_out),
                resp: None,
                timing: None,
            },
        );
        shared.log("Request dropped by an extension hook");
        return true;
    }
    // The extension HTTP handlers run after the proxy handlers, on the
    // request as it goes out: Proxy history keeps it as the proxy stage left
    // it (golden montoya-http-handlers: history shows neither the handlers'
    // request edits nor an edited flag for them).
    let req_hist = req_out.clone();
    if !shared.ext_handle_http_request("Proxy", &service, &mut req_out, &mut ann) {
        let page = match ann.spoofed_response.take() {
            Some(spoofed) => spoofed,
            None => super::error_page::error_response(
                super::error_page::REQUEST_DROPPED,
                !parts.method.eq_ignore_ascii_case("HEAD"),
            ),
        };
        let _ = stream.write_all(&page);
        let _ = stream.flush();
        record(
            shared,
            &req_hist,
            None,
            None,
            default_port,
            use_tls,
            listener_port(&*stream, shared),
            was_edited,
            &ann,
            Originals {
                req: original_request(arrived, &req_hist),
                resp: None,
                timing: None,
            },
        );
        shared.log("Request answered by an extension's HTTP handler");
        return true;
    }
    let url = history_host(&HistEntry {
        host: host.clone(),
        port,
        https: use_tls,
        ..Default::default()
    }) + &path_of(&parts);
    let mut context = proxy_send_context(shared);
    if let Some(upload) = upload.as_deref_mut() {
        if !upload.fits(&req_out) {
            let needs = "a rule that changes the length header";
            let origin = Origin {
                host: Some(&host),
                port,
                https: use_tls,
            };
            super::large_body::refuse_request(shared, stream, &req, origin, needs);
            return true;
        }
        upload.keep_under(&req_hist, body_limit(shared));
        // HTTP/2 and HTTP/3 sends take a body whole.
        if let Some(choice) = context.http2.as_mut() {
            choice.want_h2 = Some(false);
        }
    }
    // A streaming response (Burp's rule, `streaming::decide`) goes to the
    // client as it arrives, straight from the response reader.
    let mut sink = ProxySink::new(shared, stream, &req, &url, upload.as_deref_mut());
    // Proxy > Miscellaneous: HTTP/1.0 in requests to the server. Only the
    // bytes on the wire change; history and the hooks keep the request.
    let wire_req = if super::incoming_request_edits(shared).http10_to_server {
        std::borrow::Cow::Owned(super::request_as_http10(&req_out))
    } else {
        std::borrow::Cow::Borrowed(&req_out[..])
    };
    if moved {
        // The name the client asked for is not this server's.
        context.sni = None;
        let to = service.origin();
        shared.log(&format!("An extension sent {host}:{port} to {to}"));
    }
    let secure = service.secure || (!moved && redirect_forces_tls(shared, came_in_on));
    let up = send_to(
        shared,
        &context,
        SendTarget::new(&up_host, up_port, secure),
        &wire_req,
        Some(&mut sink),
    );
    // The outer exchange's own outcome, returned with it: hooks,
    // interception and nested sends cannot change it.
    let exchange_reusable = up.reusable;
    let up_timing = up.timing;
    let interim = up.interim;
    let streamed = sink.finish();
    // History has the first part of an upload, in both forms when nothing
    // changed the request.
    let stored = upload.map(|upload| {
        let (request, note) = upload.stored();
        ann.notes = note;
        request
    });
    let (arrived, req_hist): (&[u8], &[u8]) = match stored.as_deref() {
        Some(stored) if arrived == req_hist => (stored, stored),
        Some(stored) => (arrived, stored),
        None => (arrived, &req_hist[..]),
    };
    let asked = Asked {
        host: &host,
        port,
        https: use_tls,
        listener_port: came_in_on,
        method: &parts.method,
        url: &url,
        request: req_hist,
        state: req_state,
    };
    if let Some(done) = streamed {
        // Whether the client's connection stays: by the head it was given.
        let given = super::tool_log::response_as_http1(&done.head);
        let reusable = client_keeps
            && done.clean
            && exchange_reusable
            && super::conn_reuse::response_headers_allow_reuse(&given)
            && stream_head_reusable(&given, &parts.method);
        report_stream_skips(shared, &asked, &done.head, done.large);
        let status = util::parse_http(&done.head)
            .first
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let id = record_entry(
            shared,
            req_hist,
            Some(done.message),
            Some(done.note),
            default_port,
            use_tls,
            listener_port(&*stream, shared),
            was_edited,
            &ann,
            done.stored,
            // #942: a streamed response goes out as it arrives; only the
            // request side can have been rewritten.
            Originals {
                req: original_request(arrived, req_hist),
                resp: None,
                timing: up_timing,
            },
        );
        super::interim::keep(shared, id, &interim);
        shared.log(&format!(
            "Streamed {} {host}:{port}{} -> {status}",
            parts.method,
            path_of(&parts)
        ));
        return !reusable;
    }
    // A server that closes without a byte gave no response: over plain HTTP
    // that reads as an empty one. The client is told, as for any other
    // failure, and history has no response (#1455).
    let (answer, error) = match up.resp {
        Some(resp) if resp.is_empty() => {
            let why = if interim.is_empty() {
                "the server closed the connection without a response"
            } else {
                "the server closed the connection after an interim response, without a final one"
            };
            (None, Some(up.error.unwrap_or_else(|| why.into())))
        }
        answer => (answer, up.error),
    };
    match answer {
        Some(resp) => {
            // Authoritative outcome says the exchange did not end cleanly:
            // say why in the history note, and keep the wire bytes (original
            // framing declaration) instead of the normalized display copy.
            let incomplete_note = if exchange_reusable {
                None
            } else {
                webprobe_codec::codec::response_incompleteness(&resp, &parts.method)
            };
            // Rules, hooks and interception may edit what the client gets;
            // the incomplete record keeps the bytes as received.
            let received = incomplete_note.is_some().then(|| resp.clone());
            super::rule_auth::proxied(shared, &req_out, &resp);
            // Proxy > Miscellaneous "Unpack gzip / deflate in responses":
            // a complete response is unpacked before anything reads it.
            let resp = if incomplete_note.is_none()
                && super::incoming_request_edits(shared).unpack_responses
                && let Some(unpacked) = super::unpacked_response(&resp)
            {
                unpacked
            } else {
                resp
            };
            let resp_rules = shared.mr.response.lock().clone();
            // The extension HTTP handlers see the response first; what they
            // make of it is the server's response for the proxy stage and
            // for history's original (golden montoya-http-handlers).
            let mut resp = resp;
            shared.ext_handle_http_response("Proxy", &service, &req_out, &mut resp, &mut ann);
            // #942: the response as the server sent it, kept for history
            // when rules, hooks or interception change what the client gets.
            let upstream = resp;
            let mut resp = if mr_on {
                resp_rules.apply_in(
                    &upstream,
                    &webprobe_analysis::rules::MessageContext {
                        host: &host,
                        port,
                        secure: use_tls,
                        request: Some(&req_out),
                    },
                )
            } else {
                upstream.clone()
            };
            // Proxy > Response modification rules, after match and replace
            // (Burp's order between the two was not measured).
            let response_mod = super::response_modification(shared);
            if response_mod.any() {
                resp = response_mod.apply(&resp);
            }
            if super::incoming_request_edits(shared).connection_close_on_responses {
                resp = super::conn_reuse::set_connection(&resp, "close");
            }
            if super::incoming_request_edits(shared).http10_to_client {
                resp = super::response_as_http10(&resp);
            }
            // What was decided about the request is not about its response.
            ann.intercept = None;
            if !shared.ext_handle_response(
                &service,
                &parts.method,
                &path_of(&parts),
                &req_out,
                &mut resp,
                &mut ann,
            ) {
                // Burp's error page goes to the client; history keeps the
                // response as the server sent it (golden montoya-proxy).
                let page = super::error_page::error_response(
                    super::error_page::RESPONSE_DROPPED,
                    !parts.method.eq_ignore_ascii_case("HEAD"),
                );
                let _ = stream.write_all(&page);
                let _ = stream.flush();
                let id = record(
                    shared,
                    req_hist,
                    Some(upstream),
                    None,
                    default_port,
                    use_tls,
                    listener_port(&*stream, shared),
                    was_edited,
                    &ann,
                    Originals {
                        req: original_request(arrived, req_hist),
                        resp: None,
                        timing: up_timing,
                    },
                );
                super::interim::keep(shared, id, &interim);
                shared.log("Response dropped by an extension hook");
                return true;
            }
            let Some(resp) = intercept_response(shared, resp, &asked, ann.intercept, &|| {
                !client_gone(&*stream)
            }) else {
                // The server has answered: history keeps what it sent, as
                // for a response an extension dropped.
                let mut note = held_back("Response", &*stream);
                if let Some(incomplete) = incomplete_note {
                    note = format!("{incomplete}; {note}");
                }
                let id = record(
                    shared,
                    req_hist,
                    Some(received.unwrap_or(upstream)),
                    Some(note),
                    default_port,
                    use_tls,
                    came_in_on,
                    was_edited,
                    &ann,
                    Originals {
                        req: original_request(arrived, req_hist),
                        resp: None,
                        timing: up_timing,
                    },
                );
                super::interim::keep(shared, id, &interim);
                return true;
            };
            let status = util::parse_http(&resp)
                .first
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            // What is kept says HTTP/2 for a server that spoke it (#2077);
            // the client gets HTTP/1.1, which a stream of an HTTP/2 client
            // takes as well.
            let wire = super::tool_log::response_as_http1(&resp);
            let wrote = stream.write_all(&wire).is_ok() && stream.flush().is_ok();
            // The client connection stays open only when the upstream read
            // proved a complete self-delimited response (authoritative
            // outcome), the headers allow it, and the bytes actually sent
            // are self-consistent too (rules or extensions may have edited
            // them): a truncated, interim-only or read-until-close response
            // closes the client.
            let reusable = wrote
                && client_keeps
                && exchange_reusable
                && super::conn_reuse::response_headers_allow_reuse(&wire)
                && stream_head_reusable(&wire, &parts.method)
                && webprobe_codec::codec::body_complete(&wire, &parts.method);
            drop(wire);
            let orig_req = original_request(arrived, req_hist);
            let id = if let Some(received) = received {
                // An incomplete exchange keeps the wire bytes as received:
                // they are the evidence, whatever rules, hooks or
                // interception changed on the way to the client
                // (pipeline_matrix: response_edits_do_not_rewrite_incomplete_response_evidence).
                // The received bytes are already the server's message, so
                // there is no separate response original.
                record_entry(
                    shared,
                    req_hist,
                    Some(webprobe_support::body::Body::from(received)),
                    incomplete_note,
                    default_port,
                    use_tls,
                    listener_port(&*stream, shared),
                    was_edited,
                    &ann,
                    true,
                    Originals {
                        req: orig_req,
                        resp: None,
                        timing: up_timing,
                    },
                )
            } else {
                let orig_resp = (resp != upstream).then(|| {
                    webprobe_support::body::Body::from(webprobe_codec::codec::normalize_response(
                        &upstream,
                    ))
                });
                record(
                    shared,
                    req_hist,
                    Some(resp),
                    None,
                    default_port,
                    use_tls,
                    listener_port(&*stream, shared),
                    was_edited,
                    &ann,
                    Originals {
                        req: orig_req,
                        resp: orig_resp,
                        timing: up_timing,
                    },
                )
            };
            super::interim::keep(shared, id, &interim);
            shared.log(&format!(
                "Proxied {} {host}:{port}{} -> {}{}",
                parts.method,
                path_of(&parts),
                status,
                if use_tls {
                    " via HTTPS interception"
                } else {
                    ""
                }
            ));
            return !reusable;
        }
        None => {
            let err = error.clone().unwrap_or_default();
            // proxy.miscellaneous.suppress_burp_error_messages_in_browser:
            // the connection just closes.
            if !super::incoming_request_edits(shared).suppress_error_messages {
                let msg = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nWebProbe: upstream failed: {err}"
                );
                let _ = stream.write_all(msg.as_bytes());
            }
            let note = error.unwrap_or_else(|| "failed".into());
            let id = record(
                shared,
                req_hist,
                None,
                Some(note),
                default_port,
                use_tls,
                listener_port(&*stream, shared),
                was_edited,
                &ann,
                Originals {
                    req: original_request(arrived, req_hist),
                    resp: None,
                    timing: None,
                },
            );
            super::interim::keep(shared, id, &interim);
            shared.log(&format!("Proxy error for {host}:{port}: {err}"));
        }
    }
    true
}
