//! How requests leave the proxy: upstream settings and rules, TLS bypass, client certificates, trust roots and the connection pools.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct EgressState {
    /// Upstream direct/HTTP/SOCKS routing configuration.
    pub upstream: Mutex<webprobe_upstream::upstream::UpstreamConfig>,
    /// Per-destination upstream proxy rules, checked before `upstream`.
    pub rules: Mutex<Vec<webprobe_upstream::upstream::UpstreamRule>>,
    /// Hosts whose HTTPS traffic is passed through without MITM (SSL pass-through).
    /// Exact names or `*.example.com` wildcards.
    pub tls_bypass: Mutex<Vec<String>>,
    /// Client certificates presented to upstream servers (mTLS), matched by host.
    pub client_certs: Mutex<Vec<ClientCertRule>>,
    /// Held for writing while the client-certificate list is rebuilt in
    /// more than one step (a settings reset: install, then the kept keys go
    /// back in, #1112); a connection's lookup holds it for reading, so it
    /// sees the list before or after, never half-way.
    pub client_certs_publish: webprobe_support::sync::RwLock<()>,
    /// Save client-certificate private keys inside the project file (off by
    /// default, issue #571).
    pub embed_client_keys: AtomicBool,
    /// Trusted roots for upstream TLS (also used to build client-cert configs).
    pub tls_roots: Mutex<rustls::RootCertStore>,
    pub tls_upstream: Arc<rustls::ClientConfig>,
    /// Idle upstream HTTP/1 connections by (host, port): plain and TLS.
    pub pool: Mutex<IdleConns>,
    pub tls_pool: Mutex<IdleConns>,
    /// The HTTP/2 upstream connections, each shared by the requests sent
    /// to its server (see [`H2Pool`]).
    pub(crate) h2_pool: Mutex<H2Pool>,
    /// A request is done opening an HTTP/2 connection: those that waited
    /// for it look at the pool again.
    pub(crate) h2_opened: std::sync::Condvar,
    /// The HTTP/3 alternatives HTTPS origins advertised in `Alt-Svc`
    /// (F-27 slice 3), learned from every response that reaches history.
    pub alt_svc: webprobe_support::alt_svc::AltSvcCache,
}

impl EgressState {
    /// Whether no HTTP/2 connection is kept.
    #[cfg(any(test, feature = "test-support"))]
    pub fn h2_pool_is_empty(&self) -> bool {
        self.h2_pool.lock().is_empty()
    }
}

impl Default for EgressState {
    fn default() -> Self {
        EgressState {
            upstream: Mutex::new(webprobe_upstream::upstream::UpstreamConfig::default()),
            rules: Mutex::new(Vec::new()),
            tls_bypass: Mutex::new(Vec::new()),
            client_certs: Mutex::new(Vec::new()),
            client_certs_publish: webprobe_support::sync::RwLock::new(()),
            embed_client_keys: AtomicBool::new(false),
            tls_roots: Mutex::new(rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            )),
            tls_upstream: webprobe_support::tls::upstream_config(),
            pool: Mutex::new(IdleConns::default()),
            tls_pool: Mutex::new(IdleConns::default()),
            h2_pool: Mutex::new(H2Pool::default()),
            h2_opened: std::sync::Condvar::new(),
            alt_svc: webprobe_support::alt_svc::AltSvcCache::new(),
        }
    }
}

/// Idle keep-alive connections, several per (host, port). Tools send to one
/// host from many threads at once (the scanner audits up to ten insertion
/// points together): with one slot per host every worker but one opened a
/// new connection for each request and dropped it afterwards.
#[derive(Default)]
pub struct IdleConns(std::collections::HashMap<IdleKey, Vec<(UpstreamConn, std::time::Instant)>>);

/// What an idle HTTP/1 connection may be reused for: the target host and
/// port, the route it was opened over (direct, or an upstream proxy with
/// its settings), and for TLS the policy it was negotiated under (0 for
/// plain). A connection opened directly must not carry a request after an
/// upstream proxy is configured, nor one made without a client certificate
/// after a certificate rule is added. The HTTP/2 pool keys the same way.
///
/// The route is the upstream configuration itself, compared field by field
/// (#1695: it used to be its `Debug` text, formatted for every send). A
/// direct route is three empty strings, so its key costs no allocation.
pub type IdleKey = (
    String,
    u16,
    webprobe_upstream::upstream::UpstreamConfig,
    u64,
);

impl IdleConns {
    /// Idle connections kept per host; one more is closed instead.
    pub const PER_HOST: usize = 16;
    /// An idle connection older than this is closed, not reused: servers
    /// and middleboxes drop quiet connections, and one stranded by a
    /// settings change should not stay open for the rest of the session.
    pub(crate) const MAX_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
    /// Distinct idle targets kept at once. A scan of thousands of hosts
    /// must not grow one bucket per host for the rest of the session.
    pub(crate) const MAX_HOSTS: usize = 256;

    /// Close everything that has been idle longer than `max_idle`.
    fn prune(&mut self, max_idle: std::time::Duration) {
        self.0.retain(|_, idle| {
            idle.retain(|(_, since)| since.elapsed() <= max_idle);
            !idle.is_empty()
        });
    }

    /// After stale buckets are gone, drop the least recently used targets
    /// until at most `max_hosts` remain.
    fn evict_hosts(&mut self, max_hosts: usize) {
        while self.0.len() > max_hosts {
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, idle)| idle.iter().map(|(_, since)| *since).max())
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else { break };
            self.0.remove(&oldest);
        }
    }

    /// The most recently used idle connection to `key` that is still
    /// usable: the peer has neither closed it nor sent anything unasked.
    pub(crate) fn take(&mut self, key: &IdleKey) -> Option<UpstreamConn> {
        self.take_limited(key, Self::MAX_HOSTS)
    }

    fn take_limited(&mut self, key: &IdleKey, max_hosts: usize) -> Option<UpstreamConn> {
        self.prune(Self::MAX_IDLE);
        let found = self.take_one(key);
        self.evict_hosts(max_hosts);
        found
    }

    fn take_one(&mut self, key: &IdleKey) -> Option<UpstreamConn> {
        let found = {
            let idle = self.0.get_mut(key)?;
            let mut found = None;
            while let Some((mut conn, _)) = idle.pop() {
                if conn.writable() {
                    found = Some(conn);
                    break;
                }
            }
            found
        };
        if self.0.get(key).is_some_and(Vec::is_empty) {
            self.0.remove(key);
        }
        found
    }

    /// Take out every idle connection to `host:port`, over any route.
    pub(crate) fn take_host(&mut self, host: &str, port: u16) -> Vec<UpstreamConn> {
        let ours = |key: &IdleKey| key.0.eq_ignore_ascii_case(host) && key.1 == port;
        let gone = self.0.extract_if(|key, _| ours(key));
        gone.flat_map(|(_, idle)| idle.into_iter().map(|(conn, _)| conn))
            .collect()
    }

    /// Keep `conn` for the next request to `key`.
    pub(crate) fn put(&mut self, key: IdleKey, conn: UpstreamConn) {
        self.put_limited(key, conn, Self::MAX_HOSTS);
    }

    fn put_limited(&mut self, key: IdleKey, conn: UpstreamConn, max_hosts: usize) {
        // Every pool use prunes, so hosts no longer visited are cleaned up
        // by the traffic to the others. Stale buckets go first; only then
        // is the least recently used target dropped to meet the host cap.
        self.prune(Self::MAX_IDLE);
        {
            let idle = self.0.entry(key).or_default();
            idle.push((conn, std::time::Instant::now()));
            if idle.len() > Self::PER_HOST {
                idle.remove(0);
            }
        }
        self.evict_hosts(max_hosts);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The newest idle connection to `host:port`, over any route.
    pub fn newest_mut(&mut self, host: &str, port: u16) -> Option<&mut UpstreamConn> {
        self.0
            .iter_mut()
            .find(|(k, _)| k.0 == host && k.1 == port)
            .and_then(|(_, idle)| idle.last_mut().map(|(conn, _)| conn))
    }

    /// How many connections to `key` are idle.
    #[cfg(test)]
    pub fn idle(&self, key: &IdleKey) -> usize {
        self.0.get(key).map_or(0, Vec::len)
    }

    /// How many targets currently have an idle connection.
    #[cfg(test)]
    fn hosts(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    fn contains_host(&self, host: &str) -> bool {
        self.0.keys().any(|key| key.0 == host)
    }

    /// Move one host's idle timestamps backward so eviction tests do not
    /// depend on the scheduler.
    #[cfg(test)]
    fn age_host(&mut self, host: &str, by: std::time::Duration) {
        for (key, idle) in &mut self.0 {
            if key.0 == host {
                for (_, since) in idle {
                    if let Some(earlier) = since.checked_sub(by) {
                        *since = earlier;
                    }
                }
            }
        }
    }
}

/// One HTTP/2 connection to a server, shared by the requests sent to it.
pub(crate) type SharedH2 = Arc<webprobe_h2::h2::mux::Mux<UpstreamConn>>;

/// The HTTP/2 connections that are kept, by
/// [`super::conn_reuse::h2_pool_key`]. A connection carries several requests
/// at a time, as many as its server allows, and stays here while it does: a
/// request sent meanwhile uses it too (#1803). A key has more than one only
/// when that many streams were asked for at once.
///
/// Nothing here waits for a connection: what is asked of one is answered
/// from its signs.
#[derive(Default)]
pub(crate) struct H2Pool {
    /// Each key's connections, the newest last; no key without any.
    entries: std::collections::HashMap<super::conn_reuse::H2PoolKey, Vec<SharedH2>>,
    /// The keys a connection is being opened for: a request sent meanwhile
    /// waits for it and shares it.
    opening: std::collections::HashSet<super::conn_reuse::H2PoolKey>,
    /// The keys whose server chose HTTP/1 when it was last asked: nobody
    /// waits for a connection to share there.
    http1: std::collections::HashSet<super::conn_reuse::H2PoolKey>,
    /// The keys whose connection was cut with several requests on it, and
    /// when: for [`H2Pool::APART`] each request there has its own.
    apart: std::collections::HashMap<super::conn_reuse::H2PoolKey, std::time::Instant>,
}

/// What a request does that found no connection to share.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenTurn {
    /// It opens one, and says how that ended with [`H2Pool::opened`].
    Mine,
    /// Another request is opening one: wait for it.
    Wait,
    /// The server speaks HTTP/1: every request has its own connection.
    Alone,
    /// The server's HTTP/2 connections are not shared for now.
    Apart,
    /// A connection the request has not seen came in the meantime: look
    /// at the kept ones again.
    Look,
}

impl H2Pool {
    /// Connections kept in the pool at once, across every origin.
    pub(crate) const MAX_ENTRIES: usize = 256;

    /// For so long after a connection was cut with several requests on it,
    /// the requests to its server do not share one. A server, or a firewall
    /// before it, that answers a request by closing the connection fails
    /// every request on it; apart, the one that causes it fails alone, and
    /// a tool's own retry of the others goes through.
    pub(crate) const APART: std::time::Duration = std::time::Duration::from_secs(300);

    /// A connection to `key` was cut with several requests on it.
    pub(crate) fn set_apart(&mut self, key: &super::conn_reuse::H2PoolKey) {
        if self.apart.len() >= Self::MAX_ENTRIES {
            self.apart.retain(|_, since| since.elapsed() < Self::APART);
        }
        self.apart.insert(key.clone(), std::time::Instant::now());
        self.entries.remove(key);
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The connections to `key`, the newest first. Those that take no more
    /// requests, or carried none for too long, are dropped first.
    pub(crate) fn sharing(&mut self, key: &super::conn_reuse::H2PoolKey) -> Vec<SharedH2> {
        self.sharing_limited(key, IdleConns::MAX_IDLE)
    }

    fn sharing_limited(
        &mut self,
        key: &super::conn_reuse::H2PoolKey,
        max_idle: std::time::Duration,
    ) -> Vec<SharedH2> {
        self.prune(max_idle);
        let kept = self.entries.get(key).into_iter().flatten();
        kept.rev().cloned().collect()
    }

    /// Take `conn` out: it carries no new request. The requests on it keep
    /// it until they end.
    pub(crate) fn forget(&mut self, key: &super::conn_reuse::H2PoolKey, conn: &SharedH2) {
        if let Some(kept) = self.entries.get_mut(key) {
            kept.retain(|other| !Arc::ptr_eq(other, conn));
            if kept.is_empty() {
                self.entries.remove(key);
            }
        }
    }

    /// Whose turn it is to open a connection to `key`, for a request that
    /// found no room on the connections in `seen`. The pool is not locked
    /// between that look and this call, so a connection another request
    /// opened may have come since: the request then looks again, and does
    /// not open a second one beside it.
    pub(crate) fn open_turn(
        &mut self,
        key: &super::conn_reuse::H2PoolKey,
        seen: &[SharedH2],
    ) -> OpenTurn {
        let unseen = |kept: &SharedH2| !seen.iter().any(|s| Arc::ptr_eq(s, kept));
        if self.entries.get(key).into_iter().flatten().any(unseen) {
            return OpenTurn::Look;
        }
        if self
            .apart
            .get(key)
            .is_some_and(|since| since.elapsed() < Self::APART)
        {
            return OpenTurn::Apart;
        }
        self.apart.remove(key);
        if self.http1.contains(key) {
            OpenTurn::Alone
        } else if self.opening.insert(key.clone()) {
            OpenTurn::Mine
        } else {
            OpenTurn::Wait
        }
    }

    /// The request whose turn it was is done opening: with a connection to
    /// share, with the news that the server speaks HTTP/1 (`http1`), or with
    /// neither when it failed.
    pub(crate) fn opened(
        &mut self,
        key: &super::conn_reuse::H2PoolKey,
        conn: Option<SharedH2>,
        http1: bool,
    ) {
        self.opening.remove(key);
        if http1 {
            // Not for ever: a server may learn HTTP/2.
            if self.http1.len() >= Self::MAX_ENTRIES {
                self.http1.clear();
            }
            self.http1.insert(key.clone());
        }
        if let Some(conn) = conn {
            self.http1.remove(key);
            self.insert_limited(key.clone(), conn, Self::MAX_ENTRIES, IdleConns::MAX_IDLE);
        }
    }

    fn insert_limited(
        &mut self,
        key: super::conn_reuse::H2PoolKey,
        conn: SharedH2,
        max_entries: usize,
        max_idle: std::time::Duration,
    ) {
        // A zero cap keeps nothing: the caller asked for a bound of zero.
        if max_entries == 0 {
            return;
        }
        self.prune(max_idle);
        // The key's own oldest makes room before another key's does, so a
        // burst to one host does not empty the pool of the others.
        let full = self.len() >= max_entries;
        if let Some(kept) = self.entries.get_mut(&key)
            && (full || kept.len() >= IdleConns::PER_HOST)
        {
            kept.remove(0);
        }
        while self.len() >= max_entries && self.evict_one() {}
        self.entries.entry(key).or_default().push(conn);
    }

    fn prune(&mut self, max_idle: std::time::Duration) {
        self.entries.retain(|_, kept| {
            kept.retain(|conn| !conn.over() && conn.idle_for().is_none_or(|idle| idle <= max_idle));
            !kept.is_empty()
        });
    }

    /// Drop the connection that has carried nothing for longest, or one in
    /// use when all are (its requests keep it until they end); false when
    /// there is none.
    fn evict_one(&mut self) -> bool {
        let idle = |conn: &SharedH2| conn.idle_for().unwrap_or_default();
        let oldest = self
            .entries
            .iter()
            .flat_map(|(key, kept)| kept.iter().map(move |conn| (idle(conn), key, conn)))
            .max_by_key(|(idle, ..)| *idle)
            .map(|(_, key, conn)| (key.clone(), conn.clone()));
        let Some((key, conn)) = oldest else {
            return false;
        };
        self.forget(&key, &conn);
        true
    }

    #[cfg(test)]
    fn contains(&self, key: &super::conn_reuse::H2PoolKey) -> bool {
        self.entries.contains_key(key)
    }
}

#[cfg(test)]
mod idle_conns_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind};

    /// The direct route, or one through an upstream HTTP proxy.
    fn route(proxied: bool) -> UpstreamConfig {
        UpstreamConfig {
            kind: if proxied {
                UpstreamKind::Http
            } else {
                UpstreamKind::None
            },
            host: if proxied { "proxy.example" } else { "" }.into(),
            ..UpstreamConfig::default()
        }
    }

    /// #1695: the pools key on the upstream configuration itself instead of
    /// its `Debug` text. Two configurations are equal (and hash alike)
    /// exactly when they format the same, so they share a pool exactly as
    /// before. Every pair of a set that varies each field is compared,
    /// including values that only differ in case, in white space or by
    /// moving text from one field to the next.
    #[test]
    fn route_key_equality_is_the_debug_text_equality() {
        use std::hash::{BuildHasher, RandomState};
        let texts = [
            "",
            "a",
            "A",
            "a ",
            "a\", b\"",
            "proxy.example",
            "8080",
            "\\",
        ];
        let mut all = Vec::new();
        for kind in [UpstreamKind::None, UpstreamKind::Http, UpstreamKind::Socks5] {
            for host in texts {
                for port in ["", "8080", "a"] {
                    for username in ["", "a", "8080"] {
                        for password in ["", "a", "\", b\""] {
                            all.push(UpstreamConfig {
                                kind,
                                host: host.into(),
                                port: port.into(),
                                username: username.into(),
                                password: password.into(),
                                bypass: Vec::new(),
                                login: Default::default(),
                            });
                        }
                    }
                }
            }
        }
        for bypass in [vec![""], vec!["a"], vec!["a", "b"], vec!["a\", \"b"]] {
            all.push(UpstreamConfig {
                bypass: bypass.into_iter().map(String::from).collect(),
                ..route(true)
            });
        }
        for login in webprobe_upstream::upstream::ProxyLogin::ALL {
            all.push(UpstreamConfig {
                login,
                ..route(true)
            });
        }
        let hasher = RandomState::new();
        let texts: Vec<String> = all.iter().map(|c| format!("{c:?}")).collect();
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(a == b, texts[i] == texts[j], "{a:?} / {b:?}");
                if a == b {
                    assert_eq!(hasher.hash_one(a), hasher.hash_one(b));
                }
            }
        }
        // Every field takes part: the struct has exactly these seven, so a
        // field added later must be listed here (and is compared by the
        // derive).
        let UpstreamConfig {
            kind: _,
            host: _,
            port: _,
            username: _,
            password: _,
            bypass: _,
            login: _,
        } = route(true);
    }

    /// #1695 timing, printed and not asserted: building the pool key of
    /// one send the old way (the configuration's `Debug` text) and the new
    /// way (a clone). `cargo test -p webprobe-engine-base --lib
    /// pool_key_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing loop, run by hand"]
    fn pool_key_timing() {
        for (label, config) in [("direct", route(false)), ("HTTP proxy", route(true))] {
            let n = 200_000u32;
            let mut old = std::time::Duration::MAX;
            let mut new = std::time::Duration::MAX;
            for _ in 0..5 {
                let t = std::time::Instant::now();
                for _ in 0..n {
                    let config = std::hint::black_box(&config);
                    std::hint::black_box((
                        "shop.example".to_string(),
                        443u16,
                        format!("{config:?}"),
                        0u64,
                    ));
                }
                old = old.min(t.elapsed() / n);
                let t = std::time::Instant::now();
                for _ in 0..n {
                    let config = std::hint::black_box(&config);
                    let key: IdleKey = ("shop.example".to_string(), 443, config.clone(), 0);
                    std::hint::black_box(key);
                }
                new = new.min(t.elapsed() / n);
            }
            println!("pool key, {label}: Debug text {old:?}, configuration clone {new:?} per key");
        }
    }

    /// Several idle connections per host are kept and handed out newest
    /// first; one the peer closed is skipped; the count per host is capped.
    #[test]
    fn several_idle_connections_per_host_are_kept_and_stale_ones_skipped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let key: IdleKey = ("127.0.0.1".to_string(), addr.port(), route(false), 0);
        let proxied: IdleKey = (key.0.clone(), key.1, route(true), 0);
        let pair = || {
            let client = TcpStream::connect(addr).unwrap();
            let (server, _) = listener.accept().unwrap();
            (UpstreamConn::Plain(client), server)
        };
        let mut pool = IdleConns::default();
        let (a, _keep_a) = pair();
        let (b, close_b) = pair();
        let (c, _keep_c) = pair();
        for conn in [a, b, c] {
            pool.put(key.clone(), conn);
        }
        assert_eq!(pool.idle(&key), 3);
        // Newest first: c. Then b, whose peer has gone, is skipped for a.
        // A connection opened over one route is not offered for another.
        assert!(pool.take(&proxied).is_none());
        assert_eq!(pool.idle(&key), 3);
        assert!(pool.take(&key).is_some());
        drop(close_b);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(pool.take(&key).is_some(), "a is still good");
        assert!(pool.take(&key).is_none() && pool.is_empty());

        let mut peers = Vec::new();
        for _ in 0..IdleConns::PER_HOST + 3 {
            let (conn, server) = pair();
            peers.push(server);
            pool.put(key.clone(), conn);
        }
        assert_eq!(pool.idle(&key), IdleConns::PER_HOST);
        // Connections idle past the limit are closed, whichever host a
        // later use is for.
        std::thread::sleep(std::time::Duration::from_millis(30));
        pool.prune(std::time::Duration::from_millis(10));
        assert!(pool.is_empty());
    }

    /// Stale buckets are dropped before the least recently used target, and
    /// the host cap is what `put` / `take` enforce (`MAX_HOSTS`).
    #[test]
    fn idle_conns_drop_stale_buckets_then_the_oldest_host() {
        assert_eq!(IdleConns::MAX_HOSTS, 256);
        assert_eq!(
            IdleConns::MAX_IDLE,
            std::time::Duration::from_secs(30),
            "HTTP/1 and HTTP/2 share this idle limit"
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut peers = Vec::new();
        let mut connect = || {
            let client = TcpStream::connect(addr).unwrap();
            let (server, _) = listener.accept().unwrap();
            peers.push(server);
            UpstreamConn::Plain(client)
        };
        let key = |host: &str| -> IdleKey { (host.to_string(), addr.port(), route(false), 0) };
        let mut pool = IdleConns::default();
        pool.put_limited(key("a.example"), connect(), 8);
        pool.put_limited(key("b.example"), connect(), 8);
        pool.put_limited(key("c.example"), connect(), 8);
        pool.age_host("a.example", std::time::Duration::from_millis(80));
        pool.prune(std::time::Duration::from_millis(50));
        assert!(
            !pool.contains_host("a.example"),
            "the stale bucket is gone before any host-cap eviction"
        );
        assert!(pool.contains_host("b.example") && pool.contains_host("c.example"));
        pool.age_host("b.example", std::time::Duration::from_millis(10));
        pool.evict_hosts(1);
        assert_eq!(pool.hosts(), 1);
        assert!(
            pool.contains_host("c.example"),
            "the newest target is the one kept"
        );
        assert!(!pool.contains_host("b.example"));

        pool.put_limited(key("d.example"), connect(), 1);
        assert_eq!(pool.hosts(), 1);
        assert!(pool.contains_host("d.example"));
        assert!(!pool.contains_host("c.example"));
    }
}

#[cfg(test)]
mod h2_pool_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    fn key(host: &str) -> crate::net::conn_reuse::H2PoolKey {
        (
            host.to_string(),
            443,
            webprobe_upstream::upstream::UpstreamConfig::default(),
            0,
            None,
            crate::net::conn_reuse::Lane::Hand,
        )
    }

    fn conn(listener: &TcpListener, peers: &mut Vec<TcpStream>) -> SharedH2 {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        peers.push(server);
        Arc::new(webprobe_h2::h2::mux::Mux::new(UpstreamConn::Plain(client)))
    }

    /// #1803: a connection stays in the pool while it carries requests, and
    /// the next request shares it. One the server has closed is dropped when
    /// it is looked at, and a host keeps no more than HTTP/1 hosts do.
    #[test]
    fn a_kept_connection_is_shared_until_it_is_over() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peers = Vec::new();
        let shop = key("shop.example");
        let mut pool = H2Pool::default();
        assert_eq!(pool.open_turn(&shop, &[]), OpenTurn::Mine);
        assert_eq!(pool.open_turn(&shop, &[]), OpenTurn::Wait);
        let first = conn(&listener, &mut peers);
        pool.opened(&shop, Some(first.clone()), false);
        // A request that looked before the first one came, and found
        // nothing, does not open a second beside it: it looks again.
        assert_eq!(pool.open_turn(&shop, &[]), OpenTurn::Look);
        assert_eq!(
            pool.open_turn(&shop, &[]),
            OpenTurn::Look,
            "and takes no turn"
        );
        // One that saw it, and found it full, opens one more.
        let saw = [first.clone()];
        assert_eq!(pool.open_turn(&shop, &saw), OpenTurn::Mine, "for one more");
        assert_eq!(pool.open_turn(&shop, &saw), OpenTurn::Wait);
        let second = conn(&listener, &mut peers);
        pool.opened(&shop, Some(second.clone()), false);
        assert_eq!(pool.open_turn(&shop, &saw), OpenTurn::Look);
        let shared = pool.sharing(&shop);
        assert!(Arc::ptr_eq(&shared[0], &second) && Arc::ptr_eq(&shared[1], &first));
        assert_eq!(pool.len(), 2, "sharing takes nothing out");

        // The server closes the second one.
        drop(peers.remove(1));
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while second.accepts() {
            assert!(std::time::Instant::now() < until, "the close is seen");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(second.over() && first.accepts());
        assert_eq!(pool.sharing(&shop).len(), 1);
        pool.forget(&shop, &first);
        assert!(pool.is_empty());

        for _ in 0..IdleConns::PER_HOST + 2 {
            let one = conn(&listener, &mut peers);
            pool.opened(&shop, Some(one), false);
        }
        assert_eq!(pool.len(), IdleConns::PER_HOST);
    }

    /// A server that chose HTTP/1 is remembered: nobody waits for a
    /// connection to share there. A failed attempt is not news of that.
    #[test]
    fn requests_to_an_http1_server_do_not_wait_for_one_another() {
        let mut pool = H2Pool::default();
        let old = key("old.example");
        assert_eq!(pool.open_turn(&old, &[]), OpenTurn::Mine);
        pool.opened(&old, None, false);
        assert_eq!(pool.open_turn(&old, &[]), OpenTurn::Mine, "after a failure");
        pool.opened(&old, None, true);
        assert_eq!(pool.open_turn(&old, &[]), OpenTurn::Alone);
        assert_eq!(pool.open_turn(&old, &[]), OpenTurn::Alone);
        assert_eq!(pool.open_turn(&key("other.example"), &[]), OpenTurn::Mine);
    }

    /// Connections that carried nothing for longer than the HTTP/1 limit
    /// are dropped, and a full pool drops the one idle longest.
    #[test]
    fn h2_pool_prunes_idle_entries_and_evicts_the_oldest_when_full() {
        assert_eq!(H2Pool::MAX_ENTRIES, 256);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peers = Vec::new();
        let short = Duration::from_millis(40);
        let pause = || std::thread::sleep(Duration::from_millis(60));
        let mut pool = H2Pool::default();
        pool.insert_limited(key("old.example"), conn(&listener, &mut peers), 8, short);
        pause();
        pool.insert_limited(key("new.example"), conn(&listener, &mut peers), 8, short);
        assert!(
            !pool.contains(&key("old.example")),
            "insert prunes entries older than the idle limit"
        );
        assert_eq!(pool.len(), 1);

        let idle = Duration::from_secs(30);
        pause();
        pool.insert_limited(key("a.example"), conn(&listener, &mut peers), 2, idle);
        pause();
        pool.insert_limited(key("b.example"), conn(&listener, &mut peers), 2, idle);
        assert!(
            !pool.contains(&key("new.example")),
            "a full pool evicts the oldest entry"
        );
        assert!(pool.contains(&key("a.example")) && pool.contains(&key("b.example")));
        pause();
        pool.insert_limited(key("c.example"), conn(&listener, &mut peers), 2, idle);
        assert_eq!(pool.len(), 2);
        assert!(!pool.contains(&key("a.example")), "the oldest was evicted");
        assert!(pool.contains(&key("b.example")) && pool.contains(&key("c.example")));

        pause();
        assert!(
            pool.sharing_limited(&key("b.example"), short).is_empty(),
            "idle too long"
        );
        assert!(pool.is_empty(), "the other one was pruned with it");
    }
}
