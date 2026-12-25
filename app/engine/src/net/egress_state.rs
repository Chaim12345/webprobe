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
    /// Idle HTTP/2 upstream connections with their protocol state, one per
    /// (host, port): a reused h2 connection answers on its next odd stream.
    /// Entries carry a last-used time and the map is capped (see [`H2Pool`]).
    pub(crate) h2_pool: Mutex<H2Pool>,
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

/// Idle HTTP/2 connections, several for each key of
/// [`super::conn_reuse::h2_pool_key`]: a connection carries one request at a
/// time, so requests sent together each open one, and with one slot a key
/// all but one of those were closed again (#1803).
/// Each entry remembers when it was last returned to the pool. Acquire and
/// insert drop entries idle longer than [`IdleConns::MAX_IDLE`], then insert
/// evicts the oldest entry so the pool cannot grow past [`H2Pool::MAX_ENTRIES`].
#[derive(Default)]
pub(crate) struct H2Pool {
    /// Each key's connections, the most recently used one last; no key
    /// without any.
    entries: std::collections::HashMap<
        super::conn_reuse::H2PoolKey,
        Vec<(webprobe_h2::h2::Conn<UpstreamConn>, std::time::Instant)>,
    >,
}

impl H2Pool {
    /// Connections kept in the pool at once, across every origin.
    pub(crate) const MAX_ENTRIES: usize = 256;

    pub(crate) fn len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Take the most recently used connection to `key` that can still carry
    /// a request: no GOAWAY, and the peer has neither closed it nor sent
    /// anything unasked. Entries that have been idle too long are dropped
    /// first.
    pub(crate) fn remove(
        &mut self,
        key: &super::conn_reuse::H2PoolKey,
    ) -> Option<webprobe_h2::h2::Conn<UpstreamConn>> {
        self.remove_limited(key, IdleConns::MAX_IDLE)
    }

    fn remove_limited(
        &mut self,
        key: &super::conn_reuse::H2PoolKey,
        max_idle: std::time::Duration,
    ) -> Option<webprobe_h2::h2::Conn<UpstreamConn>> {
        self.prune(max_idle);
        let idle = self.entries.get_mut(key)?;
        let mut found = None;
        while let Some((mut conn, _)) = idle.pop() {
            if conn.idle() && conn.get_mut().writable() {
                found = Some(conn);
                break;
            }
        }
        if idle.is_empty() {
            self.entries.remove(key);
        }
        found
    }

    /// Return `conn` to the pool under `key`.
    pub(crate) fn insert(
        &mut self,
        key: super::conn_reuse::H2PoolKey,
        conn: webprobe_h2::h2::Conn<UpstreamConn>,
    ) {
        self.insert_limited(key, conn, Self::MAX_ENTRIES, IdleConns::MAX_IDLE);
    }

    fn insert_limited(
        &mut self,
        key: super::conn_reuse::H2PoolKey,
        conn: webprobe_h2::h2::Conn<UpstreamConn>,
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
        if let Some(idle) = self.entries.get_mut(&key)
            && (full || idle.len() >= IdleConns::PER_HOST)
        {
            idle.remove(0);
        }
        while self.len() >= max_entries && self.evict_oldest() {}
        self.entries
            .entry(key)
            .or_default()
            .push((conn, std::time::Instant::now()));
    }

    fn prune(&mut self, max_idle: std::time::Duration) {
        self.entries.retain(|_, idle| {
            idle.retain(|(_, since)| since.elapsed() <= max_idle);
            !idle.is_empty()
        });
    }

    /// Drop the connection that has been idle longest; false when there is
    /// none.
    fn evict_oldest(&mut self) -> bool {
        let oldest = self
            .entries
            .iter()
            .filter_map(|(key, idle)| Some((idle.first()?.1, key)))
            .min_by_key(|(since, _)| *since)
            .map(|(_, key)| key.clone());
        let Some(oldest) = oldest else { return false };
        if let Some(idle) = self.entries.get_mut(&oldest) {
            idle.remove(0);
            if idle.is_empty() {
                self.entries.remove(&oldest);
            }
        }
        true
    }

    #[cfg(test)]
    fn contains(&self, key: &super::conn_reuse::H2PoolKey) -> bool {
        self.entries.contains_key(key)
    }

    /// Move a key's timestamps backward so eviction tests do not depend on
    /// the scheduler.
    #[cfg(test)]
    fn age(&mut self, key: &super::conn_reuse::H2PoolKey, by: std::time::Duration) {
        for (_, since) in self.entries.get_mut(key).into_iter().flatten() {
            if let Some(earlier) = since.checked_sub(by) {
                *since = earlier;
            }
        }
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
                            });
                        }
                    }
                }
            }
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
        // Every field takes part: the struct has exactly these five, so a
        // field added later must be listed here (and is compared by the
        // derive).
        let UpstreamConfig {
            kind: _,
            host: _,
            port: _,
            username: _,
            password: _,
        } = route(true);
    }

    /// #1695 timing, printed and not asserted: building the pool key of
    /// one send the old way (the configuration's `Debug` text) and the new
    /// way (a clone). `cargo test -p webprobe-engine --lib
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

    fn key(host: &str) -> crate::net::conn_reuse::H2PoolKey {
        (
            host.to_string(),
            443,
            webprobe_upstream::upstream::UpstreamConfig::default(),
            0,
            None,
        )
    }

    fn conn(
        listener: &TcpListener,
        peers: &mut Vec<TcpStream>,
    ) -> webprobe_h2::h2::Conn<UpstreamConn> {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        peers.push(server);
        webprobe_h2::h2::Conn::new(UpstreamConn::Plain(client))
    }

    /// #1803: requests sent together each open a connection, and the next
    /// ones find them all again. One the server has closed meanwhile is
    /// passed over, and a host keeps no more than HTTP/1 hosts do.
    #[test]
    fn several_idle_connections_are_kept_for_one_key() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peers = Vec::new();
        let shop = key("shop.example");
        let mut pool = H2Pool::default();
        for _ in 0..2 {
            pool.insert(shop.clone(), conn(&listener, &mut peers));
        }
        let mut third = conn(&listener, &mut peers);
        let UpstreamConn::Plain(client) = third.get_mut() else {
            unreachable!("conn() makes a plain connection");
        };
        let client = client.try_clone().unwrap();
        pool.insert(shop.clone(), third);
        drop(peers.remove(2));
        // The close takes a moment to arrive (seen on macOS).
        assert_eq!(client.peek(&mut [0]).unwrap(), 0);
        assert!(pool.remove(&shop).is_some());
        assert!(pool.remove(&shop).is_some());
        assert!(pool.remove(&shop).is_none(), "the third one is closed");
        assert!(pool.is_empty());

        for _ in 0..IdleConns::PER_HOST + 2 {
            pool.insert(shop.clone(), conn(&listener, &mut peers));
        }
        assert_eq!(pool.len(), IdleConns::PER_HOST);
    }

    /// Idle entries older than the HTTP/1 limit are dropped on acquire and
    /// insert, and a full pool evicts the oldest entry instead of growing.
    #[test]
    fn h2_pool_prunes_idle_entries_and_evicts_the_oldest_when_full() {
        assert_eq!(H2Pool::MAX_ENTRIES, 256);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peers = Vec::new();
        let short = std::time::Duration::from_millis(20);
        let mut pool = H2Pool::default();
        pool.insert_limited(key("old.example"), conn(&listener, &mut peers), 8, short);
        pool.age(&key("old.example"), std::time::Duration::from_millis(40));
        pool.insert_limited(key("new.example"), conn(&listener, &mut peers), 8, short);
        assert!(
            !pool.contains(&key("old.example")),
            "insert prunes entries older than the idle limit"
        );
        assert_eq!(pool.len(), 1);

        let idle = std::time::Duration::from_secs(30);
        pool.insert_limited(key("a.example"), conn(&listener, &mut peers), 2, idle);
        pool.age(&key("new.example"), std::time::Duration::from_millis(30));
        pool.insert_limited(key("b.example"), conn(&listener, &mut peers), 2, idle);
        assert!(
            !pool.contains(&key("new.example")),
            "a full pool evicts the oldest entry"
        );
        pool.age(&key("b.example"), std::time::Duration::from_millis(20));
        // Replacing `a` refreshes it, so `b` stays the oldest.
        pool.insert_limited(key("a.example"), conn(&listener, &mut peers), 2, idle);
        assert!(pool.contains(&key("a.example")) && pool.contains(&key("b.example")));
        pool.insert_limited(key("c.example"), conn(&listener, &mut peers), 2, idle);
        assert_eq!(pool.len(), 2);
        assert!(
            !pool.contains(&key("b.example")),
            "the oldest entry was evicted"
        );
        assert!(pool.contains(&key("a.example")));
        assert!(pool.contains(&key("c.example")));

        pool.age(&key("a.example"), std::time::Duration::from_millis(40));
        pool.age(&key("c.example"), std::time::Duration::from_millis(40));
        assert!(
            pool.remove_limited(&key("a.example"), short).is_none(),
            "acquire drops an entry that has been idle too long"
        );
        assert!(
            pool.is_empty(),
            "the other idle entry was pruned on acquire"
        );
    }
}
