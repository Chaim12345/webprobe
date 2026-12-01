//! How requests leave the proxy: upstream settings and rules, TLS bypass, client certificates, trust roots and the connection pools.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct EgressState {
    /// Upstream direct/HTTP/SOCKS routing configuration.
    pub upstream: Mutex<crate::upstream::UpstreamConfig>,
    /// Per-destination upstream proxy rules, checked before `upstream`.
    pub rules: Mutex<Vec<crate::upstream::UpstreamRule>>,
    /// Hosts whose HTTPS traffic is passed through without MITM (SSL pass-through).
    /// Exact names or `*.example.com` wildcards.
    pub tls_bypass: Mutex<Vec<String>>,
    /// Client certificates presented to upstream servers (mTLS), matched by host.
    pub client_certs: Mutex<Vec<ClientCertRule>>,
    /// Trusted roots for upstream TLS (also used to build client-cert configs).
    pub tls_roots: Mutex<rustls::RootCertStore>,
    pub tls_upstream: Arc<rustls::ClientConfig>,
    /// Idle upstream HTTP/1 connections by (host, port): plain and TLS.
    pub(crate) pool: Mutex<IdleConns>,
    pub(crate) tls_pool: Mutex<IdleConns>,
    /// Idle HTTP/2 upstream connections with their protocol state, one per
    /// (host, port): a reused h2 connection answers on its next odd stream.
    pub(crate) h2_pool: Mutex<
        std::collections::HashMap<super::conn_reuse::H2PoolKey, crate::h2::Conn<UpstreamConn>>,
    >,
}

impl Default for EgressState {
    fn default() -> Self {
        EgressState {
            upstream: Mutex::new(crate::upstream::UpstreamConfig::default()),
            rules: Mutex::new(Vec::new()),
            tls_bypass: Mutex::new(Vec::new()),
            client_certs: Mutex::new(Vec::new()),
            tls_roots: Mutex::new(rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            )),
            tls_upstream: crate::tls::upstream_config(),
            pool: Mutex::new(IdleConns::default()),
            tls_pool: Mutex::new(IdleConns::default()),
            h2_pool: Mutex::new(std::collections::HashMap::new()),
        }
    }
}

/// Idle keep-alive connections, several per (host, port). Tools send to one
/// host from many threads at once (the scanner audits up to ten insertion
/// points together): with one slot per host every worker but one opened a
/// new connection for each request and dropped it afterwards.
#[derive(Default)]
pub(crate) struct IdleConns(
    std::collections::HashMap<IdleKey, Vec<(UpstreamConn, std::time::Instant)>>,
);

/// What an idle HTTP/1 connection may be reused for: the target host and
/// port, the route it was opened over (direct, or an upstream proxy with
/// its settings), and for TLS the policy it was negotiated under (0 for
/// plain). A connection opened directly must not carry a request after an
/// upstream proxy is configured, nor one made without a client certificate
/// after a certificate rule is added. The HTTP/2 pool keys the same way.
pub(crate) type IdleKey = (String, u16, String, u64);

impl IdleConns {
    /// Idle connections kept per host; one more is closed instead.
    pub(crate) const PER_HOST: usize = 16;
    /// An idle connection older than this is closed, not reused: servers
    /// and middleboxes drop quiet connections, and one stranded by a
    /// settings change should not stay open for the rest of the session.
    pub(crate) const MAX_IDLE: std::time::Duration = std::time::Duration::from_secs(30);

    /// Close everything that has been idle longer than `max_idle`.
    fn prune(&mut self, max_idle: std::time::Duration) {
        self.0.retain(|_, idle| {
            idle.retain(|(_, since)| since.elapsed() <= max_idle);
            !idle.is_empty()
        });
    }

    /// The most recently used idle connection to `key` that is still
    /// usable: the peer has neither closed it nor sent anything unasked.
    pub(crate) fn take(&mut self, key: &IdleKey) -> Option<UpstreamConn> {
        self.prune(Self::MAX_IDLE);
        let idle = self.0.get_mut(key)?;
        let mut found = None;
        while let Some((mut conn, _)) = idle.pop() {
            if conn.writable() {
                found = Some(conn);
                break;
            }
        }
        if idle.is_empty() {
            self.0.remove(key);
        }
        found
    }

    /// Keep `conn` for the next request to `key`.
    pub(crate) fn put(&mut self, key: IdleKey, conn: UpstreamConn) {
        // Every pool use prunes, so hosts no longer visited are cleaned up
        // by the traffic to the others.
        self.prune(Self::MAX_IDLE);
        let idle = self.0.entry(key).or_default();
        idle.push((conn, std::time::Instant::now()));
        if idle.len() > Self::PER_HOST {
            idle.remove(0);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The newest idle connection to `host:port`, over any route.
    #[cfg(test)]
    pub(crate) fn newest_mut(&mut self, host: &str, port: u16) -> Option<&mut UpstreamConn> {
        self.0
            .iter_mut()
            .find(|(k, _)| k.0 == host && k.1 == port)
            .and_then(|(_, idle)| idle.last_mut().map(|(conn, _)| conn))
    }

    /// How many connections to `key` are idle.
    #[cfg(test)]
    pub(crate) fn idle(&self, key: &IdleKey) -> usize {
        self.0.get(key).map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod idle_conns_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// Several idle connections per host are kept and handed out newest
    /// first; one the peer closed is skipped; the count per host is capped.
    #[test]
    fn several_idle_connections_per_host_are_kept_and_stale_ones_skipped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let key: IdleKey = ("127.0.0.1".to_string(), addr.port(), "direct".into(), 0);
        let proxied: IdleKey = (key.0.clone(), key.1, "via proxy".into(), 0);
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
}
