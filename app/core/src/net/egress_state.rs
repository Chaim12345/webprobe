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
    /// Idle upstream connections, one per (host, port).
    pub(crate) pool: Mutex<std::collections::HashMap<(String, u16), UpstreamConn>>,
    pub(crate) tls_pool: Mutex<std::collections::HashMap<(String, u16), UpstreamConn>>,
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
            pool: Mutex::new(std::collections::HashMap::new()),
            tls_pool: Mutex::new(std::collections::HashMap::new()),
            h2_pool: Mutex::new(std::collections::HashMap::new()),
        }
    }
}
