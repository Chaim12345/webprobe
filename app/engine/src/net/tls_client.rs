// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Client certificate rule for upstream mTLS: presented when `host_pattern`
/// matches the upstream host (exact name or `*.example.com` wildcard).
#[derive(Clone)]
pub struct ClientCertRule {
    pub host_pattern: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// Why a client certificate could not be taken from the files named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCertError {
    NoHost,
    Unreadable { path: String, why: String },
    Invalid(String),
}

impl std::fmt::Display for ClientCertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHost => {
                f.write_str("no destination host (for example api.example.com or *.example.com)")
            }
            Self::Unreadable { path, why } => write!(f, "{path}: {why}"),
            Self::Invalid(why) => f.write_str(why),
        }
    }
}

impl ClientCertRule {
    /// A rule from PEM files. Both are read and checked now, so a wrong file
    /// is reported here and not as a failed handshake later. With no key
    /// file the key is taken from the certificate file.
    pub fn from_files(
        host: &str,
        cert_path: &str,
        key_path: &str,
    ) -> Result<Self, ClientCertError> {
        let host = host.trim();
        if host.is_empty() {
            return Err(ClientCertError::NoHost);
        }
        let read = |path: &str| {
            let path = path.trim();
            std::fs::read_to_string(path).map_err(|e| ClientCertError::Unreadable {
                path: path.to_string(),
                why: e.to_string(),
            })
        };
        let cert_pem = read(cert_path)?;
        let key_pem = if key_path.trim().is_empty() {
            String::new()
        } else {
            read(key_path)?
        };
        webprobe_support::tls::client_identity(&cert_pem, &key_pem)
            .map_err(ClientCertError::Invalid)?;
        Ok(Self {
            host_pattern: host.to_string(),
            cert_pem,
            key_pem,
        })
    }

    /// `HOST=CERT.pem[,KEY.pem]`, the form of the headless `--client-cert`.
    pub fn from_option(spec: &str) -> Result<Self, ClientCertError> {
        let (host, files) = spec.split_once('=').ok_or(ClientCertError::NoHost)?;
        let (cert, key) = files.split_once(',').unwrap_or((files, ""));
        Self::from_files(host, cert, key)
    }
}

/// Exact host match or `*.suffix` wildcard (wildcard covers exactly one label).
pub fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix('*')
        && let Some(suffix) = rest.strip_prefix('.')
    {
        let dotted = format!(".{suffix}");
        if let Some(prefix) = host
            .to_ascii_lowercase()
            .strip_suffix(&dotted.to_ascii_lowercase())
        {
            return !prefix.is_empty() && !prefix.contains('.');
        }
    }
    false
}

/// The TLS client config for an upstream host: a per-host client certificate
/// (mTLS) when one is configured, otherwise the shared upstream config.
pub fn tls_client_config(shared: &Shared, host: &str) -> std::sync::Arc<rustls::ClientConfig> {
    let base = tls_client_config_base(shared, host);
    // A sender that chose the protocol (Repeater) offers only that one.
    match sender_choice().and_then(|c| c.want_h2) {
        Some(h2) => {
            let mut c = (*base).clone();
            c.alpn_protocols = vec![if h2 {
                b"h2".to_vec()
            } else {
                b"http/1.1".to_vec()
            }];
            Arc::new(c)
        }
        None => base,
    }
}

pub fn tls_client_config_base(shared: &Shared, host: &str) -> std::sync::Arc<rustls::ClientConfig> {
    let rule = shared
        .egress
        .client_certs
        .lock()
        .iter()
        .find(|r| host_matches(&r.host_pattern, host))
        .cloned();
    if let Some(rule) = rule {
        let roots = shared.egress.tls_roots.lock().clone();
        match webprobe_support::tls::client_auth_config(&rule.cert_pem, &rule.key_pem, roots) {
            Ok(config) => return config,
            Err(e) => shared.log(&format!("client certificate for {host} ignored: {e}")),
        }
    }
    shared.egress.tls_upstream.clone()
}

/// Which policy won for a host: a matching client-certificate rule that
/// built (its full content is the identity, so a cert or key change is a
/// new identity), or the shared fallback config's Arc identity.
enum TlsIdentity {
    ClientCert(ClientCertRule),
    Fallback(usize),
}

/// One consistent capture of the effective upstream TLS policy for a host:
/// the config a connection is built from plus everything that shapes it
/// (the winning rule's content or the fallback identity, and the root
/// store). The h2 pool key and the connection's TLS config both derive
/// from this snapshot, so a policy mutation can never split the pool key
/// and the connection construction across two different policy states.
///
/// Concurrency guarantee: `client_certs` and `tls_roots` change only under
/// their mutexes, and capture holds both (in the same client_certs ->
/// tls_roots order `tls_client_config_base` uses) while it clones, so the
/// snapshot is a single consistent state. A mutation before capture shows
/// up in the key and the config alike; a mutation after capture changes the
/// NEXT capture's key, so a connection pooled under the old key is never
/// checked out by a request keyed under the new policy.
pub struct EffectiveTlsPolicy {
    config: std::sync::Arc<rustls::ClientConfig>,
    identity: TlsIdentity,
    roots: rustls::RootCertStore,
}

impl EffectiveTlsPolicy {
    pub fn capture(shared: &Shared, host: &str) -> Self {
        let certs = shared.egress.client_certs.lock();
        let roots_guard = shared.egress.tls_roots.lock();
        let rule = certs
            .iter()
            .find(|r| host_matches(&r.host_pattern, host))
            .cloned();
        let roots = roots_guard.clone();
        drop(roots_guard);
        drop(certs);
        let fallback = || {
            (
                shared.egress.tls_upstream.clone(),
                TlsIdentity::Fallback(std::sync::Arc::as_ptr(&shared.egress.tls_upstream) as usize),
            )
        };
        let (config, identity) = match rule {
            Some(rule) => {
                match webprobe_support::tls::client_auth_config(
                    &rule.cert_pem,
                    &rule.key_pem,
                    roots.clone(),
                ) {
                    Ok(config) => (config, TlsIdentity::ClientCert(rule)),
                    Err(_) => fallback(),
                }
            }
            None => fallback(),
        };
        Self {
            config,
            identity,
            roots,
        }
    }

    /// The captured config with the sender's protocol choice (a Repeater
    /// ALPN pin) applied, mirroring `tls_client_config`.
    pub fn config_with_sender_choice(&self) -> std::sync::Arc<rustls::ClientConfig> {
        match sender_choice().and_then(|c| c.want_h2) {
            Some(h2) => {
                let mut c = (*self.config).clone();
                c.alpn_protocols = vec![if h2 {
                    b"h2".to_vec()
                } else {
                    b"http/1.1".to_vec()
                }];
                std::sync::Arc::new(c)
            }
            None => self.config.clone(),
        }
    }

    /// A hash of everything in the snapshot that shapes the TLS connection:
    /// the winning rule's full content or the fallback identity, and every
    /// root's subject, SPKI and name constraints.
    pub fn key_identity(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        match &self.identity {
            TlsIdentity::ClientCert(rule) => {
                1u8.hash(&mut h);
                rule.host_pattern.hash(&mut h);
                rule.cert_pem.hash(&mut h);
                rule.key_pem.hash(&mut h);
            }
            TlsIdentity::Fallback(ptr) => {
                0u8.hash(&mut h);
                ptr.hash(&mut h);
            }
        }
        self.roots.len().hash(&mut h);
        for root in self.roots.roots.iter() {
            root.subject.as_ref().hash(&mut h);
            root.subject_public_key_info.as_ref().hash(&mut h);
            root.name_constraints
                .as_ref()
                .map(AsRef::as_ref)
                .hash(&mut h);
        }
        h.finish()
    }
}
