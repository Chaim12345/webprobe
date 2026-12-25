// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Client certificate rule for upstream mTLS: presented when `host_pattern`
/// matches the upstream host (exact name or `*.example.com` wildcard).
#[derive(Clone, Default)]
pub struct ClientCertRule {
    pub host_pattern: String,
    pub cert_pem: String,
    pub key_pem: String,
    /// The certificate file (or `.p12`/`.pfx` archive) the rule was read
    /// from; empty when the rule did not come from a file. A project saves
    /// this path, not the private key (issue #571).
    pub cert_path: String,
    /// The separate key file, when there was one.
    pub key_path: String,
    /// #698 b: the key material was re-read from a path a project file
    /// named. A save never re-embeds it, opt-in or not: the path in a
    /// project file is someone else's choice of a local file, and the
    /// saved copy is the path either way. Only material a rule was built
    /// from outside a project file (a file the user picked, `--config-
    /// file`, a legacy embedded key) may be embedded.
    pub key_from_project_path: bool,
    /// #690: the keychain reference holding this rule's private key. A
    /// save writes the reference, never the secret; opening the project
    /// resolves the reference through the machine's key store.
    pub key_keychain: String,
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

/// Whether `pem` holds a private key block (PKCS#8, RSA, EC, encrypted).
pub fn has_private_key(pem: &str) -> bool {
    private_key_begin_marker(pem).is_some()
}

/// The byte range of a `-----BEGIN ... PRIVATE KEY-----` marker anywhere
/// in the text, whatever the line-break shape. #698 k: a pasted
/// certificate can carry escaped "\n" / "\r\n" sequences mixed with real
/// line breaks; key material must be found independent of line breaks or
/// stripping and the save warning fail open.
pub(crate) fn private_key_begin_marker(text: &str) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(rel) = text[from..].find("-----BEGIN ") {
        let start = from + rel;
        let after = start + "-----BEGIN ".len();
        let end = text[after..].find("-----").map(|e| after + e + 5)?;
        if text[start..end].ends_with(" PRIVATE KEY-----") {
            return Some((start, end));
        }
        // Not a key marker: keep looking just past this BEGIN prefix, not
        // past `end` - an unterminated "-----BEGIN X" borrows the next
        // marker's leading dashes as its closing, and advancing to `end`
        // would skip a real key marker right behind it.
        from = after;
    }
    None
}

/// A PEM line that opens a private key block.
pub fn is_private_key_begin(line: &str) -> bool {
    let line = line.trim();
    line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----")
}

fn pkcs12_file(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("p12") || ext.eq_ignore_ascii_case("pfx"))
}

/// The path as it is saved with the rule: absolute, so that reopening the
/// project from another directory finds the same file (a project's saved
/// relative path is not read, see `project::read_saved_pem`). Empty stays
/// empty. A path that is not valid UTF-8 once absolute (the working
/// directory's name can be any bytes) is refused: saving it with replaced
/// bytes would name another file.
fn absolute_path(path: &str) -> Result<String, ClientCertError> {
    let path = path.trim();
    if path.is_empty() {
        return Ok(String::new());
    }
    let unreadable = |why: String| ClientCertError::Unreadable {
        path: path.to_string(),
        why,
    };
    std::path::absolute(path)
        .map_err(|e| unreadable(e.to_string()))?
        .into_os_string()
        .into_string()
        .map_err(|_| {
            unreadable("its absolute path is not valid UTF-8 and cannot be saved".to_string())
        })
}

/// What [`ClientCertRule::add_to`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AddOutcome {
    /// A keyless entry for the host was replaced in place.
    pub replaced: bool,
    /// The replaced entry's keychain reference the store could not delete,
    /// and why: the secret is still in the store.
    pub orphaned: Option<(String, crate::keystore::KeyStoreError)>,
}

impl ClientCertRule {
    /// This rule has no private key (a project opened without its key
    /// file): it matches its hosts and presents nothing.
    pub fn keyless(&self) -> bool {
        self.key_pem.is_empty() && !has_private_key(&self.cert_pem)
    }

    /// Add `rule` to the list the user edits. A keyless entry for the same
    /// host pattern is replaced in place: the first matching rule wins, so
    /// a rule appended after it would never be used (#698 h). True when an
    /// entry was replaced.
    ///
    /// A replaced rule's keychain entry is deleted when no rule uses it any
    /// more (#1022); a store that cannot delete leaves it, and the outcome
    /// names it so the caller can say so (review of #1096).
    pub fn add_to(rules: &mut Vec<ClientCertRule>, rule: ClientCertRule) -> AddOutcome {
        let stale = rules
            .iter()
            .position(|r| r.keyless() && r.host_pattern.eq_ignore_ascii_case(&rule.host_pattern));
        match stale {
            Some(i) => {
                let old = std::mem::replace(&mut rules[i], rule);
                let orphaned = old
                    .release_key_reference(rules)
                    .err()
                    .map(|e| (old.key_keychain.clone(), e));
                AddOutcome {
                    replaced: true,
                    orphaned,
                }
            }
            None => {
                rules.push(rule);
                AddOutcome::default()
            }
        }
    }

    /// #1022: delete this rule's keychain entry once the rule is gone
    /// (removed or replaced), unless a rule in `remaining` still names the
    /// same reference. Only a reference this rule's own host and certificate
    /// would carry is deleted (review of #1096): a project that names
    /// another credential's reference, or the shared host-only form older
    /// builds wrote, never deletes it. Every stored key has its own random
    /// reference, so only copies of one saved project share an entry; the
    /// other copy then asks for the key again, as after a moved key file.
    /// Ok when there is nothing to delete.
    pub fn release_key_reference(
        &self,
        remaining: &[ClientCertRule],
    ) -> Result<(), crate::keystore::KeyStoreError> {
        if self.key_keychain.is_empty()
            || !crate::keystore::client_cert_key_reference_matches(
                &self.key_keychain,
                &self.host_pattern,
                &self.cert_pem,
            )
            || remaining
                .iter()
                .any(|r| r.key_keychain == self.key_keychain)
        {
            return Ok(());
        }
        crate::keystore::key_store().delete(&self.key_keychain)
    }

    /// #698 c: true when this rule's private key has no file to come back
    /// from: it came from a PKCS#12 archive (its password is never saved)
    /// or it names no file at all (a legacy or pasted entry). Restore
    /// defaults keeps these rules; anything else reloads from its file.
    pub fn key_has_no_way_back(&self) -> bool {
        if self.keyless() {
            return false;
        }
        // #1024: a keychain key is reachable only through this rule's own
        // reference, so dropping the rule loses it.
        if !self.key_keychain.is_empty() {
            return true;
        }
        // #886 item 1: a recorded path is a way back only when the file is
        // there and its key still makes a working identity with this rule's
        // certificate (#1107 review): a reset reloads from it, and a key
        // that no longer fits would leave the rule without one. It is read
        // as opening a project reads it: a regular file, bounded, so a FIFO
        // or a huge file cannot hang the reset. A separate key file works
        // even when the certificate is a PKCS#12 archive (whose password is
        // never saved).
        let fits = |path: &str| {
            !path.is_empty()
                && !pkcs12_file(path)
                && webprobe_support::tls::read_pem_file(path, webprobe_support::tls::PEM_FILE_MAX)
                    .is_some_and(|text| {
                        webprobe_support::tls::client_identity(&self.cert_pem, &text).is_ok()
                    })
        };
        !(fits(&self.key_path) || fits(&self.cert_path))
    }

    /// Merge `--config-file` certificate rules in front of a project's
    /// (#698 l). A project entry with the same host pattern and certificate
    /// as a config-file rule is dropped: the config file is the explicit
    /// later source and the first matching rule wins. The project's key
    /// file is not read here: its key is the one opening the project
    /// already read. The note says whether the two keys are the same, differ,
    /// or could not be compared (#845); the config-file rule wins either way.
    /// Every drop is noted with the host and the certificate path - never
    /// key material or the key path.
    pub fn merge_config_rules(
        config: &[ClientCertRule],
        project: &[ClientCertRule],
    ) -> (Vec<ClientCertRule>, Vec<String>) {
        let same = |have: &ClientCertRule, want: &ClientCertRule| {
            // Host patterns match case-insensitively, as rule matching
            // does (#886 item 2).
            have.host_pattern.eq_ignore_ascii_case(&want.host_pattern)
                && have.cert_pem == want.cert_pem
        };
        let mut merged = config.to_vec();
        let mut notes = Vec::new();
        // A rule's key is its key PEM, or the key its certificate PEM
        // carries when it has none (as `client_identity` reads it).
        let key_text = |r: &ClientCertRule| {
            if r.key_pem.trim().is_empty() {
                r.cert_pem.clone()
            } else {
                r.key_pem.clone()
            }
        };
        for have in project {
            if let Some(want) = config.iter().find(|want| same(have, want)) {
                let (mine, theirs) = (key_text(have), key_text(want));
                // Two keys are one key pair when their public halves are
                // equal: an affirmative check, in whatever PEM encoding
                // each file used (#1108 review). Opening the project
                // already dropped a key that does not belong to the
                // certificate, so "no working key" covers both a missing
                // key and one that does not fit; the open-time notes say
                // which.
                let public = webprobe_support::tls::private_key_public_half;
                let keys = if !mine.contains("PRIVATE KEY-----") {
                    "The project entry has no working key for this certificate (none was found, or it does not belong to the certificate); the config file's key is used."
                } else {
                    match (public(&mine), public(&theirs)) {
                        (Some(a), Some(b)) if a == b => "Both keys are the same.",
                        (Some(_), Some(_)) => {
                            "The project entry's key differs from the config file's; the config file's key is used."
                        }
                        _ if mine.trim() == theirs.trim() => "Both keys are the same.",
                        _ => "The keys could not be compared; the config file's key is used.",
                    }
                };
                // The host and path come from the project file: escaped, so
                // control characters cannot forge log or terminal output
                // (#886 item 8, #1099 review).
                notes.push(format!(
                    "Client certificate for {} ({}): the --config-file rule wins over the project entry with the same host and certificate. {keys}",
                    have.host_pattern.escape_debug(),
                    if have.cert_path.is_empty() {
                        "no certificate file recorded".to_string()
                    } else {
                        have.cert_path.escape_debug().to_string()
                    },
                ));
            } else {
                merged.push(have.clone());
            }
        }
        (merged, notes)
    }

    /// A rule from PEM files, or from a `.p12` / `.pfx` archive.
    ///
    /// PEM: both files are read and checked now, so a wrong file is reported
    /// here and not as a failed handshake later. With no key file the key is
    /// taken from the certificate file. `password` is not used.
    ///
    /// PKCS#12: `cert_path` is the archive and `password` opens it (it may be
    /// empty). `key_path` is not used; the key is inside the archive. The
    /// rule stores that key as PEM, the same way a PEM file is stored.
    pub fn from_files(
        host: &str,
        cert_path: &str,
        key_path: &str,
        password: &str,
    ) -> Result<Self, ClientCertError> {
        let host = host.trim();
        if host.is_empty() {
            return Err(ClientCertError::NoHost);
        }
        let cert_path_trimmed = cert_path.trim();
        if pkcs12_file(cert_path_trimmed) {
            let bytes =
                std::fs::read(cert_path_trimmed).map_err(|e| ClientCertError::Unreadable {
                    path: cert_path_trimmed.to_string(),
                    why: e.to_string(),
                })?;
            let (cert_pem, key_pem) = webprobe_support::tls::pkcs12_to_pem(&bytes, password)
                .map_err(ClientCertError::Invalid)?;
            webprobe_support::tls::client_identity(&cert_pem, &key_pem)
                .map_err(ClientCertError::Invalid)?;
            return Ok(Self {
                host_pattern: host.to_string(),
                cert_pem,
                key_pem,
                cert_path: absolute_path(cert_path_trimmed)?,
                key_path: String::new(),
                key_from_project_path: false,
                key_keychain: String::new(),
            });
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
            cert_path: absolute_path(cert_path)?,
            key_path: absolute_path(key_path)?,
            key_from_project_path: false,
            key_keychain: String::new(),
        })
    }

    /// `HOST=CERT.pem[,KEY.pem]`, or `HOST=FILE.p12[,PASSWORD]` when the file
    /// is PKCS#12. The form of the headless `--client-cert`.
    pub fn from_option(spec: &str) -> Result<Self, ClientCertError> {
        let (host, files) = spec.split_once('=').ok_or(ClientCertError::NoHost)?;
        let (cert, rest) = files.split_once(',').unwrap_or((files, ""));
        if pkcs12_file(cert.trim()) {
            Self::from_files(host, cert, "", rest)
        } else {
            Self::from_files(host, cert, rest, "")
        }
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

pub fn tls_client_config_base(shared: &Shared, host: &str) -> std::sync::Arc<rustls::ClientConfig> {
    // Through the publish gate, like every lookup (#1112 review).
    if let Some(rule) = client_cert_rule_for(shared, host) {
        let roots = shared.egress.tls_roots.lock().clone();
        match webprobe_support::tls::client_auth_config_with(
            &rule.cert_pem,
            &rule.key_pem,
            roots,
            &tls_negotiation(shared),
        ) {
            Ok(config) => return config,
            Err(e) => shared.log(&format!("client certificate for {host} ignored: {e}")),
        }
    }
    fallback_tls_config(shared)
}

/// The network settings Burp keeps in the project that live nowhere else:
/// which address family is tried first (`dns.lookup_policy`) and the CA
/// certificates upstream verification also trusts (WebProbe's
/// `ssl.custom_ca_certificates`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct NetworkOptions {
    pub lookup_policy: webprobe_support::dns::LookupPolicy,
    pub custom_ca_certificates: Vec<webprobe_support::tls::CustomCa>,
}

impl NetworkOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

crate::net::tool_slot!(
    /// The custom CA certificates in force, as a tool-state slot.
    pub CustomCaSlot(Mutex<Vec<webprobe_support::tls::CustomCa>>)
);

/// The network settings in force.
pub fn network_options(shared: &Shared) -> NetworkOptions {
    NetworkOptions {
        lookup_policy: webprobe_support::dns::lookup_policy(),
        custom_ca_certificates: shared
            .tool_state
            .get_or_insert::<CustomCaSlot>()
            .lock()
            .clone(),
    }
}

/// Put `options` in force for new lookups and connections. A CA certificate
/// that cannot be read is left out; the returned lines say which.
pub fn set_network_options(shared: &Shared, options: NetworkOptions) -> Vec<String> {
    webprobe_support::dns::set_lookup_policy(options.lookup_policy);
    let mut notes = Vec::new();
    let mut pems = String::new();
    let mut kept = Vec::new();
    for ca in options.custom_ca_certificates {
        match webprobe_support::tls::upstream_roots(Some(&ca.pem)) {
            Ok(_) => {
                pems.push_str(&ca.pem);
                pems.push('\n');
                kept.push(ca);
            }
            Err(e) => notes.push(format!("CA certificate {}: {e}; not added", ca.name)),
        }
    }
    let slot = shared.tool_state.get_or_insert::<CustomCaSlot>();
    if *slot.lock() == kept {
        return notes;
    }
    match webprobe_support::tls::upstream_roots((!kept.is_empty()).then_some(pems.as_str())) {
        Ok(roots) => {
            *shared.egress.tls_roots.lock() = roots;
            *slot.lock() = kept;
            // The verifying config holds its own copy of the roots.
            if let Some(e) = restore_tls_negotiation(shared, tls_negotiation(shared)) {
                notes.push(format!("TLS negotiation: {e}"));
            }
        }
        Err(e) => notes.push(format!("CA certificates: {e}; not changed")),
    }
    notes
}

/// The project's TLS negotiation settings and the config built from them
/// (None while they are Burp's defaults: the shared config then applies).
#[derive(Default)]
pub struct TlsNegotiationState(
    Mutex<(
        webprobe_support::tls::TlsNegotiation,
        Option<std::sync::Arc<rustls::ClientConfig>>,
    )>,
);

crate::net::tool_slot!(pub TlsNegotiationSlot(TlsNegotiationState));

pub fn tls_negotiation(shared: &Shared) -> webprobe_support::tls::TlsNegotiation {
    shared
        .tool_state
        .get_or_insert::<TlsNegotiationSlot>()
        .0
        .0
        .lock()
        .0
        .clone()
}

/// `host` is on the settings' legacy TLS list (#1709). Read on every new
/// TLS connection, so it does not copy the settings.
pub fn legacy_tls_host(shared: &Shared, host: &str) -> bool {
    let slot = shared.tool_state.get_or_insert::<TlsNegotiationSlot>();
    let settings = slot.0.0.lock();
    !settings.0.legacy_tls_hosts.is_empty() && settings.0.legacy_host(host)
}

/// Put TLS negotiation settings in force for new connections. Settings
/// this build cannot honour at all (no usable protocol or cipher, or trust
/// enforced with no roots) are refused and the previous ones stay.
pub fn set_tls_negotiation(
    shared: &Shared,
    settings: webprobe_support::tls::TlsNegotiation,
) -> Result<(), webprobe_support::tls::NegotiationError> {
    let config = if settings.is_default() {
        None
    } else {
        let roots = shared.egress.tls_roots.lock().clone();
        Some(settings.upstream_config(&roots)?)
    };
    let slot = shared.tool_state.get_or_insert::<TlsNegotiationSlot>();
    *slot.0.0.lock() = (settings, config);
    Ok(())
}

/// [`set_tls_negotiation`] for settings read from a project file: when
/// they cannot be built as written, they are kept (so a save does not
/// erase them) and the nearest config that is no wider in what it trusts
/// is used: all supported protocols and ciphers, with the file's upstream
/// trust and session-resume switches. Returns what could not be honoured.
pub fn restore_tls_negotiation(
    shared: &Shared,
    settings: webprobe_support::tls::TlsNegotiation,
) -> Option<webprobe_support::tls::NegotiationError> {
    let error = set_tls_negotiation(shared, settings.clone()).err()?;
    let reduced = webprobe_support::tls::TlsNegotiation {
        enforce_upstream_trust: settings.enforce_upstream_trust,
        disable_ssl_session_resume: settings.disable_ssl_session_resume,
        ..Default::default()
    };
    let roots = shared.egress.tls_roots.lock().clone();
    // The reduced settings build whenever there are roots to verify
    // against; without any, a config that verifies cannot exist and the
    // connection must not be made unverified.
    let config = reduced.upstream_config(&roots).ok().or_else(|| {
        settings
            .enforce_upstream_trust
            .then(|| public_roots_config(&reduced))
            .flatten()
    });
    *shared
        .tool_state
        .get_or_insert::<TlsNegotiationSlot>()
        .0
        .0
        .lock() = (settings, config);
    Some(error)
}

/// The reduced settings verified against the public roots, for a project
/// that enforces trust while the root store is empty.
fn public_roots_config(
    reduced: &webprobe_support::tls::TlsNegotiation,
) -> Option<std::sync::Arc<rustls::ClientConfig>> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    reduced.upstream_config(&roots).ok()
}

/// The config for a host with no client certificate: the one built from
/// the TLS negotiation settings, or the shared default.
pub fn fallback_tls_config(shared: &Shared) -> std::sync::Arc<rustls::ClientConfig> {
    shared
        .tool_state
        .get_or_insert::<TlsNegotiationSlot>()
        .0
        .0
        .lock()
        .1
        .clone()
        .unwrap_or_else(|| shared.egress.tls_upstream.clone())
}

/// Which policy won for a host: a matching client-certificate rule that
/// built (its full content is the identity, so a cert or key change is a
/// new identity), or the shared fallback config's Arc identity.
enum TlsIdentity {
    ClientCert(ClientCertRule),
    Fallback(usize),
    /// A send that asked for the certificate check itself, without a client
    /// certificate. Its config is built for the one send, so its address
    /// says nothing; the settings and the roots do.
    Checked,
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
    /// The negotiation settings the config was built under: part of the
    /// identity, so a connection made under other settings is not reused.
    negotiation: webprobe_support::tls::TlsNegotiation,
    /// The project's HTTP/2 switch, read once with the rest of the policy
    /// so one send cannot see two values of it.
    http2: bool,
}

/// `config` offering exactly one protocol: `h2`, or else HTTP/1.1.
fn offering_only(config: &rustls::ClientConfig, h2: bool) -> std::sync::Arc<rustls::ClientConfig> {
    let mut config = config.clone();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    std::sync::Arc::new(config)
}

/// The TLS config of a connection to `host` that goes on in HTTP/1.1 (the
/// proxy's WebSocket upgrade): the host's own policy, client certificate
/// included, never offering `h2`. A server that may choose `h2` does, and
/// cannot read the HTTP/1.1 upgrade request then (#1823).
pub fn upgrade_tls_config(shared: &Shared, host: &str) -> std::sync::Arc<rustls::ClientConfig> {
    offering_only(&EffectiveTlsPolicy::capture(shared, host).config, false)
}

/// The client-certificate rule a connection to `host` presents: the first
/// match. Waits while a reset rebuilds the list (#1112), so a lookup never
/// sees it without the rules the reset keeps.
pub fn client_cert_rule_for(shared: &Shared, host: &str) -> Option<ClientCertRule> {
    let _published = shared.egress.client_certs_publish.read();
    shared
        .egress
        .client_certs
        .lock()
        .iter()
        .find(|r| host_matches(&r.host_pattern, host))
        .cloned()
}

/// Why a send that asked for the server's certificate to be checked cannot
/// be made: it never goes out unchecked instead.
#[derive(Debug, thiserror::Error)]
pub enum CheckedTlsError {
    #[error(
        "{0} is a legacy TLS host, and legacy TLS connections do not verify the server's certificate, which this request asked for"
    )]
    Legacy(String),
    #[error("the server's certificate cannot be checked, which this request asked for: {0}")]
    Settings(#[from] webprobe_support::tls::NegotiationError),
}

impl EffectiveTlsPolicy {
    /// The policy of one send: [`Self::capture`], with the server's
    /// certificate checked when the send asks for it
    /// ([`SendContext::verify_upstream`](crate::net::SendContext)). A send
    /// can turn the check on, never off.
    pub fn capture_for(
        shared: &Shared,
        host: &str,
        ctx: &crate::net::SendContext,
    ) -> Result<Self, CheckedTlsError> {
        let policy = Self::capture(shared, host);
        if !ctx.verify_upstream || policy.negotiation.enforce_upstream_trust {
            return Ok(policy);
        }
        if super::legacy_tls::wanted(shared, host) {
            return Err(CheckedTlsError::Legacy(host.to_string()));
        }
        let negotiation = webprobe_support::tls::TlsNegotiation {
            enforce_upstream_trust: true,
            ..policy.negotiation
        };
        let (config, identity) = match policy.identity {
            TlsIdentity::ClientCert(rule) => {
                let config = webprobe_support::tls::client_auth_config_with(
                    &rule.cert_pem,
                    &rule.key_pem,
                    policy.roots.clone(),
                    &negotiation,
                )?;
                (config, TlsIdentity::ClientCert(rule))
            }
            _ => (
                negotiation.upstream_config(&policy.roots)?,
                TlsIdentity::Checked,
            ),
        };
        Ok(Self {
            config,
            identity,
            negotiation,
            ..policy
        })
    }

    pub fn capture(shared: &Shared, host: &str) -> Self {
        let rule = client_cert_rule_for(shared, host);
        let roots = shared.egress.tls_roots.lock().clone();
        let fallback = || {
            let config = fallback_tls_config(shared);
            let identity = TlsIdentity::Fallback(std::sync::Arc::as_ptr(&config) as usize);
            (config, identity)
        };
        let negotiation = tls_negotiation(shared);
        let (config, identity) = match rule {
            Some(rule) => {
                match webprobe_support::tls::client_auth_config_with(
                    &rule.cert_pem,
                    &rule.key_pem,
                    roots.clone(),
                    &negotiation,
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
            negotiation,
            http2: shared.conn.http2.load(Ordering::SeqCst),
        }
    }

    /// The protocol a send is held to: the sender's own pin (a Repeater
    /// tab, an extension's `HttpMode`), else HTTP/1.1 when the HTTP/2
    /// switch is off, else `None` (ALPN decides). The pool key, the ALPN
    /// offer and the HTTP/3 upgrade all follow this one answer.
    pub fn want_h2(&self, choice: Option<crate::net::Http2Choice>) -> Option<bool> {
        choice
            .and_then(|c| c.want_h2)
            .or((!self.http2).then_some(false))
    }

    /// The captured config as it is, for QUIC: the HTTP/3 client names its
    /// own protocol, and a send that asked for HTTP/3 is not an HTTP/2 one.
    pub fn quic_config(&self) -> std::sync::Arc<rustls::ClientConfig> {
        self.config.clone()
    }

    /// The captured config offering what [`Self::want_h2`] says: the one
    /// place a send's ALPN list is chosen (AR-04).
    pub fn config_with_choice(
        &self,
        choice: Option<crate::net::Http2Choice>,
    ) -> std::sync::Arc<rustls::ClientConfig> {
        match self.want_h2(choice) {
            Some(h2) => offering_only(&self.config, h2),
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
            TlsIdentity::Checked => 2u8.hash(&mut h),
        }
        format!("{:?}", self.negotiation).hash(&mut h);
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

#[cfg(test)]
mod tests {
    use super::{ClientCertError, ClientCertRule};

    /// #698 c: only keys with no file to come back from are kept across a
    /// settings reset.
    #[test]
    fn key_has_no_way_back_only_for_unrecoverable_keys() {
        let shared = crate::net::Shared::in_memory();
        let (cert, real_key) = shared.mitm.client_certificate("client").unwrap();
        let (_, other_key) = shared.mitm.client_certificate("other").unwrap();
        let rule = |key: &str, cert_path: &str, key_path: &str| ClientCertRule {
            host_pattern: "h.test".into(),
            cert_pem: cert.clone(),
            key_pem: key.into(),
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            key_from_project_path: false,
            key_keychain: String::new(),
        };
        // Keyless entries are not kept: nothing to lose.
        assert!(!rule("", "", "").key_has_no_way_back());
        // Legacy / pasted: no file at all.
        assert!(rule("KEY", "", "").key_has_no_way_back());
        // PKCS#12: the password is never saved, so the archive is no way back.
        assert!(rule("KEY", "/c/client.p12", "").key_has_no_way_back());
        assert!(rule("KEY", "/c/client.pfx", "").key_has_no_way_back());
        // #886 item 1: a named file is a way back only when it is there
        // and holds a key.
        assert!(rule("KEY", "/c/cert.pem", "/c/key.pem").key_has_no_way_back());
        let dir = std::env::temp_dir().join(format!("wp-way-back-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.pem");
        let both = dir.join("both.pem");
        let cert_only = dir.join("cert.pem");
        let other = dir.join("other-key.pem");
        std::fs::write(&key, &real_key).unwrap();
        std::fs::write(&both, format!("{cert}\n{real_key}")).unwrap();
        std::fs::write(&cert_only, &cert).unwrap();
        std::fs::write(&other, &other_key).unwrap();
        let p = |f: &std::path::Path| f.to_str().unwrap().to_string();
        assert!(!rule("KEY", &p(&cert_only), &p(&key)).key_has_no_way_back());
        assert!(!rule("KEY", &p(&both), "").key_has_no_way_back());
        assert!(
            rule("KEY", &p(&cert_only), "").key_has_no_way_back(),
            "a certificate file without the key"
        );
        // A PKCS#12 certificate with a separate key file comes back from the key file.
        assert!(!rule("KEY", "/c/client.p12", &p(&key)).key_has_no_way_back());
        // #1107 review: a key file whose key no longer fits the certificate
        // is no way back, nor is a path that is not a regular file.
        assert!(rule("KEY", &p(&cert_only), &p(&other)).key_has_no_way_back());
        assert!(rule("KEY", &p(&cert_only), &p(&dir)).key_has_no_way_back());
        // #1024: a keychain key has no file; only the rule names it.
        let mut kc = rule("KEY", &p(&cert_only), &p(&key));
        kc.key_keychain = "keychain:client-cert-key/h.test/ab/cd".into();
        assert!(kc.key_has_no_way_back());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #698 l: a project entry with the same host and certificate as a
    /// --config-file rule is dropped for the config-file rule, and the drop
    /// is noted with the host and certificate path - never key bytes or the
    /// key path.
    #[test]
    fn a_dropped_project_cert_entry_is_noted_without_key_material() {
        let rule =
            |host: &str, cert: &str, key: &str, cert_path: &str, key_path: &str| ClientCertRule {
                host_pattern: host.into(),
                cert_pem: cert.into(),
                key_pem: key.into(),
                cert_path: cert_path.into(),
                key_path: key_path.into(),
                key_from_project_path: false,
                key_keychain: String::new(),
            };
        let config = vec![rule(
            "h.test",
            "CERT",
            "CONFIGKEY",
            "/c/cert.pem",
            "/c/key.pem",
        )];
        let project = vec![
            rule("h.test", "CERT", "PROJECTKEY", "/p/cert.pem", "/p/key.pem"),
            rule(
                "other.test",
                "CERT2",
                "KEEPKEY",
                "/p2/cert.pem",
                "/p2/key.pem",
            ),
        ];
        let (merged, notes) = ClientCertRule::merge_config_rules(&config, &project);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].key_pem, "CONFIGKEY");
        assert_eq!(merged[1].host_pattern, "other.test");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("h.test"), "{notes:?}");
        assert!(notes[0].contains("/p/cert.pem"), "{notes:?}");
        assert!(!notes[0].contains("PROJECTKEY"), "{notes:?}");
        assert!(!notes[0].contains("CONFIGKEY"), "{notes:?}");
        assert!(!notes[0].contains("key.pem"), "{notes:?}");
        assert!(!notes[0].contains("KEEPKEY"), "{notes:?}");
        // Placeholder text is no key: the config file's key is used.
        assert!(notes[0].contains("config file's key is used"), "{notes:?}");
        // #845: with real keys the note says whether they are one key pair.
        let shared = crate::net::Shared::in_memory();
        let (cert, key) = shared.mitm.client_certificate("client").unwrap();
        let (_, other_key) = shared.mitm.client_certificate("other").unwrap();
        let note_for = |project_key: &str| {
            let config = vec![rule("k.test", &cert, &key, "/c/cert.pem", "")];
            let project = vec![rule("k.test", &cert, project_key, "/p/cert.pem", "")];
            ClientCertRule::merge_config_rules(&config, &project)
                .1
                .remove(0)
        };
        assert!(note_for(&key).contains("Both keys are the same"));
        assert!(note_for(&other_key).contains("key differs"));
        assert!(note_for("").contains("no working key"));
        // A key carried in the certificate PEM is compared too.
        let with_key = |project_key: &str| {
            let config = vec![rule("k.test", &cert, &key, "/c/cert.pem", "")];
            let bundle = format!("{cert}\n{project_key}");
            let project = vec![rule("k.test", &bundle, "", "/p/cert.pem", "")];
            let mut config = config;
            config[0].cert_pem = bundle.clone();
            ClientCertRule::merge_config_rules(&config, &project)
                .1
                .remove(0)
        };
        assert!(with_key(&key).contains("Both keys are the same"));
        let different = note_for(&other_key);
        assert!(!different.contains("PRIVATE KEY"));
        // No line of either key's base64 body is in the note.
        for body in key.lines().chain(other_key.lines()) {
            if !body.contains("-----") && body.len() > 8 {
                assert!(!different.contains(body), "{different}");
            }
        }
        // #886 item 2: host patterns compare case-insensitively; the same
        // certificate for another host is a different rule and stays.
        let shouting = vec![
            rule("H.TEST", "CERT", "K", "/p/cert.pem", "/p/key.pem"),
            rule("elsewhere.test", "CERT", "K", "/p/cert.pem", "/p/key.pem"),
        ];
        let (merged, notes) = ClientCertRule::merge_config_rules(&config, &shouting);
        assert_eq!(merged.len(), 2, "only the same-host copy is dropped");
        assert_eq!(merged[1].host_pattern, "elsewhere.test");
        assert_eq!(notes.len(), 1, "{notes:?}");
        // A path with control characters is escaped in the note.
        let crafted = vec![rule("h.test", "CERT", "K", "/p/\u{1b}[2Jx\nforged", "/k")];
        let (_, notes) = ClientCertRule::merge_config_rules(&config, &crafted);
        assert!(
            !notes[0].contains('\u{1b}') && !notes[0].contains('\n'),
            "{notes:?}"
        );
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The system openssl: `/usr/bin/openssl` where it exists, else the
    /// one on PATH (Windows runners carry Git's).
    fn openssl_bin() -> &'static str {
        if std::path::Path::new("/usr/bin/openssl").exists() {
            "/usr/bin/openssl"
        } else {
            "openssl"
        }
    }

    fn openssl(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new(openssl_bin())
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run openssl");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The function Settings and headless both call. A PKCS#12 generated
    /// here (not committed) loads, a wrong password is the existing error,
    /// and a PEM file still loads.
    #[test]
    fn pkcs12_client_certificate_loads_and_a_wrong_password_is_rejected() {
        let dir = std::env::temp_dir().join(format!("wp-p12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TempDir(dir.clone());

        openssl(
            &dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-nodes",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
                "-days",
                "1",
                "-subj",
                "/CN=client.test",
            ],
        );
        openssl(
            &dir,
            &[
                "pkcs12",
                "-export",
                "-inkey",
                "key.pem",
                "-in",
                "cert.pem",
                "-out",
                "client.p12",
                "-passout",
                "pass:secret",
            ],
        );
        openssl(
            &dir,
            &[
                "pkcs12",
                "-export",
                "-inkey",
                "key.pem",
                "-in",
                "cert.pem",
                "-out",
                "empty.p12",
                "-passout",
                "pass:",
            ],
        );
        let p12 = dir.join("client.p12");
        let pfx = dir.join("client.pfx");
        std::fs::copy(&p12, &pfx).unwrap();
        let p12 = p12.to_str().unwrap();
        let pfx = pfx.to_str().unwrap();
        let empty = dir.join("empty.p12");
        let empty = empty.to_str().unwrap();
        let cert = dir.join("cert.pem");
        let cert = cert.to_str().unwrap();
        let key = dir.join("key.pem");
        let key = key.to_str().unwrap();

        // macOS's /usr/bin/openssl is LibreSSL; name the tool that made
        // the archive if it does not load (GV-5).
        let rule = ClientCertRule::from_files("mtls.test", p12, "", "secret").unwrap_or_else(|e| {
            let version = std::process::Command::new(openssl_bin())
                .arg("version")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            panic!("{e} (archive made by {version})")
        });
        assert_eq!(rule.host_pattern, "mtls.test");
        assert!(rule.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(
            rule.key_pem.contains("BEGIN PRIVATE KEY"),
            "expected a PKCS#8 key"
        );

        let via_flag = ClientCertRule::from_option(&format!("mtls.test={p12},secret")).unwrap();
        assert_eq!(via_flag.cert_pem, rule.cert_pem);
        assert_eq!(via_flag.key_pem, rule.key_pem);

        let via_pfx = ClientCertRule::from_files("mtls.test", pfx, "", "secret").unwrap();
        assert_eq!(via_pfx.cert_pem, rule.cert_pem);

        let via_empty = ClientCertRule::from_files("mtls.test", empty, "", "").unwrap();
        assert!(via_empty.cert_pem.contains("BEGIN CERTIFICATE"));

        match ClientCertRule::from_files("mtls.test", p12, "", "wrong") {
            Err(ClientCertError::Invalid(_)) => {}
            Err(other) => panic!("wrong password should be Invalid, got {other}"),
            Ok(_) => panic!("wrong password should be rejected"),
        }
        let wrong_flag = ClientCertRule::from_option(&format!("mtls.test={p12},wrong"));
        assert!(matches!(wrong_flag, Err(ClientCertError::Invalid(_))));

        let pem = ClientCertRule::from_files("mtls.test", cert, key, "").unwrap();
        let (p12_chain, _) =
            webprobe_support::tls::client_identity(&rule.cert_pem, &rule.key_pem).unwrap();
        let (pem_chain, _) =
            webprobe_support::tls::client_identity(&pem.cert_pem, &pem.key_pem).unwrap();
        assert_eq!(p12_chain[0].as_ref(), pem_chain[0].as_ref());
        let pem_flag = ClientCertRule::from_option(&format!("mtls.test={cert},{key}")).unwrap();
        assert_eq!(pem_flag.cert_pem, pem.cert_pem);

        // #698 d, e: the paths saved with a rule are absolute, and a project
        // reads a key file only from an absolute path to a regular file of
        // at most SAVED_PEM_MAX bytes.
        assert!(std::path::Path::new(&pem.key_path).is_absolute());
        assert!(std::path::Path::new(&pem.cert_path).is_absolute());
        let cert_only = crate::project::strip_private_keys(&pem.cert_pem);
        let saved = |key_path: &str| {
            let empty_store = crate::keystore::InMemoryKeyStore::default();
            let load = crate::project::load_client_certificates(
                &[crate::project::ProjectClientCertificate {
                    host: "mtls.test".into(),
                    certificate_pem: cert_only.clone(),
                    key_pem: String::new(),
                    cert_path: String::new(),
                    key_path: key_path.to_string(),
                    key_keychain: String::new(),
                }],
                false,
                &empty_store,
            );
            (!load.rules[0].key_pem.is_empty(), load.key_missing.len())
        };
        assert_eq!(saved(&pem.key_path), (true, 0), "the key file is read");
        assert_eq!(saved("key.pem"), (false, 1), "a relative path is not read");
        assert_eq!(
            saved(dir.to_str().unwrap()),
            (false, 1),
            "a directory is not a key file"
        );
        let big = std::env::temp_dir().join(format!("webprobe-big-key-{}.pem", std::process::id()));
        let mut text = std::fs::read_to_string(&pem.key_path).unwrap();
        text.push_str(&"\n".repeat(crate::project::SAVED_PEM_MAX as usize));
        std::fs::write(&big, text).unwrap();
        assert_eq!(
            saved(big.to_str().unwrap()),
            (false, 1),
            "a file over the size limit is not read"
        );
        let _ = std::fs::remove_file(big);

        // #698 h: adding the certificate again replaces the keyless entry
        // the project left, so the new rule is the one that matches.
        let keyless = ClientCertRule {
            host_pattern: "MTLS.test".into(),
            cert_pem: cert_only.clone(),
            ..Default::default()
        };
        assert!(keyless.keyless() && !pem.keyless());
        let other = ClientCertRule {
            host_pattern: "other.test".into(),
            cert_pem: cert_only.clone(),
            ..Default::default()
        };
        let mut rules = vec![other.clone(), keyless];
        assert!(
            ClientCertRule::add_to(&mut rules, pem.clone()).replaced,
            "replaced"
        );
        assert_eq!(rules.len(), 2);
        assert!(!rules[1].keyless() && rules[1].host_pattern == "mtls.test");
        assert!(rules[0].keyless(), "another host's entry is untouched");
        // A working entry for the host is not replaced: the new one is added.
        assert!(!ClientCertRule::add_to(&mut rules, pem.clone()).replaced);
        assert_eq!(rules.len(), 3);
    }

    /// #1022, review of #1096: a removed or replaced rule's keychain entry
    /// is deleted, unless another rule still names the same reference or
    /// the reference is not the rule's own.
    #[test]
    fn a_rule_that_goes_releases_its_keychain_entry() {
        use crate::keystore::{
            client_cert_key_reference, key_store, new_client_cert_key_reference,
        };
        let shared = crate::net::Shared::in_memory();
        let (cert, _) = shared.mitm.client_certificate("release").unwrap();
        let rule = |host: &str, reference: &str| ClientCertRule {
            host_pattern: host.into(),
            cert_pem: cert.clone(),
            key_keychain: reference.into(),
            ..Default::default()
        };
        let store = key_store();
        // Removed, nobody else uses it: deleted.
        let own = new_client_cert_key_reference("release-a.test", &cert).unwrap();
        store.set(&own, "SECRET-A").unwrap();
        rule("release-a.test", &own)
            .release_key_reference(&[])
            .unwrap();
        assert_eq!(store.get(&own), None);
        // Another rule still uses it: kept.
        let kept = new_client_cert_key_reference("release-b.test", &cert).unwrap();
        store.set(&kept, "SECRET-B").unwrap();
        let other = rule("release-b.test", &kept);
        rule("release-b.test", &kept)
            .release_key_reference(std::slice::from_ref(&other))
            .unwrap();
        assert_eq!(store.get(&kept).as_deref(), Some("SECRET-B"));
        // A project that names another host's reference, or the host-only
        // form, deletes nothing.
        rule("evil.test", &kept).release_key_reference(&[]).unwrap();
        assert_eq!(store.get(&kept).as_deref(), Some("SECRET-B"));
        let legacy = client_cert_key_reference("release-c.test");
        store.set(&legacy, "SECRET-C").unwrap();
        rule("release-c.test", &legacy)
            .release_key_reference(&[])
            .unwrap();
        assert_eq!(store.get(&legacy).as_deref(), Some("SECRET-C"));
        // A rule with no reference has nothing to delete.
        rule("none.test", "").release_key_reference(&[]).unwrap();
        // Replacing a keyless entry that named its own reference releases it.
        let mut rules = vec![rule("release-b.test", &kept)];
        let fresh = ClientCertRule {
            host_pattern: "release-b.test".into(),
            ..Default::default()
        };
        // `fresh` is keyless too, which add_to still treats as a new entry
        // for the host; the old entry is replaced and its secret deleted.
        let added = ClientCertRule::add_to(&mut rules, fresh);
        assert!(added.replaced && added.orphaned.is_none());
        assert_eq!(store.get(&kept), None);
        let _ = store.delete(&legacy);
    }
}
