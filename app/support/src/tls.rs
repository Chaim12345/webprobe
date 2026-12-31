// The proxy's certificate authority and per-host TLS server configurations for
// CONNECT. Like Burp's CA (kept in its user settings), the CA persists across
// restarts so a browser or OS that trusts it keeps trusting it: the key and
// certificate parameters live in ~/.config/webprobe/ca.json (mode 0600; set
// WEBPROBE_CA_DIR to move it). No operating-system trust store is touched.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use zeroize::{Zeroize, Zeroizing};

use crate::sync::Mutex;

use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, SerialNumber,
};
use rsa::pkcs8::EncodePrivateKey;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use time::{Duration, OffsetDateTime};

const RSA_BITS: usize = 2048;
const CA_SERIAL_BITS: usize = 32;
const CA_NOT_BEFORE_YEAR: i32 = 2014;
const CA_VALIDITY_YEARS: i32 = 10;
const LEAF_BACKDATE_DAYS: i64 = 14;
const LEAF_VALIDITY_DAYS: i64 = 199;

/// PEM or DER input: the first PEM block's contents, or the bytes as they are.
fn der_of(input: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(input);
    if let (Some(a), Some(b)) = (text.find("-----BEGIN "), text.find("-----END ")) {
        let body_start = text[a..].find('\n').map(|i| a + i + 1).unwrap_or(a);
        // END before the line after BEGIN: not a PEM block (no reversed range).
        let b64: String = text
            .get(body_start..b)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(d) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64) {
            return d;
        }
    }
    input.to_vec()
}

/// Check that `cert` is a CA certificate and `key` its private key (PEM or
/// DER; PKCS#8 key), without writing either anywhere.
pub fn check_ca_pair(cert: &[u8], key: &[u8]) -> Result<(Vec<u8>, KeyPair), String> {
    let (cert_der, key_pkcs8) = (der_of(cert), Zeroizing::new(der_of(key)));
    let (_, cert) = x509_parser::parse_x509_certificate(&cert_der)
        .map_err(|e| format!("not an X.509 certificate: {e}"))?;
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|b| b.value.ca);
    if !is_ca {
        return Err(
            "the certificate is not a CA certificate (basicConstraints CA:TRUE missing)".into(),
        );
    }
    let key = KeyPair::try_from(key_pkcs8.as_slice())
        .map_err(|e| format!("private key (PKCS#8 expected): {e}"))?;
    if key.public_key_der() != cert.public_key().raw {
        return Err("the private key does not belong to the certificate".into());
    }
    drop(cert);
    Ok((cert_der, key))
}

/// Import a CA certificate and its private key (PEM or DER; PKCS#8 key),
/// as Burp's "Import certificate and key". It replaces the saved CA in `dir`
/// and takes effect on the next start. Returns the new CA's SHA-256
/// fingerprint and where the CA before it is kept. After an error the CA
/// that was in force still is.
pub fn import_ca(
    dir: &std::path::Path,
    cert: &[u8],
    key: &[u8],
) -> Result<(String, Option<std::path::PathBuf>), String> {
    let (cert_der, key_der) = (der_of(cert), Zeroizing::new(der_of(key)));
    check_ca_pair(&cert_der, &key_der)?;
    let enc = |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b);
    // Built as text, not as a JSON value: every copy of the key made here
    // is wiped when it goes out of scope. Base64 needs no JSON escaping.
    let key_b64 = Zeroizing::new(enc(&key_der));
    let saved = Zeroizing::new(format!(
        r#"{{"imported":true,"cert_der":"{}","key_pkcs8":"{}"}}"#,
        enc(&cert_der),
        key_b64.as_str()
    ));
    let _lock = lock_ca(dir).map_err(|e| format!("cannot lock CA directory: {e}"))?;
    let file = dir.join("ca.json");
    // The old CA gets its second name first and loses the first one only to
    // the new file, so there is a CA at every moment.
    let mut kept = None;
    if file.exists() {
        let backup = retired_name(dir);
        std::fs::hard_link(&file, &backup)
            .or_else(|_| std::fs::copy(&file, &backup).map(|_| ()))
            .map_err(|e| format!("Could not keep the current CA: {e}"))?;
        kept = Some(backup);
    }
    if let Err(e) = write_private(dir, &file, saved.as_bytes()) {
        if let Some(backup) = kept {
            let _ = crate::files::remove(&backup);
        }
        return Err(format!("{}: {e}", file.display()));
    }
    use sha2::Digest;
    let fingerprint = sha2::Sha256::digest(&cert_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok((fingerprint, kept))
}

/// The name a CA that is no longer used gets.
fn retired_name(dir: &std::path::Path) -> std::path::PathBuf {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    dir.join(format!("ca.json.retired-{secs}"))
}

/// The operating system's random source, in the shape `rsa` 0.10 takes
/// (rand_core 0.10). The rest of the workspace is on rand 0.8, whose `OsRng`
/// does the actual work.
pub struct OsRandom;

impl rsa::rand_core::TryRng for OsRandom {
    type Error = rand::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, dst)
    }
}

impl rsa::rand_core::TryCryptoRng for OsRandom {}

fn generate_rsa_key() -> Result<KeyPair, String> {
    let key = rsa::PrivateKey::new(&mut OsRandom, RSA_BITS)
        .map_err(|e| format!("generate RSA key: {e}"))?;
    let der = key
        .to_pkcs8_der()
        .map_err(|e| format!("encode RSA key: {e}"))?;
    KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der.as_bytes()),
        &PKCS_RSA_SHA256,
    )
    .map_err(|e| format!("import RSA key: {e}"))
}

fn add_calendar_years(value: OffsetDateTime, years: i32) -> Result<OffsetDateTime, String> {
    let year = value.year() + years;
    value
        .replace_year(year)
        .or_else(|_| value.replace_day(28).and_then(|v| v.replace_year(year)))
        .map_err(|e| format!("set certificate year: {e}"))
}

// burp.Zg88.Z_: set CA notBefore to 2014 only when the current year is later.
fn ca_not_before_year(current_year: i32) -> i32 {
    current_year.min(CA_NOT_BEFORE_YEAR)
}

struct CaSeed {
    serial: u64,
    not_before: i64,
    not_after: i64,
}

/// Where the CA is kept: $WEBPROBE_CA_DIR, else with the settings
/// ([`crate::paths::config_dir`]).
pub fn default_ca_dir() -> Option<std::path::PathBuf> {
    if let Some(d) = std::env::var_os("WEBPROBE_CA_DIR") {
        return Some(d.into());
    }
    crate::paths::config_dir()
}

/// "Regenerate CA certificate": set the stored CA aside (renamed, not
/// deleted) so the next start creates a new one. Like Burp, the running
/// session keeps the old CA until restart. Returns the backup path.
pub fn retire_ca(dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let _lock = lock_ca(dir).map_err(|e| format!("cannot lock CA directory: {e}"))?;
    let file = dir.join("ca.json");
    if !file.exists() {
        return Err(format!("No stored CA at {}", file.display()));
    }
    let backup = retired_name(dir);
    crate::files::replace(&file, &backup)
        .map_err(|e| format!("Could not set the CA aside: {e}"))?;
    Ok(backup)
}

/// Serialize CA creation/import/retirement across processes. Keep the lock
/// file in place; removing it could give waiters different inodes to lock.
fn lock_ca(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(dir)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(dir.join(".ca.lock"))?;
    file.lock()?;
    Ok(file)
}

/// Write a private key through a fresh, exclusive, owner-only temporary file.
/// A stale one, including a symlink, is never opened or truncated.
fn write_private(
    dir: &std::path::Path,
    file: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    crate::files::write_private_atomic(file, bytes)
}

/// Per-host TLS configurations kept in memory at most.
const MAX_CACHED_HOSTS: usize = 4096;

pub struct MitmAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    next_serial: AtomicI32,
    hosts: Mutex<HashMap<String, Arc<ServerConfig>>>,
    /// One key pair for every per-host certificate, made on first use: a
    /// fresh 2048-bit RSA key per host cost a key generation on every new
    /// site (Burp's generated certificates share one key too).
    leaf_key: std::sync::OnceLock<KeyPair>,
    /// The one certificate of a listener that shows a self-signed one, made
    /// on first use.
    self_signed: std::sync::OnceLock<CertificateDer<'static>>,
    /// False for a CA held only in memory (tests): it touched no path.
    persisted: bool,
    problem: Option<String>,
}

/// The parsed `ca.json`. It holds the private key as a string, which is
/// wiped when this drops.
struct SavedCa(serde_json::Value);

impl Drop for SavedCa {
    fn drop(&mut self) {
        if let Some(serde_json::Value::String(key)) = self.0.get_mut("key_pkcs8") {
            key.zeroize();
        }
    }
}

/// The CA's and the shared leaf's private keys do not outlive the authority
/// in memory.
impl Drop for MitmAuthority {
    fn drop(&mut self) {
        self.ca_key.zeroize();
        if let Some(key) = self.leaf_key.get_mut() {
            key.zeroize();
        }
    }
}

impl MitmAuthority {
    /// The persistent CA (created on first run), or an in-memory one in tests.
    pub fn new() -> Result<Self, String> {
        if cfg!(test) || cfg!(feature = "test-ca") {
            return Self::load_or_create(None);
        }
        Self::load_or_create(default_ca_dir())
    }

    /// True when this CA exists only in memory, so no path was read or
    /// written. Tests assert this to prove the test CA is isolated.
    pub fn is_in_memory(&self) -> bool {
        !self.persisted
    }

    /// Why this is not the CA of the user's CA folder, in words for the user.
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// A CA held only in memory. Test harnesses use this so no test can read
    /// or create the real user CA (`$WEBPROBE_CA_DIR` / `$XDG_CONFIG_HOME` /
    /// `~/.config`), whatever crate boundary the test binary lives on.
    pub fn in_memory() -> Result<Self, String> {
        Self::load_or_create(None)
    }

    /// Load the CA saved in `dir`, or create one and save it there.
    pub fn load_or_create(dir: Option<std::path::PathBuf>) -> Result<Self, String> {
        // Lock before checking for the file and retain the lock until the
        // newly generated authority is installed. Concurrent first launches
        // therefore load the same CA rather than replacing each other's key.
        // A directory that cannot hold the lock (read-only) is not fatal: an
        // existing CA still loads, and a new one lives for this run only.
        let _lock = dir.as_ref().and_then(|d| match lock_ca(d) {
            Ok(lock) => Some(lock),
            Err(_e) => {
                tracing::warn!(target: "webprobe", event_code = "tls.ca.lock_failed", "Could not lock the CA directory; continuing without the lock");
                None
            }
        });
        let file = dir.as_ref().map(|d| d.join("ca.json"));
        if let Some(f) = &file {
            // The file holds the private key: wipe this copy after use.
            let read = crate::util::read_text_file_capped(f, crate::util::MAX_TEXT_FILE_BYTES)
                .map(Zeroizing::new);
            let problem = match read {
                Ok(text) => match Self::from_saved(&text) {
                    Ok(mut ca) => {
                        ca.persisted = true;
                        return Ok(ca);
                    }
                    Err(e) => e,
                },
                // Only a CA that was never made is made now. One that cannot
                // be read may be imported and trusted by many clients.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => e.to_string(),
            };
            if !problem.is_empty() {
                tracing::error!(target: "webprobe", event_code = "tls.ca.unreadable", "The CA file cannot be read; using a temporary CA");
                let mut ca = Self::load_or_create(None)?;
                ca.problem = Some(format!(
                    "The CA certificate file {} cannot be read ({problem}). It is left as it is. Until WebProbe is started again with a readable file, it uses a temporary CA that no client trusts. Restore the file, or regenerate the CA certificate in the Proxy settings.",
                    f.display()
                ));
                return Ok(ca);
            }
        }
        let now = OffsetDateTime::now_utc();
        let mut rng = rand::rngs::OsRng;
        let mut serial_bytes = [0u8; CA_SERIAL_BITS / 8];
        rng.fill_bytes(&mut serial_bytes);
        let seed = CaSeed {
            serial: u64::from(u32::from_be_bytes(serial_bytes)),
            not_before: add_calendar_years(now, ca_not_before_year(now.year()) - now.year())?
                .unix_timestamp(),
            not_after: add_calendar_years(now, CA_VALIDITY_YEARS)?.unix_timestamp(),
        };
        let ca_key = generate_rsa_key()?;
        let mut save_error = None;
        if let (Some(d), Some(f)) = (&dir, &file) {
            let key_der = Zeroizing::new(ca_key.serialize_der());
            let key_b64 = Zeroizing::new(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                key_der.as_slice(),
            ));
            // Text, not a JSON value, so each copy of the key is wiped.
            let saved = Zeroizing::new(format!(
                r#"{{"serial":{},"not_before":{},"not_after":{},"key_pkcs8":"{}"}}"#,
                seed.serial,
                seed.not_before,
                seed.not_after,
                key_b64.as_str()
            ));
            // Not fatal: a read-only config directory must not stop the
            // app from starting. The CA then lives for this run only.
            if let Err(e) = write_private(d, f, saved.as_bytes()) {
                tracing::error!(target: "webprobe", event_code = "tls.ca.save_failed", "Could not persist CA; it will change on next start");
                save_error = Some(format!(
                    "The new CA certificate could not be saved in {} ({e}). It will be another one at the next start.",
                    f.display()
                ));
            }
        }
        let mut ca = Self::from_seed(&seed, ca_key)?;
        ca.persisted = dir.is_some() && save_error.is_none();
        ca.problem = save_error;
        Ok(ca)
    }

    fn from_saved(text: &str) -> Result<Self, String> {
        let v = SavedCa(serde_json::from_str(text).map_err(|e| e.to_string())?);
        let v = &v.0;
        if v["imported"].as_bool() == Some(true) {
            let b64 = |k: &str| {
                base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    v[k].as_str().unwrap_or_default(),
                )
                .map_err(|e| format!("{k}: {e}"))
            };
            let key = Zeroizing::new(b64("key_pkcs8")?);
            return Self::from_imported(&b64("cert_der")?, &key);
        }
        let seed = CaSeed {
            serial: v["serial"].as_u64().ok_or("no serial")?,
            not_before: v["not_before"].as_i64().ok_or("no not_before")?,
            not_after: v["not_after"].as_i64().ok_or("no not_after")?,
        };
        let der = Zeroizing::new(
            base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                v["key_pkcs8"].as_str().ok_or("no key")?,
            )
            .map_err(|e| e.to_string())?,
        );
        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(der.as_slice()),
            &PKCS_RSA_SHA256,
        )
        .map_err(|e| format!("CA key: {e}"))?;
        Self::from_seed(&seed, key)
    }

    /// The CA certificate is rebuilt from its saved parameters and key; RSA
    /// PKCS#1 v1.5 signatures are deterministic, so it is byte-identical to
    /// the one a browser or OS was told to trust.
    fn from_seed(seed: &CaSeed, ca_key: KeyPair) -> Result<Self, String> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "WebProbe Local CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params.serial_number = Some(SerialNumber::from(seed.serial));
        params.not_before =
            OffsetDateTime::from_unix_timestamp(seed.not_before).map_err(|e| e.to_string())?;
        params.not_after =
            OffsetDateTime::from_unix_timestamp(seed.not_after).map_err(|e| e.to_string())?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| format!("generate CA: {e}"))?;
        let ca_der = ca_cert.der().clone();
        let ca_pem = ca_cert.pem();
        let now = OffsetDateTime::now_utc();
        let leaf_seed = (now.unix_timestamp_nanos() / 1_000_000) as i32;
        Ok(Self {
            ca_cert,
            ca_key,
            ca_der,
            ca_pem,
            next_serial: AtomicI32::new(leaf_seed),
            hosts: Mutex::new(HashMap::new()),
            leaf_key: std::sync::OnceLock::new(),
            self_signed: std::sync::OnceLock::new(),
            persisted: false,
            problem: None,
        })
    }

    /// A CA the user imported: leaf certificates are issued under its own
    /// subject and key, and the original certificate is the one exported
    /// and trusted.
    fn from_imported(cert_der: &[u8], key_pkcs8: &[u8]) -> Result<Self, String> {
        let (_, key) = check_ca_pair(cert_der, key_pkcs8)?;
        let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(cert_der.to_vec()))
            .map_err(|e| format!("CA certificate: {e}"))?;
        let issuer = params
            .self_signed(&key)
            .map_err(|e| format!("CA certificate: {e}"))?;
        let ca_der = CertificateDer::from(cert_der.to_vec());
        let ca_pem = crate::tls::pem_armor(cert_der, "CERTIFICATE");
        let leaf_seed = (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i32;
        Ok(Self {
            ca_cert: issuer,
            ca_key: key,
            ca_der,
            ca_pem,
            next_serial: AtomicI32::new(leaf_seed),
            hosts: Mutex::new(HashMap::new()),
            leaf_key: std::sync::OnceLock::new(),
            self_signed: std::sync::OnceLock::new(),
            persisted: false,
            problem: None,
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// SHA-256 of the CA certificate, as colon-separated hex (what browsers
    /// show as the certificate fingerprint).
    pub fn ca_fingerprint(&self) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(self.ca_der.as_ref())
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn ca_der(&self) -> CertificateDer<'static> {
        self.ca_der.clone()
    }

    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        self.listener_config(host, false)
    }

    /// The MITM config for a client of the proxy listener: with `http2`
    /// (the listener's "Support HTTP/2" option, Burp default on) ALPN offers
    /// `h2` before `http/1.1`; without, no ALPN (HTTP/1.1).
    pub fn listener_config(&self, host: &str, http2: bool) -> Result<Arc<ServerConfig>, String> {
        // Built under the cache lock: with the shared leaf key a build is one
        // signature, and two connections to a new host no longer both build.
        let key = if http2 {
            format!("{host}\0h2")
        } else {
            host.to_string()
        };
        let mut hosts = self.hosts.lock();
        if let Some(config) = hosts.get(&key) {
            return Ok(config.clone());
        }
        let config = self.build_config(host, alpn_of(http2))?;
        // Bounded: a crawl over many hosts must not grow this forever.
        if hosts.len() >= MAX_CACHED_HOSTS {
            hosts.clear();
        }
        hosts.insert(key, config.clone());
        Ok(config)
    }

    /// A fresh server config (not cached) advertising the given ALPN protocols,
    /// e.g. `h2` for an HTTP/2 upstream test server.
    pub fn server_config_with_alpn(
        &self,
        host: &str,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, String> {
        self.build_config(host, alpn)
    }

    /// A server config that requires and verifies client certificates signed by
    /// the given roots (upstream mTLS test servers).
    pub fn server_config_with_client_auth(
        &self,
        host: &str,
        client_roots: RootCertStore,
    ) -> Result<Arc<ServerConfig>, String> {
        use rustls::server::WebPkiClientVerifier;
        let verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
            .build()
            .map_err(|e| format!("configure client verifier: {e}"))?;
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|e| format!("invalid host for certificate: {e}"))?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let not_before = OffsetDateTime::now_utc() - Duration::days(LEAF_BACKDATE_DAYS);
        params.not_before = not_before;
        params.not_after = not_before + Duration::days(LEAF_VALIDITY_DAYS);
        let serial = self
            .next_serial
            .fetch_add(1, Ordering::Relaxed)
            .unsigned_abs();
        params.serial_number = Some(SerialNumber::from(u64::from(serial)));
        let leaf_key = generate_rsa_key()?;
        let leaf = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("sign host certificate: {e}"))?;
        let chain = vec![leaf.der().clone(), self.ca_der.clone()];
        let key = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key.into())
            .map_err(|e| format!("configure host TLS: {e}"))?;
        Ok(Arc::new(config))
    }

    /// A client certificate signed by this CA, returned as PEM strings
    /// (certificate, PKCS8 private key) for upstream mTLS.
    pub fn client_certificate(&self, common_name: &str) -> Result<(String, String), String> {
        let mut params = CertificateParams::new(Vec::new())
            .map_err(|e| format!("invalid client certificate name: {e}"))?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let not_before = OffsetDateTime::now_utc() - Duration::days(LEAF_BACKDATE_DAYS);
        params.not_before = not_before;
        params.not_after = not_before + Duration::days(LEAF_VALIDITY_DAYS);
        let serial = self
            .next_serial
            .fetch_add(1, Ordering::Relaxed)
            .unsigned_abs();
        params.serial_number = Some(SerialNumber::from(u64::from(serial)));
        let key = generate_rsa_key()?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("sign client certificate: {e}"))?;
        Ok((cert.pem(), pem_armor(&key.serialize_der(), "PRIVATE KEY")))
    }

    fn build_config(&self, host: &str, alpn: Vec<Vec<u8>>) -> Result<Arc<ServerConfig>, String> {
        let chain = self.host_chain(host).map_err(|e| e.0)?;
        self.config_of(chain, alpn, &[]).map_err(|e| e.0)
    }

    /// The key of every certificate this authority makes for a host.
    fn leaf_key(&self) -> Result<&KeyPair, ServerIdentityError> {
        match self.leaf_key.get() {
            Some(k) => Ok(k),
            None => {
                let k = generate_rsa_key().map_err(ServerIdentityError)?;
                let _ = self.leaf_key.set(k);
                let made = self.leaf_key.get();
                made.ok_or_else(|| ServerIdentityError("leaf key unavailable".into()))
            }
        }
    }

    /// What a certificate for `host` holds, before it is signed.
    fn leaf_params(&self, host: &str) -> Result<CertificateParams, ServerIdentityError> {
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|e| ServerIdentityError(format!("invalid host for certificate: {e}")))?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let not_before = OffsetDateTime::now_utc() - Duration::days(LEAF_BACKDATE_DAYS);
        params.not_before = not_before;
        params.not_after = not_before + Duration::days(LEAF_VALIDITY_DAYS);
        // Java uses Math.abs(previous), then wrapping increment. rcgen only emits positive serials;
        // unsigned_abs deliberately maps Java's negative MIN_VALUE overflow to +2147483648.
        let serial = self
            .next_serial
            .fetch_add(1, Ordering::Relaxed)
            .unsigned_abs();
        params.serial_number = Some(SerialNumber::from(u64::from(serial)));
        Ok(params)
    }

    /// A certificate for `host` signed by this authority, and the
    /// authority's own after it.
    fn host_chain(&self, host: &str) -> Result<Vec<CertificateDer<'static>>, ServerIdentityError> {
        let mut params = self.leaf_params(host)?;
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(self.leaf_key()?, &self.ca_cert, &self.ca_key)
            .map_err(|e| ServerIdentityError(format!("sign host certificate: {e}")))?;
        Ok(vec![leaf.der().clone(), self.ca_der.clone()])
    }

    /// The one certificate that no authority signed, for a listener set to
    /// show a self-signed certificate. A client that checks certificates
    /// refuses it, whatever it trusts.
    fn self_signed_chain(&self) -> Result<Vec<CertificateDer<'static>>, ServerIdentityError> {
        if self.self_signed.get().is_none() {
            let made = self
                .leaf_params(SELF_SIGNED_NAME)?
                .self_signed(self.leaf_key()?)
                .map_err(|e| {
                    ServerIdentityError(format!("sign the self-signed certificate: {e}"))
                })?;
            let _ = self.self_signed.set(made.der().clone());
        }
        let cert = (self.self_signed.get())
            .ok_or_else(|| ServerIdentityError("no self-signed certificate".into()))?;
        Ok(vec![cert.clone()])
    }

    /// A server config that shows `chain` with the key of this authority's
    /// host certificates. No `protocols` means the usual ones.
    fn config_of(
        &self,
        chain: Vec<CertificateDer<'static>>,
        alpn: Vec<Vec<u8>>,
        protocols: &[ListenerProtocol],
    ) -> Result<Arc<ServerConfig>, ServerIdentityError> {
        let key = PrivatePkcs8KeyDer::from(self.leaf_key()?.serialize_der());
        server_config_of(chain, key.into(), alpn, protocols)
    }

    /// The config for a client of a proxy listener that does not use the
    /// usual certificate or the usual protocols. See
    /// [`listener_config`](Self::listener_config) for `http2`.
    pub fn listener_config_with(
        &self,
        host: &str,
        http2: bool,
        certificate: &ListenerCertificate,
        protocols: &[ListenerProtocol],
    ) -> Result<Arc<ServerConfig>, ServerIdentityError> {
        let (name, tag) = match certificate {
            ListenerCertificate::PerHost if protocols.is_empty() => {
                return self
                    .listener_config(host, http2)
                    .map_err(ServerIdentityError);
            }
            ListenerCertificate::PerHost => (host, "host"),
            ListenerCertificate::FixedHost(name) => (name.as_str(), "fixed"),
            ListenerCertificate::SelfSigned => ("", "self"),
            ListenerCertificate::Custom(identity) => {
                let (chain, key) = &**identity;
                return server_config_of(chain.clone(), key.clone_key(), alpn_of(http2), protocols);
            }
        };
        let offered: Vec<&str> = protocols.iter().map(|p| p.name()).collect();
        let key = format!("{name}\0{tag}\0{http2}\0{}", offered.join(","));
        let mut hosts = self.hosts.lock();
        if let Some(config) = hosts.get(&key) {
            return Ok(config.clone());
        }
        let chain = match certificate {
            ListenerCertificate::SelfSigned => self.self_signed_chain()?,
            _ => self.host_chain(name)?,
        };
        let config = self.config_of(chain, alpn_of(http2), protocols)?;
        if hosts.len() >= MAX_CACHED_HOSTS {
            hosts.clear();
        }
        hosts.insert(key, config.clone());
        Ok(config)
    }
}

/// The name in a listener's self-signed certificate.
const SELF_SIGNED_NAME: &str = "WebProbe self-signed";

/// What a listener offers with "Support HTTP/2" on, and off.
fn alpn_of(http2: bool) -> Vec<Vec<u8>> {
    if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        Vec::new()
    }
}

fn server_config_of(
    chain: Vec<CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    alpn: Vec<Vec<u8>>,
    protocols: &[ListenerProtocol],
) -> Result<Arc<ServerConfig>, ServerIdentityError> {
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = if protocols.is_empty() {
        rustls::DEFAULT_VERSIONS.to_vec()
    } else {
        protocols.iter().map(|p| p.version()).collect()
    };
    let mut config = ServerConfig::builder_with_protocol_versions(&versions)
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| ServerIdentityError(format!("configure host TLS: {e}")))?;
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

/// A TLS protocol a proxy listener can offer its clients. The names are
/// Burp's (`custom_tls_protocols`). Older protocols are not here: the
/// listener's TLS library has none of them.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum ListenerProtocol {
    #[serde(rename = "TLSv1.2")]
    Tls12,
    #[serde(rename = "TLSv1.3")]
    Tls13,
}

impl ListenerProtocol {
    pub const ALL: [ListenerProtocol; 2] = [ListenerProtocol::Tls12, ListenerProtocol::Tls13];

    pub fn name(self) -> &'static str {
        match self {
            ListenerProtocol::Tls12 => "TLSv1.2",
            ListenerProtocol::Tls13 => "TLSv1.3",
        }
    }

    pub fn from_name(name: &str) -> Option<ListenerProtocol> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    fn version(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            ListenerProtocol::Tls12 => &rustls::version::TLS12,
            ListenerProtocol::Tls13 => &rustls::version::TLS13,
        }
    }
}

/// A certificate chain, the leaf first, and its private key.
pub type ServerIdentity = (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

/// The certificate a proxy listener shows a TLS client.
#[derive(Clone, Default)]
pub enum ListenerCertificate {
    /// One for each host the client asks for, signed by the authority.
    #[default]
    PerHost,
    /// One that no authority signed, the same for every host.
    SelfSigned,
    /// One for this host name, signed by the authority, whatever host the
    /// client asks for.
    FixedHost(String),
    /// The user's own certificate and key.
    Custom(Arc<ServerIdentity>),
}

/// Without the key.
impl std::fmt::Debug for ListenerCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ListenerCertificate::PerHost => f.write_str("PerHost"),
            ListenerCertificate::SelfSigned => f.write_str("SelfSigned"),
            ListenerCertificate::FixedHost(name) => write!(f, "FixedHost({name})"),
            ListenerCertificate::Custom(_) => f.write_str("Custom"),
        }
    }
}

/// A CA certificate the user added (Settings > Network > TLS): with upstream
/// verification on, server chains that end at it are accepted.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CustomCa {
    pub name: String,
    pub pem: String,
}

/// One certificate a destination server presented, for the list on the TLS
/// settings page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerCertificate {
    pub host: String,
    pub name: String,
    pub issuer: String,
    /// The CA certificates it was sent with, the nearest first.
    pub intermediates: String,
    der: Vec<u8>,
}

/// A crawl of many hosts must not grow the list without end; the oldest go.
const SERVER_CERTIFICATES_KEPT: usize = 500;

static SERVER_CERTIFICATES: std::sync::Mutex<Vec<ServerCertificate>> =
    std::sync::Mutex::new(Vec::new());

fn server_certificates_lock() -> std::sync::MutexGuard<'static, Vec<ServerCertificate>> {
    SERVER_CERTIFICATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

static SERVER_CERTIFICATES_REVISION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Changes when the list of server certificates does.
pub fn server_certificates_revision() -> u64 {
    SERVER_CERTIFICATES_REVISION.load(std::sync::atomic::Ordering::Relaxed)
}

/// The server certificates seen so far, oldest first.
pub fn server_certificates() -> Vec<ServerCertificate> {
    server_certificates_lock().clone()
}

fn remember_server_certificate(host: &str, der: &[u8], intermediates: &[CertificateDer<'_>]) {
    let mut seen = server_certificates_lock();
    if seen.iter().any(|c| c.host == host && c.der == der) {
        return;
    }
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return;
    };
    let common_name = |n: &x509_parser::x509::X509Name<'_>| {
        n.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| n.to_string())
    };
    let intermediates: Vec<String> = intermediates
        .iter()
        .filter_map(|ca| x509_parser::parse_x509_certificate(ca).ok())
        .map(|(_, ca)| common_name(ca.subject()))
        .collect();
    if seen.len() >= SERVER_CERTIFICATES_KEPT {
        seen.remove(0);
    }
    seen.push(ServerCertificate {
        host: host.to_string(),
        name: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        intermediates: intermediates.join(", "),
        der: der.to_vec(),
    });
    SERVER_CERTIFICATES_REVISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Notes each server's certificate and then leaves the decision to `inner`.
#[derive(Debug)]
struct RecordingVerifier(Arc<dyn rustls::client::danger::ServerCertVerifier>);

impl rustls::client::danger::ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Recorded before the verdict: a refused certificate is the one the
        // user wants to look at.
        remember_server_certificate(&server_name.to_str(), end_entity.as_ref(), intermediates);
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// TLS to the targets the proxy and tools talk to. Like Burp (which does not
/// validate upstream server certificates by default), any certificate is
/// accepted: self-signed, private-CA, expired or wrong-name servers are
/// exactly what gets tested. The handshake signatures are still checked, so
/// the peer must hold the key of the certificate it presents.
pub fn upstream_config() -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier(Arc::new(
            AcceptAnyServerCert(provider),
        ))))
        .with_no_client_auth();
    // Offer HTTP/2 via ALPN; servers without it fall back to HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// One row of Burp's `enabled_protocols` / `enabled_ciphers` lists. A bare
/// string reads as an enabled row.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "NamedRowIn")]
pub struct NamedRow {
    pub enabled: bool,
    pub name: String,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum NamedRowIn {
    Name(String),
    Row {
        #[serde(default = "enabled_by_default")]
        enabled: bool,
        #[serde(default)]
        name: String,
    },
}

fn enabled_by_default() -> bool {
    true
}

impl From<NamedRowIn> for NamedRow {
    fn from(row: NamedRowIn) -> Self {
        match row {
            NamedRowIn::Name(name) => NamedRow {
                enabled: true,
                name,
            },
            NamedRowIn::Row { enabled, name } => NamedRow { enabled, name },
        }
    }
}

fn all_supported() -> String {
    "use_all_supported".to_string()
}

/// TLS negotiation with destination servers (Burp's
/// `project_options.ssl.negotiation`, Settings > Network > TLS), in Burp's
/// key names with Burp 2026.11.3's defaults.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TlsNegotiation {
    /// Kept for round trips; this TLS stack never renegotiates.
    pub allow_unsafe_renegotiation: bool,
    pub disable_ssl_session_resume: bool,
    pub enabled_ciphers: Vec<NamedRow>,
    pub enabled_protocols: Vec<NamedRow>,
    /// `use_all_supported`, or a value naming the custom lists above
    /// (anything with `custom` in it puts them in force).
    #[serde(default = "all_supported")]
    pub tls_negotiation_behavior: String,
    /// Verify the server's certificate chain, name and validity.
    pub enforce_upstream_trust: bool,
    /// Name no server in the handshake (no SNI extension). One of Burp's
    /// user options, not of a project's, so it is left out while off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disable_sni_extension: bool,
    /// #1709: hosts (exact, or `*.example.com`) reached through the legacy
    /// connector, which speaks TLS 1.0 to 1.2 with old cipher suites. Not
    /// one of Burp's keys, so it is left out of the JSON while empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub legacy_tls_hosts: Vec<String>,
}

impl Default for TlsNegotiation {
    fn default() -> Self {
        TlsNegotiation {
            allow_unsafe_renegotiation: false,
            disable_ssl_session_resume: false,
            enabled_ciphers: Vec::new(),
            enabled_protocols: Vec::new(),
            tls_negotiation_behavior: all_supported(),
            enforce_upstream_trust: false,
            disable_sni_extension: false,
            legacy_tls_hosts: Vec::new(),
        }
    }
}

/// A cipher suite's name as Burp (Java) spells it: TLS 1.3 suites are
/// `TLS_AES_128_GCM_SHA256` there and `TLS13_AES_128_GCM_SHA256` here.
fn java_suite_name(suite: &rustls::SupportedCipherSuite) -> String {
    let name = format!("{:?}", suite.suite());
    match name.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => name,
    }
}

impl TlsNegotiation {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// `host` is on the legacy TLS list: the same name, or under a
    /// `*.example.com` entry. Case does not matter.
    pub fn legacy_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.legacy_tls_hosts.iter().any(|entry| {
            let entry = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            match entry.strip_prefix("*.") {
                Some(suffix) => {
                    !suffix.is_empty()
                        && host.len() > suffix.len() + 1
                        && host.ends_with(suffix)
                        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                }
                None => !entry.is_empty() && entry == host,
            }
        })
    }

    /// The custom protocol and cipher lists are in force.
    pub fn custom(&self) -> bool {
        self.tls_negotiation_behavior
            .to_ascii_lowercase()
            .contains("custom")
    }

    /// The protocols this build can speak, in Burp's names.
    pub fn supported_protocols() -> Vec<&'static str> {
        vec!["TLSv1.3", "TLSv1.2"]
    }

    /// The cipher suites this build can offer, in Burp's names.
    pub fn supported_ciphers() -> Vec<String> {
        rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .map(java_suite_name)
            .collect()
    }

    /// What these settings ask for that this build cannot do: one line
    /// each, for the import report and the settings page.
    pub fn unsupported(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.allow_unsafe_renegotiation {
            out.push("allow_unsafe_renegotiation: this TLS stack never renegotiates".to_string());
        }
        if self.custom() {
            let protocols = Self::supported_protocols();
            for row in self.enabled_protocols.iter().filter(|r| r.enabled) {
                if !protocols.contains(&row.name.as_str()) {
                    out.push(format!("protocol {} is not supported", row.name));
                }
            }
            let ciphers = Self::supported_ciphers();
            for row in self.enabled_ciphers.iter().filter(|r| r.enabled) {
                if !ciphers.contains(&row.name) {
                    out.push(format!("cipher {} is not supported", row.name));
                }
            }
        }
        out
    }

    /// The crypto provider and protocol versions these settings leave.
    /// An error when a custom list leaves nothing this build can use: the
    /// caller keeps its previous config rather than widen what was asked.
    fn parts(
        &self,
    ) -> Result<
        (
            Arc<rustls::crypto::CryptoProvider>,
            Vec<&'static rustls::SupportedProtocolVersion>,
        ),
        NegotiationError,
    > {
        let mut provider = rustls::crypto::ring::default_provider();
        let mut versions = vec![&rustls::version::TLS13, &rustls::version::TLS12];
        if self.custom() {
            if !self.enabled_ciphers.is_empty() {
                provider.cipher_suites.retain(|suite| {
                    let name = java_suite_name(suite);
                    self.enabled_ciphers
                        .iter()
                        .any(|row| row.enabled && row.name == name)
                });
                if provider.cipher_suites.is_empty() {
                    return Err(NegotiationError::NoCipher);
                }
            }
            if !self.enabled_protocols.is_empty() {
                let on = |name: &str| {
                    self.enabled_protocols
                        .iter()
                        .any(|row| row.enabled && row.name == name)
                };
                versions.clear();
                if on("TLSv1.3") {
                    versions.push(&rustls::version::TLS13);
                }
                if on("TLSv1.2") {
                    versions.push(&rustls::version::TLS12);
                }
                if versions.is_empty() {
                    return Err(NegotiationError::NoProtocol);
                }
            }
        }
        Ok((Arc::new(provider), versions))
    }

    /// The config tools and the proxy use for destination servers under
    /// these settings. `roots` are what a certificate is checked against
    /// when upstream trust is enforced.
    pub fn upstream_config(
        &self,
        roots: &RootCertStore,
    ) -> Result<Arc<ClientConfig>, NegotiationError> {
        let (provider, versions) = self.parts()?;
        let verifier = self.verifier(&provider, roots)?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)
            .map_err(|e| NegotiationError::Settings(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RecordingVerifier(verifier)))
            .with_no_client_auth();
        self.finish(&mut config);
        Ok(Arc::new(config))
    }

    fn verifier(
        &self,
        provider: &Arc<rustls::crypto::CryptoProvider>,
        roots: &RootCertStore,
    ) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, NegotiationError> {
        if !self.enforce_upstream_trust {
            return Ok(Arc::new(AcceptAnyServerCert(provider.clone())));
        }
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()
        .map_err(|e| NegotiationError::Trust(e.to_string()))?;
        Ok(verifier)
    }

    fn finish(&self, config: &mut ClientConfig) {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.enable_sni = !self.disable_sni_extension;
        if self.disable_ssl_session_resume {
            config.resumption = rustls::client::Resumption::disabled();
        }
    }
}

/// Why TLS negotiation settings cannot be put in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationError {
    NoCipher,
    NoProtocol,
    Settings(String),
    Trust(String),
    /// The client certificate or its key.
    Identity(String),
}

impl std::fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NegotiationError::NoCipher => f.write_str("none of the enabled ciphers is supported"),
            NegotiationError::NoProtocol => {
                f.write_str("none of the enabled protocols is supported")
            }
            NegotiationError::Settings(e) => write!(f, "TLS settings: {e}"),
            NegotiationError::Trust(e) => write!(f, "upstream trust: {e}"),
            NegotiationError::Identity(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for NegotiationError {}

/// WebPKI roots, optionally extended with one or more PEM-encoded roots.
/// A malformed or empty configured file is an error, never a reason to fall
/// back to accepting unverified target certificates.
pub fn upstream_roots(extra_pem: Option<&str>) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(mut rest) = extra_pem {
        let mut count = 0;
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        while let Some(start) = rest.find(BEGIN) {
            rest = &rest[start + BEGIN.len()..];
            let end = rest.find(END).ok_or("incomplete upstream CA PEM")?;
            let encoded: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
            let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)
                .map_err(|e| format!("invalid upstream CA PEM: {e}"))?;
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("invalid upstream CA certificate: {e}"))?;
            count += 1;
            rest = &rest[end + END.len()..];
        }
        if count == 0 {
            return Err("upstream CA file contains no certificates".into());
        }
    }
    Ok(roots)
}

/// A verified client for targets or external services, with caller-supplied
/// roots. Certificate chain, hostname and validity are all checked.
pub fn verified_client_config_with_roots(roots: RootCertStore) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// TLS to WebProbe's own external services (the public OAST server), which
/// must be the real thing: verified against the WebPKI roots.
pub fn verified_client_config() -> Arc<ClientConfig> {
    verified_client_config_with_roots(upstream_roots(None).expect("built-in roots"))
}

/// Environment variable naming a PEM file of extra roots for verified
/// service connections: a private Collaborator server whose certificate
/// chains to a private CA rather than the WebPKI roots (#610). The file is
/// read once per process; see `app/docs/collaborator-private-server.md`.
pub const EXTRA_CA_ENV: &str = "WEBPROBE_EXTRA_CA";

/// Why the verified service config could not be built. Typed rather than a
/// `String` (ADR 0002 phase 6 direction), and never a reason to fall back
/// to WebPKI-only or unverified TLS.
#[derive(Clone, Debug)]
pub enum ServiceConfigError {
    /// The [`EXTRA_CA_ENV`] file could not be read. The io error is kept
    /// as its rendered form so the cached result stays `Clone`.
    ReadExtraCa { path: String, reason: String },
    /// The extra-roots PEM is malformed or empty (`upstream_roots`).
    ExtraCa(String),
}

impl std::fmt::Display for ServiceConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadExtraCa { path, reason } => {
                write!(f, "read extra CA file {path}: {reason}")
            }
            Self::ExtraCa(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ServiceConfigError {}

/// The production verified config for WebProbe's own services: WebPKI roots
/// plus the operator-configured extra roots from [`EXTRA_CA_ENV`], if set.
/// Cached, because polls would otherwise rebuild the root store (and reread
/// the file) on every request. A configured-but-unreadable or malformed CA
/// file is an error surfaced to the caller — never a fall back to
/// WebPKI-only, and never to unverified TLS.
pub fn verified_service_config() -> Result<Arc<ClientConfig>, ServiceConfigError> {
    static CONFIG: std::sync::OnceLock<Result<Arc<ClientConfig>, ServiceConfigError>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| match std::env::var_os(EXTRA_CA_ENV) {
            None => verified_service_config_from(None),
            Some(path) => {
                let pem = std::fs::read_to_string(&path).map_err(|e| {
                    ServiceConfigError::ReadExtraCa {
                        path: path.to_string_lossy().into_owned(),
                        reason: e.to_string(),
                    }
                })?;
                verified_service_config_from(Some(&pem))
            }
        })
        .clone()
}

/// The verified service config for a PEM supplied directly (tests, and the
/// [`EXTRA_CA_ENV`] wrapper above).
pub fn verified_service_config_from(
    extra_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, ServiceConfigError> {
    upstream_roots(extra_pem)
        .map(verified_client_config_with_roots)
        .map_err(ServiceConfigError::ExtraCa)
}

#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn pem_armor(der: &[u8], label: &str) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        b64.push(TBL[(n >> 18) as usize & 63] as char);
        b64.push(TBL[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            b64.push(TBL[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            b64.push(TBL[n as usize & 63] as char);
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A client config that presents a client certificate (mTLS) to upstream
/// servers.
pub fn client_auth_config(
    cert_pem: &str,
    key_pem: &str,
    roots: RootCertStore,
) -> Result<Arc<ClientConfig>, String> {
    client_auth_config_with(cert_pem, key_pem, roots, &TlsNegotiation::default())
        .map_err(|e| e.to_string())
}

/// [`client_auth_config`] under the project's TLS negotiation settings.
pub fn client_auth_config_with(
    cert_pem: &str,
    key_pem: &str,
    roots: RootCertStore,
    negotiation: &TlsNegotiation,
) -> Result<Arc<ClientConfig>, NegotiationError> {
    let (chain, key) = client_identity(cert_pem, key_pem).map_err(NegotiationError::Identity)?;
    if !negotiation.is_default() {
        let (provider, versions) = negotiation.parts()?;
        let verifier = negotiation.verifier(&provider, &roots)?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)
            .map_err(|e| NegotiationError::Settings(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RecordingVerifier(verifier)))
            .with_client_auth_cert(chain, key)
            .map_err(|e| {
                NegotiationError::Identity(format!("configure client certificate: {e}"))
            })?;
        negotiation.finish(&mut config);
        return Ok(Arc::new(config));
    }
    // The server is accepted on the same terms as without a client
    // certificate (`upstream_config`): a host that asks for one is usually
    // behind a private CA, and checking it against the public roots made
    // every such handshake fail with "UnknownIssuer". `roots` still tells
    // one policy from another for connection reuse.
    let _ = roots;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| NegotiationError::Settings(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier(Arc::new(
            AcceptAnyServerCert(provider),
        ))))
        .with_client_auth_cert(chain, key)
        .map_err(|e| NegotiationError::Identity(format!("configure client certificate: {e}")))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Why [`server_config_from_pem`] could not build a config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentityError(pub String);

impl std::fmt::Display for ServerIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A server config presenting `cert_pem` (leaf first, then any chain) with
/// `key_pem`, for a WebProbe service that serves TLS itself (the team
/// server). HTTP/1.1 only.
pub fn server_config_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<ServerConfig>, ServerIdentityError> {
    let (chain, key) = client_identity(cert_pem, key_pem).map_err(ServerIdentityError)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ServerIdentityError(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| ServerIdentityError(format!("configure server certificate: {e}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Largest key or certificate file read from a recorded path.
pub const PEM_FILE_MAX: u64 = 1 << 20;

/// Read a PEM file a rule or project names: only an absolute path to a
/// regular file (a FIFO or device could block for ever), and at most `max`
/// bytes. Anything else reads as no file.
pub fn read_pem_file(path: &str, max: u64) -> Option<String> {
    use std::io::Read;
    let path = std::path::Path::new(path);
    if !path.is_absolute() {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(max + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= max).then_some(text)
}

/// A client certificate and its key from PEM text. The certificate text may
/// hold a chain (leaf first). The key is PKCS#8, PKCS#1 (RSA) or SEC1 (EC),
/// and may sit in the certificate text when no separate key is given.
/// The DER public key (SubjectPublicKeyInfo) of the first private key in
/// `pem`, or None when it holds no key or the key's public half cannot be
/// worked out. Two keys are one key pair exactly when these are equal,
/// whatever PEM encoding each file used (#845, #1108 review).
pub fn private_key_public_half(pem: &str) -> Option<Vec<u8>> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let pem = pem.replace("\\n", "\n");
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).ok()?;
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(key)
        .ok()?;
    signing.public_key().map(|spki| spki.as_ref().to_vec())
}

/// [`client_identity`]'s refusal of a key that is another certificate's.
const KEY_MISMATCH: &str = "private key: it does not belong to the certificate";

pub fn client_identity(
    cert_pem: &str,
    key_pem: &str,
) -> Result<
    (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    String,
> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    // A PEM pasted into JSON arrives with its line breaks escaped.
    let cert_pem = cert_pem.replace("\\n", "\n");
    let key_pem = key_pem.replace("\\n", "\n");
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("certificate: {e}"))?;
    if chain.is_empty() {
        return Err("no certificate found (a PEM \"BEGIN CERTIFICATE\" block is needed)".into());
    }
    let key_text = if key_pem.trim().is_empty() {
        &cert_pem
    } else {
        &key_pem
    };
    let key = PrivateKeyDer::from_pem_slice(key_text.as_bytes())
        .map_err(|e| format!("private key: {e} (a PEM PKCS#8, RSA or EC private key is needed)"))?;
    // The key must be the leaf certificate's: one that parses but belongs
    // to another certificate fails every handshake with no word why
    // (review of #1096). A key whose public half cannot be worked out is
    // left to the handshake.
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| format!("private key: {e}"))?;
    let key_spki = signing.public_key().map(|spki| spki.as_ref().to_vec());
    match rustls::sign::CertifiedKey::new(chain.clone(), signing).keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            return Err(KEY_MISMATCH.into());
        }
        // rustls could not read the certificate itself, as with the X.509
        // v1 certificate macOS's LibreSSL makes with `req -x509`; that is
        // no sign of a wrong key. The public halves are compared from a
        // plain X.509 parse instead. A certificate even that cannot read
        // is refused here, not left to fail each handshake (#1478).
        Err(_) => {
            let cert_spki = x509_parser::parse_x509_certificate(chain[0].as_ref())
                .map(|(_, cert)| cert.tbs_certificate.subject_pki.raw.to_vec())
                .map_err(|e| format!("certificate: not a readable X.509 certificate ({e})"))?;
            if key_spki.is_some_and(|key_spki| cert_spki != key_spki) {
                return Err(KEY_MISMATCH.into());
            }
        }
    }
    Ok((chain, key))
}

/// A client certificate and its key from a PKCS#12 / PFX archive. `password`
/// may be empty. The leaf is first when the archive ties it to the key; the
/// key is PKCS#8 PEM, which [`client_identity`] already accepts.
pub fn pkcs12_to_pem(der: &[u8], password: &str) -> Result<(String, String), String> {
    let archive = p12_keystore::Pkcs12Archive::from_pkcs12(der, password)
        .map_err(|e| format!("PKCS#12: {e}"))?;
    let key = archive
        .keys
        .first()
        .ok_or_else(|| "PKCS#12: no private key".to_string())?;
    if archive.certs.is_empty() {
        return Err("PKCS#12: no certificate".into());
    }
    let matched: Vec<&[u8]> = key
        .local_key_id
        .as_ref()
        .map(|id| {
            archive
                .certs
                .iter()
                .filter(|cert| cert.local_key_id.as_deref() == Some(id.as_ref()))
                .map(|cert| cert.cert.as_der())
                .collect()
        })
        .unwrap_or_default();
    let mut ordered = matched;
    if ordered.is_empty() {
        ordered.extend(archive.certs.iter().map(|cert| cert.cert.as_der()));
    } else {
        for cert in &archive.certs {
            let der = cert.cert.as_der();
            if !ordered.contains(&der) {
                ordered.push(der);
            }
        }
    }
    let mut cert_pem = String::new();
    for der in ordered {
        cert_pem.push_str(&pem_armor(der, "CERTIFICATE"));
    }
    Ok((cert_pem, pem_armor(key.key.as_der(), "PRIVATE KEY")))
}

/// The subject common name and SHA-256 fingerprint of the first certificate
/// in PEM text, for listing a configured client certificate.
pub fn describe_certificate(cert_pem: &str) -> Option<(String, String)> {
    use rustls::pki_types::pem::PemObject;
    use sha2::Digest;
    let pem = cert_pem.replace("\\n", "\n");
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()?
        .ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| cert.subject().to_string());
    let fingerprint = sha2::Sha256::digest(der.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Some((name, fingerprint))
}

#[cfg(test)]
mod tests {
    /// Drive one in-memory TLS handshake between a server config and a
    /// client config; true only if both sides complete it.
    fn handshake(
        server_config: std::sync::Arc<rustls::ServerConfig>,
        client_config: std::sync::Arc<rustls::ClientConfig>,
        name: &'static str,
    ) -> bool {
        let mut client =
            rustls::ClientConnection::new(client_config, name.try_into().unwrap()).unwrap();
        let mut server = rustls::ServerConnection::new(server_config).unwrap();
        for _ in 0..10 {
            let mut out = Vec::new();
            client.write_tls(&mut out).unwrap();
            server.read_tls(&mut out.as_slice()).unwrap();
            if server.process_new_packets().is_err() {
                return false;
            }
            let mut back = Vec::new();
            server.write_tls(&mut back).unwrap();
            client.read_tls(&mut back.as_slice()).unwrap();
            if client.process_new_packets().is_err() {
                return false;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return true;
            }
        }
        false
    }

    /// #2157: what a listener shows in each certificate mode.
    #[test]
    fn a_listener_shows_the_certificate_of_its_mode() {
        use super::ListenerCertificate::{Custom, FixedHost, PerHost, SelfSigned};
        let ca = super::MitmAuthority::in_memory().unwrap();
        let trusting = |ca: &super::MitmAuthority| {
            let roots = super::upstream_roots(Some(ca.ca_pem())).unwrap();
            super::verified_client_config_with_roots(roots)
        };
        let client = trusting(&ca);
        let config = |mode| {
            ca.listener_config_with("asked.test", true, mode, &[])
                .unwrap()
        };
        assert!(handshake(config(&PerHost), client.clone(), "asked.test"));
        // One name, whatever host is asked for.
        let fixed = FixedHost("fixed.test".into());
        assert!(handshake(config(&fixed), client.clone(), "fixed.test"));
        assert!(!handshake(config(&fixed), client.clone(), "asked.test"));
        // Signed by nobody: a client that checks refuses it.
        assert!(!handshake(
            config(&SelfSigned),
            client.clone(),
            "asked.test"
        ));
        assert!(std::sync::Arc::ptr_eq(
            &config(&SelfSigned),
            &config(&SelfSigned)
        ));
        // The user's own: here one of another authority.
        let other = super::MitmAuthority::in_memory().unwrap();
        let chain = other.host_chain("mine.test").unwrap();
        let key = other.leaf_key().unwrap().serialize_der();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key).into();
        let own = Custom(std::sync::Arc::new((chain, key)));
        assert!(handshake(config(&own), trusting(&other), "mine.test"));
        assert!(!handshake(config(&own), client, "mine.test"));
        assert_eq!(format!("{own:?}"), "Custom");
    }

    /// #2157: a listener offers the protocols chosen for it and no other.
    #[test]
    fn a_listener_offers_only_the_protocols_chosen() {
        use super::ListenerProtocol::{Tls12, Tls13};
        let ca = super::MitmAuthority::in_memory().unwrap();
        let client = |version: &'static rustls::SupportedProtocolVersion| {
            let roots = super::upstream_roots(Some(ca.ca_pem())).unwrap();
            let config = rustls::ClientConfig::builder_with_protocol_versions(&[version])
                .with_root_certificates(roots)
                .with_no_client_auth();
            std::sync::Arc::new(config)
        };
        let listener = |protocols: &[super::ListenerProtocol]| {
            let mode = super::ListenerCertificate::PerHost;
            ca.listener_config_with("a.test", true, &mode, protocols)
                .unwrap()
        };
        let (old, new) = (&rustls::version::TLS12, &rustls::version::TLS13);
        assert!(handshake(listener(&[Tls13]), client(new), "a.test"));
        assert!(!handshake(listener(&[Tls13]), client(old), "a.test"));
        assert!(handshake(listener(&[Tls12]), client(old), "a.test"));
        assert!(!handshake(listener(&[Tls12]), client(new), "a.test"));
        for version in [old, new] {
            assert!(handshake(listener(&[]), client(version), "a.test"));
            assert!(handshake(
                listener(&[Tls12, Tls13]),
                client(version),
                "a.test"
            ));
        }
        for protocol in super::ListenerProtocol::ALL {
            assert_eq!(
                super::ListenerProtocol::from_name(protocol.name()),
                Some(protocol)
            );
        }
        assert_eq!(super::ListenerProtocol::from_name("TLSv1.1"), None);
    }

    #[test]
    fn verified_upstream_rejects_untrusted_and_wrong_hostname() {
        let ca = super::MitmAuthority::in_memory().unwrap();
        let server = ca.server_config("service.test").unwrap();
        let custom = super::upstream_roots(Some(ca.ca_pem())).unwrap();
        assert!(super::upstream_roots(Some("not a certificate")).is_err());
        assert!(super::upstream_roots(Some("-----BEGIN CERTIFICATE-----bad")).is_err());
        assert!(handshake(
            server.clone(),
            super::verified_client_config_with_roots(custom.clone()),
            "service.test"
        ));
        assert!(!handshake(
            server.clone(),
            super::verified_client_config_with_roots(custom),
            "wrong.test"
        ));
        assert!(!handshake(
            server.clone(),
            super::verified_client_config(),
            "service.test"
        ));
        assert!(handshake(
            server.clone(),
            super::upstream_config(),
            "wrong.test"
        ));
    }

    /// #610: the production service config chains to an operator-supplied
    /// private CA (the `WEBPROBE_EXTRA_CA` path), WebPKI-only mode still
    /// rejects the fixture server, and a malformed CA is an error.
    #[test]
    fn service_config_from_extra_pem_chains_to_the_fixture_ca() {
        let ca = super::MitmAuthority::in_memory().unwrap();
        let server = ca.server_config("service.test").unwrap();

        let with_ca = super::verified_service_config_from(Some(ca.ca_pem())).unwrap();
        assert!(handshake(server.clone(), with_ca, "service.test"));

        let webpki_only = super::verified_service_config_from(None).unwrap();
        assert!(!handshake(server.clone(), webpki_only, "service.test"));

        assert!(super::verified_service_config_from(Some("not a certificate")).is_err());
        assert!(
            super::verified_service_config_from(Some("-----BEGIN CERTIFICATE-----bad")).is_err()
        );
    }

    /// An imported CA (certificate + PKCS#8 key, PEM) is used after the next
    /// load: the trusted certificate is the original one, and host
    /// certificates it issues validate against it in a real TLS handshake.
    #[test]
    fn imported_ca_issues_host_certificates_that_chain_to_it() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("wp-ca-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Engagement Test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap();
        // Not a CA, and a key from elsewhere: both refused.
        let leafish = CertificateParams::new(vec!["x.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(
            super::import_ca(
                &dir,
                leafish.pem().as_bytes(),
                key.serialize_pem().as_bytes()
            )
            .unwrap_err()
            .contains("not a CA")
        );
        let other = KeyPair::generate().unwrap();
        assert!(
            super::import_ca(&dir, ca.pem().as_bytes(), other.serialize_pem().as_bytes())
                .unwrap_err()
                .contains("does not belong")
        );
        let (fp, kept) =
            super::import_ca(&dir, ca.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        assert!(kept.is_none(), "there was no CA before");
        let auth = super::MitmAuthority::load_or_create(Some(dir.clone())).unwrap();
        assert_eq!(
            auth.ca_der().as_ref(),
            ca.der().as_ref(),
            "the imported certificate is the trusted one"
        );
        assert_eq!(auth.ca_fingerprint(), fp);
        let before = std::fs::read(dir.join("ca.json")).unwrap();
        let (_, kept) =
            super::import_ca(&dir, ca.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        assert_eq!(std::fs::read(kept.expect("kept")).unwrap(), before);
        // Handshake: client trusts only the imported CA.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut client =
            rustls::ClientConnection::new(client_cfg, "shop.example.test".try_into().unwrap())
                .unwrap();
        let mut server =
            rustls::ServerConnection::new(auth.server_config("shop.example.test").unwrap())
                .unwrap();
        for _ in 0..10 {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut back = Vec::new();
            server.write_tls(&mut back).unwrap();
            client.read_tls(&mut back.as_slice()).unwrap();
            client
                .process_new_packets()
                .expect("host certificate chains to the imported CA");
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retiring_the_ca_renames_it_and_a_new_one_is_made_on_next_load() {
        let dir = std::env::temp_dir().join(format!(
            "wp-ca-retire-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // Nothing stored yet.
        assert!(super::retire_ca(&dir).is_err());
        let first = super::MitmAuthority::load_or_create(Some(dir.clone()))
            .unwrap()
            .ca_pem()
            .to_string();
        let again = super::MitmAuthority::load_or_create(Some(dir.clone()))
            .unwrap()
            .ca_pem()
            .to_string();
        assert_eq!(first, again, "the stored CA is reused");
        let backup = super::retire_ca(&dir).unwrap();
        assert!(backup.exists() && !dir.join("ca.json").exists());
        let fresh = super::MitmAuthority::load_or_create(Some(dir.clone()))
            .unwrap()
            .ca_pem()
            .to_string();
        assert_ne!(first, fresh, "a new CA after retiring the old one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A CA file that cannot be read is not replaced: it may be an imported
    /// CA that many clients trust (#1792).
    #[test]
    fn an_unreadable_ca_file_is_kept_and_the_user_is_told() {
        let dir = std::env::temp_dir().join(format!(
            "wp-ca-unreadable-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let load = || super::MitmAuthority::load_or_create(Some(dir.clone())).unwrap();
        let first = load();
        assert!(first.problem().is_none() && !first.is_in_memory());
        let file = dir.join("ca.json");
        let whole = std::fs::read(&file).unwrap();

        // Cut short, not text, and a folder in its place.
        for damaged in [&whole[..whole.len() / 2], &b"\xff\xfe"[..]] {
            std::fs::write(&file, damaged).unwrap();
            let ca = load();
            assert!(ca.is_in_memory());
            assert!(ca.problem().unwrap().contains("cannot be read"));
            assert!(ca.server_config("example.test").is_ok());
            assert_eq!(std::fs::read(&file).unwrap(), damaged);
        }
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(load().problem().is_some());
        assert!(file.is_dir());

        // With the file back, the CA is the one the clients trust.
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, &whole).unwrap();
        assert_eq!(load().ca_der(), first.ca_der());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_first_launches_reuse_one_authority() {
        let dir = std::env::temp_dir().join(format!(
            "wp-ca-concurrent-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    super::MitmAuthority::load_or_create(Some(dir))
                        .unwrap()
                        .ca_pem()
                        .to_string()
                })
            })
            .collect();
        let authorities: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(authorities.iter().all(|pem| pem == &authorities[0]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn stale_temporary_symlink_is_never_followed_and_new_key_is_private() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!(
            "wp-ca-symlink-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, dir.join("ca.tmp")).unwrap();
        let file = dir.join("ca.json");
        std::fs::write(&file, b"old").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::write_private(&dir, &file, b"new private material").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            std::fs::symlink_metadata(dir.join("ca.tmp"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ca_persists_byte_identical_across_restarts() {
        let d = std::env::temp_dir().join(format!("wp-ca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = super::MitmAuthority::load_or_create(Some(d.clone())).unwrap();
        let b = super::MitmAuthority::load_or_create(Some(d.clone())).unwrap();
        assert_eq!(a.ca_der(), b.ca_der(), "same CA after a restart");
        assert_eq!(a.ca_pem(), b.ca_pem());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("ca.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "private key file is owner-only");
        }
        // A leaf issued after the restart chains to the saved CA.
        assert!(b.server_config("example.test").is_ok());
        let _ = std::fs::remove_dir_all(&d);
        let c = super::MitmAuthority::load_or_create(None).unwrap();
        assert_ne!(c.ca_der(), a.ca_der(), "no directory: a fresh in-memory CA");
    }

    use super::{CA_NOT_BEFORE_YEAR, ca_not_before_year};

    /// #251: a `ca.json` written by a build on `rsa` 0.9 still loads on 0.10.
    /// The fixture (`tests/fixtures/ca-rsa-0-9.json`) was generated by a build
    /// pinned to `rsa` 0.9.10 with the shape the 0.9 build wrote: the key as
    /// base64 PKCS#8 DER plus the certificate parameters.
    #[test]
    fn ca_written_by_rsa_0_9_still_loads() {
        let fixture = include_str!("../tests/fixtures/ca-rsa-0-9.json");
        let dir = std::env::temp_dir().join(format!("wp-ca-rsa09-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.json");
        std::fs::write(&path, fixture).unwrap();

        let auth = super::MitmAuthority::load_or_create(Some(dir.clone())).unwrap();

        // A failed parse would create and save a new CA, replacing the fixture.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            fixture,
            "the saved CA was loaded, not regenerated"
        );
        // The loaded certificate carries the fixture key.
        let saved: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let der = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            saved["key_pkcs8"].as_str().unwrap(),
        )
        .unwrap();
        let fixture_key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(der),
            &rcgen::PKCS_RSA_SHA256,
        )
        .unwrap();
        let ca_der = auth.ca_der();
        let (_, cert) = x509_parser::parse_x509_certificate(ca_der.as_ref()).unwrap();
        assert_eq!(
            fixture_key.public_key_der().as_slice(),
            cert.public_key().raw,
            "the CA certificate is the fixture key's"
        );
        // And it still issues host certificates.
        assert!(auth.server_config("legacy.example.test").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_not_before_uses_original_year_clamp() {
        assert_eq!(ca_not_before_year(2026), CA_NOT_BEFORE_YEAR);
        assert_eq!(ca_not_before_year(2013), 2013);
    }

    fn client_pair() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.test".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "client one");
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn a_client_certificate_loads_from_separate_files_or_one_combined_file() {
        let (cert, key) = client_pair();
        let (chain, _) = super::client_identity(&cert, &key).unwrap();
        assert_eq!(chain.len(), 1);
        let combined = format!("{key}{cert}");
        let (chain, _) = super::client_identity(&combined, "").unwrap();
        assert_eq!(chain.len(), 1);
        assert!(super::client_auth_config(&cert, &key, rustls::RootCertStore::empty()).is_ok());
    }

    #[test]
    fn a_certificate_chain_is_sent_whole() {
        let (leaf, key) = client_pair();
        let (issuer, _) = client_pair();
        let (chain, _) = super::client_identity(&format!("{leaf}{issuer}"), &key).unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn a_server_certificate_is_listed_with_the_ca_certificates_sent_with_it() {
        let (leaf, key) = client_pair();
        let (issuer, _) = client_pair();
        let (chain, _) = super::client_identity(&format!("{leaf}{issuer}"), &key).unwrap();
        let host = "with-intermediates.test";
        super::remember_server_certificate(host, chain[0].as_ref(), &chain[1..]);
        let listed = super::server_certificates();
        let listed = listed.iter().find(|c| c.host == host).unwrap();
        assert_eq!(listed.intermediates, "client one");
    }

    #[test]
    fn a_missing_certificate_or_key_says_which() {
        let (cert, key) = client_pair();
        assert!(
            super::client_identity(&key, &key)
                .unwrap_err()
                .contains("no certificate")
        );
        assert!(
            super::client_identity(&cert, "")
                .unwrap_err()
                .starts_with("private key")
        );
        assert!(
            super::client_identity(&cert, "garbage")
                .unwrap_err()
                .starts_with("private key")
        );
    }

    /// One DER element at the start of `der`: (tag, whole element, contents).
    fn der_take(der: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = der[0];
        let (len, head) = match der[1] {
            n if n < 0x80 => (n as usize, 2),
            0x81 => (der[2] as usize, 3),
            0x82 => (((der[2] as usize) << 8) | der[3] as usize, 4),
            n => panic!("length form {n:#x}"),
        };
        (tag, &der[..head + len], &der[head..head + len])
    }

    /// A DER element with `tag` around `contents`.
    fn der_wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match contents.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(contents);
        out
    }

    /// An X.509 v1 certificate, which rustls cannot read but a server may
    /// still accept: macOS's LibreSSL makes one with `openssl req -x509`.
    /// Its own key loads; another key is still refused (GV-5). The v1 form
    /// is made here from a v3 one by dropping its version and extensions:
    /// neither check reads the signature, and openssl versions disagree on
    /// whether `x509 -req` writes v1.
    #[test]
    fn a_v1_certificate_loads_with_its_own_key_and_refuses_another() {
        use rustls::pki_types::pem::PemObject;
        let (v3, key) = client_pair();
        let v3 = rustls::pki_types::CertificateDer::from_pem_slice(v3.as_bytes()).unwrap();
        let (_, _, cert) = der_take(v3.as_ref());
        let (_, tbs_whole, tbs) = der_take(cert);
        let rest = &cert[tbs_whole.len()..];
        let mut fields = Vec::new();
        let mut at = tbs;
        while !at.is_empty() {
            let (tag, whole, _) = der_take(at);
            // [0] version and [3] extensions go; the rest stays in order.
            if tag != 0xa0 && tag != 0xa3 {
                fields.extend_from_slice(whole);
            }
            at = &at[whole.len()..];
        }
        let mut body = der_wrap(0x30, &fields);
        body.extend_from_slice(rest);
        let v1 = der_wrap(0x30, &body);
        let (_, parsed) = x509_parser::parse_x509_certificate(&v1).unwrap();
        assert_eq!(parsed.version().0, 0, "a version 1 certificate");
        let cert = super::pem_armor(&v1, "CERTIFICATE");
        super::client_identity(&cert, &key).expect("its own key loads");
        let (_, other_key) = client_pair();
        let err = super::client_identity(&cert, &other_key).unwrap_err();
        assert!(err.contains("does not belong"), "{err}");
    }

    /// #1478: PEM that holds something neither parser reads as a
    /// certificate is refused at import, not at the first handshake.
    #[test]
    fn a_certificate_no_parser_can_read_is_refused() {
        let (_, key) = client_pair();
        let junk = super::pem_armor(&der_wrap(0x30, b"not a certificate"), "CERTIFICATE");
        let err = super::client_identity(&junk, &key).unwrap_err();
        assert!(err.contains("not a readable X.509 certificate"), "{err}");
    }

    /// Review of #1096: a key that parses but is another certificate's is
    /// refused, separate or combined, so a wrong stored key is reported.
    #[test]
    fn a_key_from_another_certificate_is_refused() {
        let (cert, _) = client_pair();
        let (_, other_key) = client_pair();
        let err = super::client_identity(&cert, &other_key).unwrap_err();
        assert!(err.contains("does not belong"), "{err}");
        assert!(super::client_identity(&format!("{other_key}{cert}"), "").is_err());
        let (leaf, key) = client_pair();
        let (issuer, _) = client_pair();
        // Only the leaf has to match.
        assert!(super::client_identity(&format!("{leaf}{issuer}"), &key).is_ok());
    }

    #[test]
    fn a_configured_certificate_is_listed_by_its_common_name() {
        let (cert, _) = client_pair();
        let (name, fingerprint) = super::describe_certificate(&cert).unwrap();
        assert_eq!(name, "client one");
        assert_eq!(fingerprint.len(), 32 * 3 - 1);
        assert!(super::describe_certificate("nothing").is_none());
    }

    #[test]
    fn tls_negotiation_narrows_protocols_and_ciphers_only_when_custom() {
        use super::{NamedRow, TlsNegotiation};
        let roots = rustls::RootCertStore::empty();
        let row = |name: &str, enabled| NamedRow {
            enabled,
            name: name.to_string(),
        };
        // Burp's defaults build, and offer what the plain config offers.
        let plain = TlsNegotiation::default().upstream_config(&roots).unwrap();
        assert_eq!(
            plain.alpn_protocols,
            super::upstream_config().alpn_protocols
        );
        // Lists that are filled in but not in force change nothing.
        let mut n = TlsNegotiation {
            enabled_protocols: vec![row("TLSv1.2", true)],
            enabled_ciphers: vec![row("TLS_AES_128_GCM_SHA256", true)],
            ..Default::default()
        };
        let (provider, versions) = n.parts().unwrap();
        assert_eq!(versions.len(), 2);
        assert!(provider.cipher_suites.len() > 1);
        // In force: TLS 1.2 only, and the one TLS 1.3 suite, cannot agree.
        n.tls_negotiation_behavior = "use_custom".to_string();
        let (provider, versions) = n.parts().unwrap();
        assert_eq!(versions, vec![&rustls::version::TLS12]);
        assert_eq!(provider.cipher_suites.len(), 1);
        assert!(n.upstream_config(&roots).is_err());
        // A Java-named TLS 1.2 suite matches, a disabled row does not count,
        // and what this build lacks is reported.
        n.enabled_ciphers = vec![
            row("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", true),
            row("TLS_AES_128_GCM_SHA256", false),
            row("TLS_RSA_WITH_AES_128_CBC_SHA", true),
        ];
        n.enabled_protocols.push(row("TLSv1.1", true));
        assert_eq!(n.parts().unwrap().0.cipher_suites.len(), 1);
        assert!(n.upstream_config(&roots).is_ok());
        assert_eq!(n.unsupported().len(), 2, "{:?}", n.unsupported());
        // Nothing usable left is an error, never a silent widening.
        n.enabled_protocols = vec![row("SSLv3", true)];
        assert!(n.parts().is_err());
    }

    #[test]
    fn tls_negotiation_reads_burp_rows_and_bare_names() {
        use super::TlsNegotiation;
        let n: TlsNegotiation = serde_json::from_str(
            r#"{"enabled_protocols": [{"enabled": false, "name": "TLSv1.2"}, "TLSv1.3"],
                "tls_negotiation_behavior": "use_custom", "enforce_upstream_trust": true}"#,
        )
        .unwrap();
        assert!(!n.enabled_protocols[0].enabled);
        assert!(n.enabled_protocols[1].enabled && n.enabled_protocols[1].name == "TLSv1.3");
        assert!(n.custom() && n.enforce_upstream_trust && !n.is_default());
        assert!(
            TlsNegotiation::supported_ciphers().contains(&"TLS_AES_256_GCM_SHA384".to_string())
        );
        // With trust enforced and no roots, the verifier cannot be built.
        assert!(n.upstream_config(&rustls::RootCertStore::empty()).is_err());
    }
}
