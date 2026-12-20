//! #690: client-certificate keys that live outside the project file.
//!
//! A project entry can name a keychain reference instead of a key file:
//! the secret stays in the running machine's store and the project carries
//! only the reference. The engine knows this trait; the desktop and the
//! headless binary install the OS store when built with the optional
//! `keychain` feature (off by default, #1026), and every other build and
//! the tests use [`InMemoryKeyStore`]. No real keychain is touched in tests.

use std::collections::HashMap;

/// A store for secrets a project references instead of holding them.
///
/// References are opaque: the store never sees the key's purpose, and a
/// project file never holds the secret. Every failure reads as "no
/// secret" - a locked or absent store sends the entry down the same
/// "supply the key again" path as a moved key file, and no error text
/// carrying secret material can reach a log.
pub trait KeyStore: Send + Sync {
    /// The secret for `reference`, or `None` when it is absent or the
    /// store cannot be read.
    fn get(&self, reference: &str) -> Option<String>;
    /// Put `secret` under `reference`, replacing what was there. Fails
    /// (with a secret-free reason) when the store cannot be written.
    fn set(&self, reference: &str, secret: &str) -> Result<(), KeyStoreError>;
    /// Drop `reference` if present; a store that cannot delete says so.
    fn delete(&self, reference: &str) -> Result<(), KeyStoreError>;
}

/// A key store failure. Carries no secret material and no platform
/// detail: every variant reads as "the store could not do it" (ADR 0002:
/// typed errors, never error text in a String).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreError {
    /// The store could not take the secret (locked, no desktop session).
    Unwritable,
    /// The store could not drop the reference.
    Undeletable,
    /// There is no secret to store.
    NoSecret,
    /// The certificate cannot be read, so the key has no reference.
    NoCertificate,
}

impl std::fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyStoreError::Unwritable => "the key store is not writable",
            KeyStoreError::Undeletable => "the key store entry could not be deleted",
            KeyStoreError::NoSecret => "the entry has no private key to store",
            KeyStoreError::NoCertificate => "the entry's certificate could not be read",
        })
    }
}

impl std::error::Error for KeyStoreError {}

/// The process-wide key store behind client-certificate keychain
/// references (#690). The in-memory default keeps secrets for the run;
/// the desktop installs the OS store at startup when the `keychain`
/// feature is on. A free-standing registry, not a field on Shared or the
/// app: ADR 0002's ratchets count struct fields.
static KEY_STORE: std::sync::RwLock<Option<std::sync::Arc<dyn KeyStore>>> =
    std::sync::RwLock::new(None);

fn default_key_store() -> std::sync::Arc<dyn KeyStore> {
    static DEFAULT: std::sync::OnceLock<std::sync::Arc<dyn KeyStore>> = std::sync::OnceLock::new();
    std::sync::Arc::clone(DEFAULT.get_or_init(|| std::sync::Arc::new(InMemoryKeyStore::default())))
}

/// The active store: the installed one, or the in-memory default until
/// then. A poisoned lock reads as the default, never a panic.
pub fn key_store() -> std::sync::Arc<dyn KeyStore> {
    if let Ok(guard) = KEY_STORE.read()
        && let Some(store) = guard.as_ref()
    {
        return std::sync::Arc::clone(store);
    }
    default_key_store()
}

/// Install the process-wide store (the desktop's OS store at startup). A
/// poisoned lock keeps the previous store.
pub fn set_key_store(store: std::sync::Arc<dyn KeyStore>) {
    if let Ok(mut guard) = KEY_STORE.write() {
        *guard = Some(store);
    }
}

/// The host-only reference older builds wrote for a client certificate's
/// private key. Anyone can name it, so it no longer resolves (review of
/// #1096): an entry that carries it reads as missing and the key is added
/// again, which stores it under a [`new_client_cert_key_reference`].
pub fn client_cert_key_reference(host: &str) -> String {
    format!("keychain:client-cert-key/{host}")
}

/// The SHA-256 of the certificate (its leaf), as lowercase hex.
fn cert_sha256_hex(cert_pem: &str) -> Option<String> {
    webprobe_support::tls::describe_certificate(cert_pem)
        .map(|(_, fingerprint)| fingerprint.replace(':', "").to_ascii_lowercase())
}

/// Random hex digits at the end of a stored key's reference.
const REFERENCE_TOKEN_HEX: usize = 32;

/// The reference a newly stored client-certificate key gets: the host, the
/// SHA-256 of the rule's certificate and 128 random bits. Two rules for one
/// host never share a slot (#1023), and the random part is what keeps the
/// reference unguessable: the host and the certificate are public, so
/// without it a project file from someone else could name the reference of
/// a key this machine holds and have it presented (review of #1096). None
/// when the certificate cannot be read.
pub fn new_client_cert_key_reference(host: &str, cert_pem: &str) -> Option<String> {
    let fingerprint = cert_sha256_hex(cert_pem)?;
    let token: [u8; REFERENCE_TOKEN_HEX / 2] = rand::random();
    let token: String = token.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "keychain:client-cert-key/{host}/{fingerprint}/{token}"
    ))
}

/// True when `reference` has the shape [`new_client_cert_key_reference`]
/// gives the entry for `host` with `cert_pem`: that host, that
/// certificate's SHA-256 and a random token. Anything else could point the
/// host at another host's or another certificate's key (CTO review of
/// #879), and the host-only form older builds wrote is guessable (review of
/// #1096), so neither resolves nor is deleted.
pub fn client_cert_key_reference_matches(reference: &str, host: &str, cert_pem: &str) -> bool {
    let Some(fingerprint) = cert_sha256_hex(cert_pem) else {
        return false;
    };
    let prefix = format!("keychain:client-cert-key/{host}/{fingerprint}/");
    reference.strip_prefix(&prefix).is_some_and(|token| {
        token.len() == REFERENCE_TOKEN_HEX
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The reference for a PKCS#12 archive's password (the password is never
/// in the project file either way; with the store the archive can live in
/// the project while its password stays out).
pub fn client_cert_p12_password_reference(host: &str) -> String {
    format!("keychain:client-cert-p12-password/{host}")
}

/// The default store: process memory. Holds secrets for the run only, so
/// a restart takes the "supply the key again" path - the same behaviour a
/// headless run gets, and what tests use.
#[derive(Default)]
pub struct InMemoryKeyStore {
    secrets: std::sync::Mutex<HashMap<String, String>>,
}

impl KeyStore for InMemoryKeyStore {
    fn get(&self, reference: &str) -> Option<String> {
        self.secrets.lock().ok()?.get(reference).cloned()
    }

    fn set(&self, reference: &str, secret: &str) -> Result<(), KeyStoreError> {
        self.secrets
            .lock()
            .map_err(|_| KeyStoreError::Unwritable)?
            .insert(reference.to_string(), secret.to_string());
        Ok(())
    }

    fn delete(&self, reference: &str) -> Result<(), KeyStoreError> {
        self.secrets
            .lock()
            .map_err(|_| KeyStoreError::Undeletable)?
            .remove(reference);
        Ok(())
    }
}

/// The running machine's OS keychain: macOS Keychain, Windows Credential
/// Manager, or the desktop Secret Service on Linux (keyring crate,
/// licences approved for #690). Exists only with the `keychain` feature;
/// the default build does not compile the dependency tree at all. Every
/// failure keeps the trait's contract: reads fall through to "no secret",
/// and error text never carries secret material.
#[cfg(feature = "keychain")]
pub struct OsKeyStore;

#[cfg(feature = "keychain")]
impl OsKeyStore {
    fn entry(reference: &str) -> Option<keyring::Entry> {
        let (service, user) = entry_parts(reference)?;
        keyring::Entry::new(&service, &user).ok()
    }
}

/// Splits a reference into the OS entry's service and user parts:
/// `keychain:client-cert-key/host` lives at service `webprobe:client-cert-key`,
/// user `host`. A reference outside the `keychain:` scheme has no entry.
#[cfg(feature = "keychain")]
fn entry_parts(reference: &str) -> Option<(String, String)> {
    let body = reference.strip_prefix("keychain:")?;
    let (purpose, name) = body.split_once('/')?;
    if purpose.is_empty() || name.is_empty() {
        return None;
    }
    Some((format!("webprobe:{purpose}"), name.to_string()))
}

#[cfg(feature = "keychain")]
impl KeyStore for OsKeyStore {
    fn get(&self, reference: &str) -> Option<String> {
        Self::entry(reference)?.get_password().ok()
    }

    fn set(&self, reference: &str, secret: &str) -> Result<(), KeyStoreError> {
        let entry = Self::entry(reference).ok_or(KeyStoreError::Unwritable)?;
        entry
            .set_password(secret)
            .map_err(|_| KeyStoreError::Unwritable)
    }

    fn delete(&self, reference: &str) -> Result<(), KeyStoreError> {
        match Self::entry(reference) {
            None => Ok(()),
            Some(entry) => match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(_) => Err(KeyStoreError::Undeletable),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #690: the default store round-trips a secret for the run and reads
    /// absent references as no secret.
    #[test]
    fn in_memory_store_round_trips_a_reference() {
        let store = InMemoryKeyStore::default();
        let reference = client_cert_key_reference("mtls.test");
        assert_eq!(store.get(&reference), None);
        store.set(&reference, "SECRET").unwrap();
        assert_eq!(store.get(&reference).as_deref(), Some("SECRET"));
        store.set(&reference, "NEW").unwrap();
        assert_eq!(store.get(&reference).as_deref(), Some("NEW"));
        store.delete(&reference).unwrap();
        assert_eq!(store.get(&reference), None);
        // Deleting what was never there is not an error.
        store.delete(&reference).unwrap();
    }

    /// #1023, review of #1096: two certificates for one host get two
    /// references, each matching only its own certificate; every stored key
    /// gets a fresh random token, and the host-only form older builds wrote
    /// no longer matches.
    #[test]
    fn per_rule_references_keep_two_certificates_for_one_host_apart() {
        let shared = crate::net::Shared::in_memory();
        let (a, _) = shared.mitm.client_certificate("a").unwrap();
        let (b, _) = shared.mitm.client_certificate("b").unwrap();
        let ra = new_client_cert_key_reference("mtls.test", &a).unwrap();
        let rb = new_client_cert_key_reference("mtls.test", &b).unwrap();
        assert_ne!(ra, rb);
        assert!(ra.starts_with("keychain:client-cert-key/mtls.test/"));
        assert!(client_cert_key_reference_matches(&ra, "mtls.test", &a));
        assert!(!client_cert_key_reference_matches(&rb, "mtls.test", &a));
        assert!(!client_cert_key_reference_matches(&ra, "other.test", &a));
        // The same certificate stored twice gets two references.
        let again = new_client_cert_key_reference("mtls.test", &a).unwrap();
        assert_ne!(ra, again);
        assert!(client_cert_key_reference_matches(&again, "mtls.test", &a));
        // Guessable forms do not match: host only, host and fingerprint
        // with no token, a token of the wrong length or alphabet.
        let legacy = client_cert_key_reference("mtls.test");
        assert!(!client_cert_key_reference_matches(&legacy, "mtls.test", &a));
        let (stem, token) = ra.rsplit_once('/').unwrap();
        assert!(!client_cert_key_reference_matches(stem, "mtls.test", &a));
        assert!(!client_cert_key_reference_matches(
            &format!("{stem}/"),
            "mtls.test",
            &a
        ));
        assert!(!client_cert_key_reference_matches(
            &format!("{stem}/{}", &token[1..]),
            "mtls.test",
            &a
        ));
        assert!(!client_cert_key_reference_matches(
            &format!(
                "{stem}/{}",
                token
                    .to_ascii_uppercase()
                    .replace(|c: char| c.is_ascii_digit(), "A")
            ),
            "mtls.test",
            &a
        ));
        // No certificate to fingerprint: no reference.
        assert_eq!(new_client_cert_key_reference("mtls.test", "junk"), None);
        assert!(!client_cert_key_reference_matches(&ra, "mtls.test", "junk"));
    }

    /// #690: references name their purpose and host, never the secret.
    #[test]
    fn references_carry_no_secret() {
        let key = client_cert_key_reference("mtls.test");
        let password = client_cert_p12_password_reference("mtls.test");
        assert!(key.starts_with("keychain:client-cert-key/"));
        assert!(key.ends_with("mtls.test"));
        assert!(password.starts_with("keychain:client-cert-p12-password/"));
        assert_ne!(key, password);
    }

    /// #690: the registry hands out the in-memory default until a store
    /// is installed; a secret round-trips through it.
    #[test]
    fn the_registry_default_round_trips() {
        let store = key_store();
        let reference = "keychain:client-cert-key/registry.test";
        store.set(reference, "SECRET").unwrap();
        assert_eq!(store.get(reference).as_deref(), Some("SECRET"));
        store.delete(reference).unwrap();
        assert_eq!(store.get(reference), None);
    }

    /// #690: a reference maps to its OS entry's service and user without
    /// touching a real keychain; other schemes have no entry.
    #[cfg(feature = "keychain")]
    #[test]
    fn a_reference_maps_to_a_service_and_user() {
        let (service, user) = super::entry_parts("keychain:client-cert-key/mtls.test").unwrap();
        assert_eq!(service, "webprobe:client-cert-key");
        assert_eq!(user, "mtls.test");
        assert!(super::entry_parts("keychain:no-name").is_none());
        assert!(super::entry_parts("file:key.pem").is_none());
    }
}
