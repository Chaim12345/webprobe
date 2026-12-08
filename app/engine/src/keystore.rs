//! #690: client-certificate keys that live outside the project file.
//!
//! A project entry can name a keychain reference instead of a key file:
//! the secret stays in the running machine's store and the project carries
//! only the reference. The engine knows this trait; the desktop wires the
//! OS store behind the optional `keychain` feature (off by default, off
//! for headless), and tests and the headless build use
//! [`InMemoryKeyStore`]. No real keychain is touched in tests.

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
}

impl std::fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyStoreError::Unwritable => "the key store is not writable",
            KeyStoreError::Undeletable => "the key store entry could not be deleted",
            KeyStoreError::NoSecret => "the entry has no private key to store",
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
/// private key. Every rule for one host shared it (#1023); it is still
/// read, see [`client_cert_key_reference_matches`].
pub fn client_cert_key_reference(host: &str) -> String {
    format!("keychain:client-cert-key/{host}")
}

/// The reference a rule's private key is stored under: the host and the
/// SHA-256 of the rule's certificate, so two rules for one host never
/// share a slot and editing or deleting one leaves the other alone
/// (#1023). Without a readable certificate it is the host-only form.
pub fn client_cert_key_reference_for(host: &str, cert_pem: &str) -> String {
    match webprobe_support::tls::describe_certificate(cert_pem) {
        Some((_, fingerprint)) => format!(
            "keychain:client-cert-key/{host}/{}",
            fingerprint.replace(':', "").to_ascii_lowercase()
        ),
        None => client_cert_key_reference(host),
    }
}

/// True when `reference` is one the entry for `host` with `cert_pem`
/// would carry: its per-rule reference, or the host-only form an older
/// build wrote. Anything else could point this host at another host's or
/// another certificate's key (CTO review of #879), so it does not resolve.
pub fn client_cert_key_reference_matches(reference: &str, host: &str, cert_pem: &str) -> bool {
    reference == client_cert_key_reference_for(host, cert_pem)
        || reference == client_cert_key_reference(host)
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

    /// #1023: two certificates for one host get two references; each
    /// matches only its own certificate, and the host-only form older
    /// builds wrote still matches.
    #[test]
    fn per_rule_references_keep_two_certificates_for_one_host_apart() {
        let shared = crate::net::Shared::in_memory();
        let (a, _) = shared.mitm.client_certificate("a").unwrap();
        let (b, _) = shared.mitm.client_certificate("b").unwrap();
        let ra = client_cert_key_reference_for("mtls.test", &a);
        let rb = client_cert_key_reference_for("mtls.test", &b);
        assert_ne!(ra, rb);
        assert!(ra.starts_with("keychain:client-cert-key/mtls.test/"));
        assert!(client_cert_key_reference_matches(&ra, "mtls.test", &a));
        assert!(!client_cert_key_reference_matches(&rb, "mtls.test", &a));
        assert!(!client_cert_key_reference_matches(&ra, "other.test", &a));
        let legacy = client_cert_key_reference("mtls.test");
        assert!(client_cert_key_reference_matches(&legacy, "mtls.test", &a));
        // No certificate to fingerprint: the host-only form.
        assert_eq!(client_cert_key_reference_for("mtls.test", "junk"), legacy);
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
