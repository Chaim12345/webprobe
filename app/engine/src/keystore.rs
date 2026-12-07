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
    fn set(&self, reference: &str, secret: &str) -> Result<(), String>;
    /// Drop `reference` if present; a store that cannot delete says so.
    fn delete(&self, reference: &str) -> Result<(), String>;
}

/// The reference a project entry carries for a client certificate's
/// private key.
pub fn client_cert_key_reference(host: &str) -> String {
    format!("keychain:client-cert-key/{host}")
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

    fn set(&self, reference: &str, secret: &str) -> Result<(), String> {
        self.secrets
            .lock()
            .map_err(|_| "in-memory key store poisoned".to_string())?
            .insert(reference.to_string(), secret.to_string());
        Ok(())
    }

    fn delete(&self, reference: &str) -> Result<(), String> {
        self.secrets
            .lock()
            .map_err(|_| "in-memory key store poisoned".to_string())?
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

    fn set(&self, reference: &str, secret: &str) -> Result<(), String> {
        let entry = Self::entry(reference)
            .ok_or_else(|| "reference has no OS keychain entry".to_string())?;
        entry
            .set_password(secret)
            .map_err(|e| format!("OS keychain write failed: {e}"))
    }

    fn delete(&self, reference: &str) -> Result<(), String> {
        match Self::entry(reference) {
            None => Ok(()),
            Some(entry) => match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(format!("OS keychain delete failed: {e}")),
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
