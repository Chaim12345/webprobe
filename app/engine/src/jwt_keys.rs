//! The project's JWT keys: HMAC secrets and RSA or EC keys the tester signs
//! and verifies with, kept in the project file.
//!
//! Key material stays here. Nothing that writes a report or the event log
//! reads this section, the types' `Debug` leaves the material out, and the
//! agent tools answer with [`JwtKey::public_info`] only.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webprobe_support::jose::{Key, parse_key};
use webprobe_support::jwt::SignError;
use webprobe_support::sync::Mutex;

use crate::net::{Shared, tool_slot};

/// The type name of an HMAC secret.
pub const SECRET: &str = "secret";

/// Why a key could not be added or used.
#[derive(Debug, thiserror::Error)]
pub enum JwtKeyError {
    #[error("{0}")]
    Key(#[from] SignError),
    #[error("give the key a name")]
    NoName,
    #[error("a key with this name already exists")]
    Duplicate,
    #[error("an empty secret is not a key")]
    Empty,
    #[error("the secret is not base64")]
    NotBase64,
    #[error("this key is a shared secret, not an RSA or EC key")]
    NotAsymmetric,
}

/// The bytes of a secret typed as text, or as base64 when `base64` is set.
pub fn secret_bytes(text: &str, base64: bool) -> Result<Vec<u8>, JwtKeyError> {
    if !base64 {
        return Ok(text.as_bytes().to_vec());
    }
    let standard = text.trim().replace('-', "+").replace('_', "/");
    webprobe_support::util::b64_decode(&standard).map_err(|_| JwtKeyError::NotBase64)
}

/// One key of the project.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtKey {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// [`SECRET`], "RSA", "EC P-256" or "EC P-384": worked out once when the
    /// key is added, so a list of keys never parses them.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// The key can sign (a secret, or a private key).
    #[serde(default)]
    pub private: bool,
    /// The secret's text is base64.
    #[serde(default)]
    pub base64: bool,
    /// The secret, or the PEM or JWK text. Never shown or reported.
    #[serde(default)]
    material: String,
}

impl std::fmt::Debug for JwtKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("private", &self.private)
            .finish_non_exhaustive()
    }
}

impl JwtKey {
    pub fn is_secret(&self) -> bool {
        self.kind == SECRET
    }

    /// The HMAC key, when this is a secret.
    pub fn secret(&self) -> Option<Vec<u8>> {
        self.is_secret()
            .then(|| secret_bytes(&self.material, self.base64).ok())
            .flatten()
    }

    /// The RSA or EC key.
    pub fn asymmetric(&self) -> Result<Key, JwtKeyError> {
        if self.is_secret() {
            return Err(JwtKeyError::NotAsymmetric);
        }
        Ok(parse_key(&self.material)?)
    }

    /// The JWS algorithms the key works with.
    pub fn algorithms(&self) -> &'static [&'static str] {
        match self.kind.as_str() {
            SECRET => &["HS256", "HS384", "HS512"],
            "RSA" => &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
            "EC P-256" => &["ES256"],
            "EC P-384" => &["ES384"],
            _ => &[],
        }
    }

    /// What may leave the program: the id, the name, the type and, for an
    /// RSA or EC key, the public half.
    pub fn public_info(&self) -> Value {
        let mut info = json!({
            "id": self.id,
            "name": self.name,
            "type": self.kind,
            "can_sign": self.private,
            "algorithms": self.algorithms(),
        });
        if let Ok(key) = self.asymmetric() {
            info["public_jwk"] = key.public_jwk();
            info["public_pem"] = key.public_pem().into();
        }
        info
    }
}

/// The project file's JWT key section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectJwtKeys {
    #[serde(default)]
    pub keys: Vec<JwtKey>,
}

impl ProjectJwtKeys {
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The key with this id, else the key with this name.
    pub fn find(&self, id_or_name: &str) -> Option<&JwtKey> {
        self.keys
            .iter()
            .find(|k| k.id == id_or_name)
            .or_else(|| self.keys.iter().find(|k| k.name == id_or_name))
    }

    /// Add a key and return its id. `secret` takes `text` as an HMAC secret
    /// (base64 when `base64` is set); otherwise it is PEM or JWK, and a JWK
    /// of type "oct" is stored as the secret it holds.
    pub fn add(
        &mut self,
        name: &str,
        text: &str,
        secret: bool,
        base64: bool,
    ) -> Result<String, JwtKeyError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(JwtKeyError::NoName);
        }
        if self.keys.iter().any(|k| k.name == name) {
            return Err(JwtKeyError::Duplicate);
        }
        let oct = (!secret).then(|| oct_secret(text)).flatten();
        let (material, secret, base64) = match oct {
            Some(k) => (k, true, true),
            None => (text.to_string(), secret, secret && base64),
        };
        let (kind, private) = if secret {
            if secret_bytes(&material, base64)?.is_empty() {
                return Err(JwtKeyError::Empty);
            }
            (SECRET.to_string(), true)
        } else {
            let key = parse_key(&material)?;
            (key.type_name().to_string(), key.is_private())
        };
        let mut id = format!("jwt-{:08x}", rand::random::<u32>());
        while self.keys.iter().any(|k| k.id == id) {
            id = format!("jwt-{:08x}", rand::random::<u32>());
        }
        self.keys.push(JwtKey {
            id: id.clone(),
            name: name.to_string(),
            kind,
            private,
            base64,
            material,
        });
        Ok(id)
    }

    /// Remove the key with this id; true when there was one.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|k| k.id != id);
        self.keys.len() != before
    }
}

/// The base64url secret of a JWK of type "oct".
fn oct_secret(text: &str) -> Option<String> {
    let jwk: Value = serde_json::from_str(text.trim()).ok()?;
    (jwk.get("kty")?.as_str()? == "oct")
        .then(|| jwk.get("k")?.as_str().map(str::to_string))
        .flatten()
}

/// What the slot holds. Public only because the slot derefs to it.
#[derive(Default)]
pub struct LiveState {
    section: Mutex<Arc<ProjectJwtKeys>>,
    revision: AtomicU64,
}

tool_slot!(
    /// The keys in force, as a tool-state slot of `Shared`. A clone is a
    /// handle on the same keys, for a view that has no `Shared` at hand.
    pub JwtKeyStore(LiveState)
);

impl JwtKeyStore {
    /// The section as it is now. Cheap: the copy is shared until a change.
    pub fn keys(&self) -> Arc<ProjectJwtKeys> {
        self.section.lock().clone()
    }

    /// Change the section in one step. `change` must leave it alone when it
    /// returns an error.
    pub fn update<T, E>(
        &self,
        change: impl FnOnce(&mut ProjectJwtKeys) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut held = self.section.lock();
        let out = change(Arc::make_mut(&mut held))?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(out)
    }
}

pub fn store(shared: &Shared) -> JwtKeyStore {
    shared.tool_state.get_or_insert()
}

/// The keys in force.
pub fn current(shared: &Shared) -> Arc<ProjectJwtKeys> {
    store(shared).keys()
}

/// A number that grows with every change, for the autosave.
pub fn revision(shared: &Shared) -> u64 {
    store(shared).revision.load(Ordering::SeqCst)
}

/// Put `section` in force (a project being opened).
pub fn replace(shared: &Shared, section: ProjectJwtKeys) {
    let store = store(shared);
    let mut held = store.section.lock();
    if **held != section {
        *held = Arc::new(section);
        store.revision.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EC_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}"#;

    #[test]
    fn keys_are_added_listed_by_their_public_part_and_removed() {
        let mut keys = ProjectJwtKeys::default();
        let secret = keys.add("hmac", "correct horse", true, false).unwrap();
        let ec = keys.add("ec", EC_JWK, false, false).unwrap();
        assert!(matches!(
            keys.add("ec", "x", true, false),
            Err(JwtKeyError::Duplicate)
        ));
        assert!(matches!(
            keys.add("", "x", true, false),
            Err(JwtKeyError::NoName)
        ));
        assert!(keys.add("bad", "not a key", false, false).is_err());

        let listed = json!(
            keys.keys
                .iter()
                .map(JwtKey::public_info)
                .collect::<Vec<_>>()
        );
        let text = format!("{listed} {keys:?}");
        assert!(!text.contains("correct horse"), "{text}");
        assert!(
            !text.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"),
            "the private scalar: {text}"
        );
        assert_eq!(listed[0]["type"], "secret");
        assert_eq!(listed[1]["type"], "EC P-256");
        assert_eq!(
            listed[1]["public_jwk"]["x"],
            "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY"
        );

        assert_eq!(keys.find("hmac").unwrap().id, secret);
        assert_eq!(keys.find(&ec).unwrap().name, "ec");
        assert!(keys.remove(&secret));
        assert!(!keys.remove(&secret));
    }

    #[test]
    fn an_oct_jwk_is_stored_as_its_secret_and_the_section_round_trips() {
        let mut keys = ProjectJwtKeys::default();
        keys.add("oct", r#"{"kty":"oct","k":"c2VjcmV0"}"#, false, false)
            .unwrap();
        assert_eq!(keys.keys[0].secret().as_deref(), Some(&b"secret"[..]));
        let back: ProjectJwtKeys =
            serde_json::from_str(&serde_json::to_string(&keys).unwrap()).unwrap();
        assert_eq!(back, keys);
    }

    #[test]
    fn the_store_is_saved_with_the_project_and_left_out_of_exported_settings() {
        let shared = Shared::in_memory();
        store(&shared)
            .update(|k| k.add("s", "abc", true, false))
            .unwrap();
        let saved = crate::project::capture_engine(&shared);
        assert_eq!(saved.jwt_keys.keys.len(), 1);
        assert!(crate::project::settings_only(&saved).jwt_keys.is_empty());

        let other = Shared::in_memory();
        crate::project::apply_engine_content(&other, &saved);
        assert_eq!(current(&other).keys, current(&shared).keys);
    }
}
