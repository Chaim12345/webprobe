//! JWT keys: HMAC secrets and RSA or EC keys the tester signs, verifies,
//! encrypts and decrypts with.
//!
//! The keys are the user's. They are kept in a file only the user can read,
//! `jwt-keys.json` in the settings folder, and are the same in every
//! project. A project file handed to someone else carries none of them.
//!
//! Older versions kept keys in the project file, in clear. Such keys are
//! still read, used and saved back with that project, so opening a project
//! loses nothing; they are shown as the project's, and
//! [`JwtKeyStore::move_to_user`] takes one out of the project file. New keys
//! go to the user's store.
//!
//! Key material stays here. Nothing that writes a report or the event log
//! reads it, the types' `Debug` leaves the material out, and the agent tools
//! answer with [`JwtKey::public_info`] only.

use std::path::{Path, PathBuf};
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
    #[error("no key has the id {0}")]
    Unknown(String),
    #[error("there is no key \"{0}\" in the JWT key store")]
    NoKeyNamed(String),
    #[error("write the name of a key after \"key:\"")]
    NoKeyName,
    #[error("the key \"{name}\" is of the type {kind}; a secret is needed here")]
    NotASecret { name: String, kind: String },
    #[error("this key is already in your key store")]
    AlreadyYours,
    #[error("your key store {file} could not be {what}: {reason}. It was left as it is")]
    File {
        file: String,
        what: &'static str,
        reason: String,
    },
}

/// Where a key is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// The user's own store, outside every project.
    User,
    /// The open project's file, where older versions put keys.
    Project,
}

impl Home {
    /// The word the agent tools use.
    pub fn word(self) -> &'static str {
        match self {
            Home::User => "user",
            Home::Project => "project",
        }
    }
}

/// The bytes of a secret typed as text, or as base64 when `base64` is set.
pub fn secret_bytes(text: &str, base64: bool) -> Result<Vec<u8>, JwtKeyError> {
    if !base64 {
        return Ok(text.as_bytes().to_vec());
    }
    let standard = text.trim().replace('-', "+").replace('_', "/");
    webprobe_support::util::b64_decode(&standard).map_err(|_| JwtKeyError::NotBase64)
}

/// One key.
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
            "EC P-521" => &["ES512"],
            "Ed25519" => &["EdDSA"],
            _ => &[],
        }
    }

    /// The JWE key management algorithms the key works with. A secret is a
    /// shared key or a password.
    pub fn encryption_algorithms(&self) -> Vec<&'static str> {
        use webprobe_support::jwe::KEY_ALGORITHMS;
        let family: &[&str] = match self.kind.as_str() {
            SECRET => &["dir", "A1", "A2", "PBES2"],
            "RSA" => &["RSA"],
            "EC P-256" | "EC P-384" | "EC P-521" => &["ECDH"],
            _ => &[],
        };
        KEY_ALGORITHMS
            .iter()
            .copied()
            .filter(|a| family.iter().any(|f| a.starts_with(f)))
            .collect()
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
            "encryption_algorithms": self.encryption_algorithms(),
        });
        if let Ok(key) = self.asymmetric() {
            info["public_jwk"] = key.public_jwk();
            info["public_pem"] = key.public_pem().into();
        }
        info
    }
}

/// A list of keys: the project file's JWT key section, and the user's store.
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

/// The user's keys and the project's, as one list to pick from.
#[derive(Clone, Debug, Default)]
pub struct Keys {
    pub user: Arc<ProjectJwtKeys>,
    pub project: Arc<ProjectJwtKeys>,
}

impl Keys {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.project.is_empty()
    }

    /// Every key with where it is kept: the user's first.
    pub fn iter(&self) -> impl Iterator<Item = (Home, &JwtKey)> {
        let user = self.user.keys.iter().map(|k| (Home::User, k));
        user.chain(self.project.keys.iter().map(|k| (Home::Project, k)))
    }

    /// The key with this id, else the key with this name; of two keys with
    /// one name the user's.
    pub fn find(&self, id_or_name: &str) -> Option<&JwtKey> {
        self.iter()
            .map(|(_, k)| k)
            .find(|k| k.id == id_or_name)
            .or_else(|| self.user.find(id_or_name))
            .or_else(|| self.project.find(id_or_name))
    }

    /// The bytes of the secret called `name`, for an operation that is given
    /// its key by name. Of two keys with one name the user's. An id is not a
    /// name here: a name is what the user wrote and sees.
    pub fn secret_named(&self, name: &str) -> Result<Vec<u8>, JwtKeyError> {
        if name.is_empty() {
            return Err(JwtKeyError::NoKeyName);
        }
        let key = (self.iter().map(|(_, key)| key))
            .find(|key| key.name == name)
            .ok_or_else(|| JwtKeyError::NoKeyNamed(name.into()))?;
        if !key.is_secret() {
            return Err(JwtKeyError::NotASecret {
                name: name.into(),
                kind: key.kind.clone(),
            });
        }
        key.secret().ok_or(JwtKeyError::NotBase64)
    }

    /// Where the key with this id is kept.
    pub fn home(&self, id: &str) -> Option<Home> {
        self.iter().find(|(_, k)| k.id == id).map(|(home, _)| home)
    }

    /// What may leave the program about every key.
    pub fn public_info(&self) -> Vec<Value> {
        self.iter()
            .map(|(home, key)| {
                let mut info = key.public_info();
                info["store"] = home.word().into();
                info
            })
            .collect()
    }
}

/// The file of the user's keys.
#[derive(Default, Serialize, Deserialize)]
struct UserFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    keys: Vec<JwtKey>,
}

/// The user's keys in this process.
#[derive(Default)]
struct UserKeys {
    keys: Arc<ProjectJwtKeys>,
    /// Where they are saved; `None` keeps them in memory (tests, or no
    /// settings folder).
    file: Option<PathBuf>,
    /// Why the file could not be read. It is then never written.
    unreadable: Option<String>,
}

fn file_error(file: &Path, what: &'static str, reason: impl ToString) -> JwtKeyError {
    JwtKeyError::File {
        file: file.display().to_string(),
        what,
        reason: reason.to_string(),
    }
}

/// The keys in `file`; none when there is no such file yet.
fn read_user_file(file: &Path) -> Result<ProjectJwtKeys, JwtKeyError> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ProjectJwtKeys::default()),
        Err(e) => return Err(file_error(file, "read", e)),
    };
    let read: UserFile = serde_json::from_str(&text).map_err(|e| {
        // serde's message names a line and column, never the text there.
        let place = format!("line {}, column {}", e.line(), e.column());
        file_error(file, "read", format!("it is not a key store ({place})"))
    })?;
    Ok(ProjectJwtKeys { keys: read.keys })
}

fn write_user_file(file: &Path, keys: &ProjectJwtKeys) -> Result<(), JwtKeyError> {
    let text = serde_json::to_string_pretty(&UserFile {
        version: 1,
        keys: keys.keys.clone(),
    })
    .map_err(|e| file_error(file, "written", e))?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| file_error(file, "written", e))?;
    }
    webprobe_support::files::write_private_atomic(file, text.as_bytes())
        .map_err(|e| file_error(file, "written", e))
}

impl UserKeys {
    fn open(file: Option<PathBuf>) -> UserKeys {
        let mut user = UserKeys {
            file,
            ..UserKeys::default()
        };
        if let Some(file) = &user.file {
            match read_user_file(file) {
                Ok(keys) => user.keys = Arc::new(keys),
                Err(e) => {
                    tracing::warn!("{e}");
                    user.unreadable = Some(e.to_string());
                }
            }
        }
        user
    }
}

static USER_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Where this process keeps the user's keys: `jwt-keys.json` in the settings
/// folder. The desktop app and the headless programs call this once at their
/// start; without the call (tests) the user's keys live in memory only and no
/// file of the user is read or written.
pub fn use_user_file(file: Option<PathBuf>) {
    *USER_FILE.lock() = file;
}

/// The default place of the user's keys, when there is a settings folder.
pub fn default_user_file() -> Option<PathBuf> {
    webprobe_support::paths::config_dir().map(|dir| dir.join("jwt-keys.json"))
}

/// What the slot holds. Public only because the slot derefs to it.
pub struct LiveState {
    section: Mutex<Arc<ProjectJwtKeys>>,
    user: Mutex<UserKeys>,
    revision: AtomicU64,
}

impl Default for LiveState {
    fn default() -> Self {
        LiveState {
            section: Mutex::default(),
            user: Mutex::new(UserKeys::open(USER_FILE.lock().clone())),
            revision: AtomicU64::new(0),
        }
    }
}

tool_slot!(
    /// The keys in force, as a tool-state slot of `Shared`. A clone is a
    /// handle on the same keys, for a view that has no `Shared` at hand.
    pub JwtKeyStore(LiveState)
);

fn new_id(taken: impl Fn(&str) -> bool) -> String {
    loop {
        let id = format!("jwt-{:08x}", rand::random::<u32>());
        if !taken(&id) {
            return id;
        }
    }
}

impl JwtKeyStore {
    /// A store whose user keys are kept in `file` (or in memory), whatever
    /// the process was told.
    pub fn with_user_file(file: Option<PathBuf>) -> JwtKeyStore {
        JwtKeyStore(Arc::new(LiveState {
            section: Mutex::default(),
            user: Mutex::new(UserKeys::open(file)),
            revision: AtomicU64::new(0),
        }))
    }

    /// The project's keys as they are now. Cheap: the copy is shared until a
    /// change.
    pub fn keys(&self) -> Arc<ProjectJwtKeys> {
        self.section.lock().clone()
    }

    /// The user's keys and the project's.
    pub fn all(&self) -> Keys {
        Keys {
            user: self.user.lock().keys.clone(),
            project: self.keys(),
        }
    }

    /// The file of the user's keys, when they are saved.
    pub fn user_file(&self) -> Option<PathBuf> {
        self.user.lock().file.clone()
    }

    /// Why the user's keys could not be read from their file, when that is
    /// so. Nothing can be added to them until the file is put right.
    pub fn user_problem(&self) -> Option<String> {
        self.user.lock().unreadable.clone()
    }

    /// Change the project's section in one step. `change` must leave it
    /// alone when it returns an error.
    pub fn update<T, E>(
        &self,
        change: impl FnOnce(&mut ProjectJwtKeys) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut held = self.section.lock();
        let out = change(Arc::make_mut(&mut held))?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(out)
    }

    /// Change the user's keys in one step and save them. The file is read
    /// again first, so a key another WebProbe added meanwhile is kept. When
    /// the file cannot be written nothing changes.
    fn update_user<T>(
        &self,
        change: impl FnOnce(&mut ProjectJwtKeys) -> Result<T, JwtKeyError>,
    ) -> Result<T, JwtKeyError> {
        let mut user = self.user.lock();
        let mut keys = match &user.file {
            Some(file) => {
                let fresh = read_user_file(file).inspect_err(|e| {
                    user.unreadable = Some(e.to_string());
                })?;
                user.unreadable = None;
                fresh
            }
            None => (*user.keys).clone(),
        };
        let out = change(&mut keys)?;
        if let Some(file) = &user.file {
            write_user_file(file, &keys)?;
        }
        user.keys = Arc::new(keys);
        Ok(out)
    }

    /// Add a key to the user's store and return its id. See
    /// [`ProjectJwtKeys::add`] for `text`, `secret` and `base64`. The name
    /// must be free among the project's keys too.
    pub fn add(
        &self,
        name: &str,
        text: &str,
        secret: bool,
        base64: bool,
    ) -> Result<String, JwtKeyError> {
        let project = self.keys();
        if project.keys.iter().any(|k| k.name == name.trim()) {
            return Err(JwtKeyError::Duplicate);
        }
        self.update_user(|keys| {
            let id = keys.add(name, text, secret, base64)?;
            // An id is unique among both lists.
            if project.keys.iter().any(|k| k.id == id) {
                let fresh = new_id(|id| keys.keys.iter().chain(&project.keys).any(|k| k.id == id));
                if let Some(last) = keys.keys.last_mut() {
                    last.id.clone_from(&fresh);
                }
                return Ok(fresh);
            }
            Ok(id)
        })
    }

    /// [`add`](Self::add) for key text that may be an encrypted PEM block:
    /// it is opened with `password` and kept as the plain block. The store
    /// is a file only the user can read, and a key in it is used without
    /// asking again.
    pub fn add_key(
        &self,
        name: &str,
        text: &str,
        password: Option<&str>,
    ) -> Result<String, JwtKeyError> {
        let plain = webprobe_support::jose::decrypted(text, password)?;
        self.add(name, &plain, false, false)
    }

    /// Generate a key of one of `webprobe_support::jose::GENERATED`'s types,
    /// or with "secret" an HMAC secret of 32 random bytes, in the user's
    /// store. Returns its id.
    pub fn generate(&self, name: &str, kind: &str) -> Result<String, JwtKeyError> {
        if kind == SECRET {
            use base64::Engine;
            let bytes: [u8; 32] = rand::random();
            let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            return self.add(name, &text, true, true);
        }
        let pem = webprobe_support::jose::generate(kind)?;
        self.add(name, &pem, false, false)
    }

    /// Remove the key with this id from wherever it is kept; whether there
    /// was one.
    pub fn remove(&self, id: &str) -> Result<bool, JwtKeyError> {
        if self.keys().keys.iter().any(|k| k.id == id) {
            return self.update(|keys| Ok(keys.remove(id)));
        }
        if !self.user.lock().keys.keys.iter().any(|k| k.id == id) {
            return Ok(false);
        }
        self.update_user(|keys| Ok(keys.remove(id)))
    }

    /// Take a key out of the project file and into the user's store. It
    /// keeps its id, so what refers to it still does.
    pub fn move_to_user(&self, id: &str) -> Result<(), JwtKeyError> {
        let Some(key) = self.keys().keys.iter().find(|k| k.id == id).cloned() else {
            return Err(match self.all().home(id) {
                Some(_) => JwtKeyError::AlreadyYours,
                None => JwtKeyError::Unknown(id.to_string()),
            });
        };
        self.update_user(|keys| {
            if keys
                .keys
                .iter()
                .any(|k| k.name == key.name || k.id == key.id)
            {
                return Err(JwtKeyError::Duplicate);
            }
            keys.keys.push(key);
            Ok(())
        })?;
        self.update(|keys| Ok::<_, JwtKeyError>(keys.remove(id)))?;
        Ok(())
    }
}

pub fn store(shared: &Shared) -> JwtKeyStore {
    shared.tool_state.get_or_insert()
}

/// The project's keys in force: what is saved with the project.
pub fn current(shared: &Shared) -> Arc<ProjectJwtKeys> {
    store(shared).keys()
}

/// The user's keys and the project's.
pub fn all(shared: &Shared) -> Keys {
    store(shared).all()
}

/// A number that grows with every change of the project's keys, for the
/// autosave.
pub fn revision(shared: &Shared) -> u64 {
    store(shared).revision.load(Ordering::SeqCst)
}

/// Put the project's `section` in force (a project being opened).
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

    /// Made up for these tests; no real key.
    const NAMED_SECRET: &str = "decoder-fixture-secret";

    #[test]
    fn a_secret_is_found_by_its_name() {
        let mut user = ProjectJwtKeys::default();
        let mut project = ProjectJwtKeys::default();
        user.add("hmac", NAMED_SECRET, true, false).unwrap();
        user.add("ec", EC_JWK, false, false).unwrap();
        // The base64 of "hi".
        user.add("bytes", "aGk", true, true).unwrap();
        let other = project.add("hmac", "another one", true, false).unwrap();
        project.add("old", "from a project", true, false).unwrap();
        let keys = Keys {
            user: Arc::new(user),
            project: Arc::new(project),
        };
        assert_eq!(keys.secret_named("hmac").unwrap(), NAMED_SECRET.as_bytes());
        assert_eq!(keys.secret_named("bytes").unwrap(), b"hi");
        assert_eq!(keys.secret_named("old").unwrap(), b"from a project");
        let why = |name: &str| keys.secret_named(name).unwrap_err().to_string();
        assert_eq!(why("gone"), "there is no key \"gone\" in the JWT key store");
        assert!(why("ec").contains("EC P-256"), "{}", why("ec"));
        assert!(why("").contains("name"));
        // An id is not a name.
        assert!(matches!(
            keys.secret_named(&other),
            Err(JwtKeyError::NoKeyNamed(_))
        ));
    }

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

    /// A directory of this test's own, removed when the test ends.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> TestDir {
            let dir =
                std::env::temp_dir().join(format!("wp-jwt-keys-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&dir).unwrap();
            TestDir(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn file_in(dir: &Path) -> PathBuf {
        dir.join("settings").join("jwt-keys.json")
    }

    #[test]
    fn a_new_key_goes_to_the_users_file_and_not_into_the_project() {
        let dir = TestDir::new();
        let file = file_in(dir.path());
        let store = JwtKeyStore::with_user_file(Some(file.clone()));
        let id = store.add("mine", "correct horse", true, false).unwrap();
        let ec = store.add("ec", EC_JWK, false, false).unwrap();

        // The project's section, which is what a project save writes, is empty.
        assert!(store.keys().is_empty());
        let all = store.all();
        assert_eq!(all.home(&id), Some(Home::User));
        assert_eq!(
            all.find("mine").unwrap().secret().unwrap(),
            b"correct horse"
        );
        assert_eq!(all.public_info()[1]["store"], "user");

        // The file holds them, and only its owner can read it.
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("correct horse") && text.contains("\"version\": 1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Another start of the program reads them back.
        let again = JwtKeyStore::with_user_file(Some(file.clone()));
        assert_eq!(again.all().user.keys, all.user.keys);
        assert!(again.remove(&ec).unwrap());
        assert!(!again.remove(&ec).unwrap());
        assert!(!std::fs::read_to_string(&file).unwrap().contains("\"ec\""));
    }

    #[test]
    fn a_project_key_is_used_where_it_is_and_can_be_moved_to_the_user() {
        let dir = TestDir::new();
        let file = file_in(dir.path());
        let store = JwtKeyStore::with_user_file(Some(file.clone()));
        // A project of an older version brings a key.
        let old = store
            .update(|k| k.add("team", "s3cret", true, false))
            .unwrap();
        let all = store.all();
        assert_eq!(all.home(&old), Some(Home::Project));
        assert_eq!(all.public_info()[0]["store"], "project");
        assert!(!file.exists(), "opening a project writes no key of its");

        // A name is taken once, whichever list holds it.
        assert!(matches!(
            store.add("team", "x", true, false),
            Err(JwtKeyError::Duplicate)
        ));

        store.move_to_user(&old).unwrap();
        assert!(store.keys().is_empty(), "the project file no longer has it");
        let all = store.all();
        assert_eq!(all.home(&old), Some(Home::User));
        assert_eq!(all.find(&old).unwrap().secret().unwrap(), b"s3cret");
        assert!(matches!(
            store.move_to_user(&old),
            Err(JwtKeyError::AlreadyYours)
        ));
        assert!(matches!(
            store.move_to_user("jwt-none"),
            Err(JwtKeyError::Unknown(_))
        ));
    }

    #[test]
    fn two_programs_do_not_lose_each_others_keys() {
        let dir = TestDir::new();
        let file = file_in(dir.path());
        let desktop = JwtKeyStore::with_user_file(Some(file.clone()));
        let headless = JwtKeyStore::with_user_file(Some(file.clone()));
        desktop.add("one", "a", true, false).unwrap();
        headless.add("two", "b", true, false).unwrap();
        let names: Vec<String> = headless
            .all()
            .user
            .keys
            .iter()
            .map(|k| k.name.clone())
            .collect();
        assert_eq!(names, ["one", "two"]);
        // And a name the other program took meanwhile is refused.
        assert!(matches!(
            desktop.add("two", "c", true, false),
            Err(JwtKeyError::Duplicate)
        ));
    }

    #[test]
    fn a_file_that_cannot_be_read_is_never_written_over() {
        let dir = TestDir::new();
        let file = dir.path().join("jwt-keys.json");
        std::fs::write(&file, "{\"keys\": [ {\"material\": \"hunter2\" ").unwrap();
        let store = JwtKeyStore::with_user_file(Some(file.clone()));
        let problem = store.user_problem().unwrap();
        assert!(problem.contains("could not be read"), "{problem}");
        assert!(!problem.contains("hunter2"), "{problem}");
        let e = store.add("k", "v", true, false).unwrap_err();
        assert!(matches!(e, JwtKeyError::File { .. }), "{e}");
        assert!(std::fs::read_to_string(&file).unwrap().contains("hunter2"));
        assert!(store.all().is_empty());
    }

    #[test]
    fn keys_are_generated_into_the_users_store() {
        let store = JwtKeyStore::with_user_file(None);
        let ec = store.generate("ec", "EC P-256").unwrap();
        let secret = store.generate("hmac", SECRET).unwrap();
        let all = store.all();
        let key = all.find(&ec).unwrap();
        assert!(key.private && key.kind == "EC P-256");
        assert_eq!(key.encryption_algorithms()[0], "ECDH-ES");
        assert_eq!(all.find(&secret).unwrap().secret().unwrap().len(), 32);
        assert!(
            all.find(&secret)
                .unwrap()
                .encryption_algorithms()
                .contains(&"PBES2-HS256+A128KW")
        );
        assert!(store.generate("x", "DSA").is_err());
        assert!(store.user_file().is_none());
    }

    #[test]
    fn without_a_file_named_the_users_keys_stay_in_memory() {
        // What every test relies on: a `Shared` made here reads and writes
        // no file of the user.
        let shared = Shared::in_memory();
        let store = store(&shared);
        assert!(store.user_file().is_none());
        store.add("k", "v", true, false).unwrap();
        assert_eq!(all(&shared).user.keys.len(), 1);
        assert!(current(&shared).is_empty());
    }
}
