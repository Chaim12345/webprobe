//! Team-server accounts (design §8): generated tokens only, created by the
//! server admin CLI, stored as SHA-256 hashes, reloadable without a restart
//! (review finding R7). There is no self-registration and no password, so
//! no password-hashing primitive is needed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webprobe_support::sync::Mutex;

use crate::{hex_lower, random_bytes};

/// The accounts file lives at `<data-dir>/accounts.json`.
pub const ACCOUNTS_FILE_NAME: &str = "accounts.json";
const ACCOUNTS_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    /// SHA-256 of the token, lowercase hex. The cleartext token is shown
    /// once, at creation or rotation, and is never stored or logged.
    pub token_sha256: String,
    pub created_at: u64,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct AccountsFile {
    version: u32,
    #[serde(default)]
    accounts: Vec<Account>,
}

impl AccountsFile {
    fn empty() -> Self {
        AccountsFile {
            version: ACCOUNTS_VERSION,
            accounts: Vec::new(),
        }
    }

    fn load(path: &Path) -> Result<Self, AccountError> {
        let bytes = std::fs::read(path).map_err(|source| AccountError::Io {
            action: "read",
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_slice(&bytes).map_err(|source| AccountError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// A missing file is an empty account set (the first `account add`
    /// creates it); a present but broken file is an error, never a silent
    /// reset that would lock every account out.
    fn load_or_empty(path: &Path) -> Result<Self, AccountError> {
        match AccountsFile::load(path) {
            Ok(file) => Ok(file),
            Err(AccountError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(AccountsFile::empty())
            }
            Err(e) => Err(e),
        }
    }

    fn save(&self, path: &Path) -> Result<(), AccountError> {
        crate::store::write_json_atomic(path, self).map_err(|source| AccountError::Io {
            action: "write",
            path: path.to_path_buf(),
            source,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("cannot {action} accounts file {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse accounts file {}: {source}", .path.display())]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("account {0:?} already exists")]
    AlreadyExists(String),
    #[error("no account named {0:?}")]
    Unknown(String),
}

/// Generate a token: 32 random bytes, lowercase hex. Shown to the operator
/// once; only its hash is stored.
fn generate_token() -> String {
    hex_lower(&random_bytes::<32>())
}

/// SHA-256 of a presented token, lowercase hex.
fn hash_token(token: &str) -> String {
    hex_lower(&Sha256::digest(token.as_bytes()))
}

/// Constant-time comparison so the hash prefix leaks nothing through
/// timing on the loopback listener.
fn hash_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Create the first/next account. Returns the token, shown once.
pub fn add(path: &Path, name: &str) -> Result<String, AccountError> {
    let mut file = AccountsFile::load_or_empty(path)?;
    if file.accounts.iter().any(|a| a.name == name) {
        return Err(AccountError::AlreadyExists(name.to_string()));
    }
    let token = generate_token();
    file.accounts.push(Account {
        name: name.to_string(),
        token_sha256: hash_token(&token),
        created_at: webprobe_support::util::now_secs(),
        revoked: false,
    });
    file.save(path)?;
    Ok(token)
}

pub fn revoke(path: &Path, name: &str) -> Result<(), AccountError> {
    let mut file = AccountsFile::load_or_empty(path)?;
    let account = file
        .accounts
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| AccountError::Unknown(name.to_string()))?;
    account.revoked = true;
    file.save(path)
}

/// Replace an account's token. Returns the new token, shown once.
pub fn rotate(path: &Path, name: &str) -> Result<String, AccountError> {
    let mut file = AccountsFile::load_or_empty(path)?;
    let account = file
        .accounts
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| AccountError::Unknown(name.to_string()))?;
    let token = generate_token();
    account.token_sha256 = hash_token(&token);
    account.revoked = false;
    file.save(path)?;
    Ok(token)
}

pub fn list(path: &Path) -> Result<Vec<Account>, AccountError> {
    Ok(AccountsFile::load_or_empty(path)?.accounts)
}

/// The serving side: a cached accounts file reloaded when the file on disk
/// changes, so the admin CLI's add/revoke/rotate takes effect without a
/// restart (R7). The stamp is a content hash: an mtime+length pair can
/// serve a stale set after a same-length rewrite inside one mtime tick
/// (rotate changes neither), a hash cannot. The file is small and auth
/// requests are not hot, so reading it per request is the cheap path.
pub struct AccountStore {
    path: PathBuf,
    cache: Mutex<Cached>,
}

struct Cached {
    file: AccountsFile,
    stamp: Option<String>,
}

impl AccountStore {
    pub fn new(path: PathBuf) -> Self {
        AccountStore {
            path,
            cache: Mutex::new(Cached {
                file: AccountsFile::empty(),
                stamp: None,
            }),
        }
    }

    /// The account name for a presented bearer token. On a reload failure
    /// (a partially written file) the last good set keeps serving; the CLI
    /// writes atomically, so this is a belt-and-suspenders fallback.
    pub fn authenticate(&self, token: &str) -> Option<String> {
        let bytes = std::fs::read(&self.path).ok();
        let mut cache = self.cache.lock();
        if let Some(bytes) = bytes {
            let stamp = hex_lower(&Sha256::digest(&bytes));
            if cache.stamp.as_deref() != Some(stamp.as_str())
                && let Ok(file) = serde_json::from_slice::<AccountsFile>(&bytes)
            {
                cache.file = file;
                cache.stamp = Some(stamp);
            }
        }
        let presented = hash_token(token);
        cache
            .file
            .accounts
            .iter()
            .find(|a| !a.revoked && hash_eq(&a.token_sha256, &presented))
            .map(|a| a.name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_token_is_64_lowercase_hex_and_distinct() {
        let (a, b) = (generate_token(), generate_token());
        assert_eq!((a.len(), b.len()), (64, 64));
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a, b);
    }

    #[test]
    fn add_authenticate_revoke_rotate() {
        let dir = crate::test_dir("accounts");
        let path = dir.join(ACCOUNTS_FILE_NAME);
        let token = add(&path, "ana").expect("add");
        let store = AccountStore::new(path.clone());
        assert_eq!(store.authenticate(&token).as_deref(), Some("ana"));
        assert_eq!(store.authenticate("not-the-token"), None);

        revoke(&path, "ana").expect("revoke");
        assert_eq!(store.authenticate(&token), None, "a revoked token dies");

        let new_token = rotate(&path, "ana").expect("rotate");
        assert_eq!(store.authenticate(&token), None, "the old token stays dead");
        assert_eq!(store.authenticate(&new_token).as_deref(), Some("ana"));

        assert!(matches!(
            add(&path, "ana"),
            Err(AccountError::AlreadyExists(_))
        ));
        assert!(matches!(
            revoke(&path, "nobody"),
            Err(AccountError::Unknown(_))
        ));
    }

    #[test]
    fn a_same_length_rewrite_is_not_served_stale() {
        let dir = crate::test_dir("accounts-same-len");
        let path = dir.join(ACCOUNTS_FILE_NAME);
        let first = add(&path, "cy").expect("add");
        let store = AccountStore::new(path.clone());
        assert_eq!(store.authenticate(&first).as_deref(), Some("cy"));
        // Same name, same token length: the file length does not change,
        // and two writes inside one mtime tick would fool an mtime stamp.
        let second = rotate(&path, "cy").expect("rotate");
        assert_eq!(store.authenticate(&first), None);
        assert_eq!(store.authenticate(&second).as_deref(), Some("cy"));
        let third = rotate(&path, "cy").expect("rotate again");
        assert_eq!(store.authenticate(&second), None);
        assert_eq!(store.authenticate(&third).as_deref(), Some("cy"));
    }

    #[test]
    fn the_store_reloads_a_cli_change_without_a_restart() {
        let dir = crate::test_dir("accounts-reload");
        let path = dir.join(ACCOUNTS_FILE_NAME);
        let store = AccountStore::new(path.clone());
        assert_eq!(store.authenticate("anything"), None, "no file, no auth");

        let token = add(&path, "bo").expect("add");
        assert_eq!(
            store.authenticate(&token).as_deref(),
            Some("bo"),
            "a file that appeared after startup must be picked up"
        );
    }
}
