//! F-26 (#1317), slice 2: the team-server skeleton (design D2, `webprobe-server`).
//!
//! A shared project is a server-side store, not a shared file (design §3).
//! This crate is that store's first slice: accounts with generated-token
//! authentication (§8), project upload/export over `/v1/team`, loopback
//! only. No sync yet: the op log, annotation ops and the SSE feed land in
//! slice 3, the audit read path in slice 4, TLS and hardening in slice 5.
//!
//! The crate follows the workspace threading model (ADR 0002): a listener
//! thread per connection (named spawns from `webprobe_support::util`) and
//! the poison-tolerant `webprobe_support::sync::Mutex` around shared state.
//! The single-user project file is untouched: upload parses the existing
//! format with `webprobe_engine::project`, and export streams back what the
//! import stored.
//!
//! Naming follows the design (§2.5): "team server" / `teamserver`, never
//! bare `collab` (that name is the Burp Collaborator plumbing).

pub mod accounts;
pub mod history;
pub mod http;
pub mod ops;
pub mod routes;
pub mod store;

/// Everything one connection needs, shared behind an `Arc`.
pub struct ServerState {
    pub data_dir: std::path::PathBuf,
    pub accounts: accounts::AccountStore,
    /// The per-project runtime state (op-log tail, annotations, idempotency
    /// index), loaded on first use. Every project's ops and feeds need this
    /// lock, so nothing reads or writes a whole project while it holds it.
    pub projects:
        webprobe_support::sync::Mutex<std::collections::BTreeMap<String, ops::ProjectRuntime>>,
    /// Held while a project's state is read from disk: one load at a time, and
    /// no append to a log that is being read (see `routes::loaded`).
    pub loading: webprobe_support::sync::Mutex<()>,
    /// Held while a whole project is imported or exported: one at a time, as
    /// each holds the document in memory.
    pub transfers: webprobe_support::sync::Mutex<()>,
    /// Live feeds open now, capped at `http::MAX_FEEDS` (#1376 item 3).
    pub feeds: std::sync::atomic::AtomicUsize,
    /// Audit retention (`serve --audit-max-records N`): past this many
    /// records a project's live audit log moves to an archive file.
    /// `None` keeps everything in the live log.
    pub audit_max_records: Option<u64>,
}

impl ServerState {
    pub fn new(data_dir: std::path::PathBuf) -> Self {
        ServerState {
            accounts: accounts::AccountStore::new(data_dir.join(accounts::ACCOUNTS_FILE_NAME)),
            data_dir,
            projects: webprobe_support::sync::Mutex::new(std::collections::BTreeMap::new()),
            loading: webprobe_support::sync::Mutex::new(()),
            transfers: webprobe_support::sync::Mutex::new(()),
            feeds: std::sync::atomic::AtomicUsize::new(0),
            audit_max_records: None,
        }
    }

    /// Set the audit retention cap (see `audit_max_records`).
    pub fn with_audit_max_records(mut self, max_records: Option<u64>) -> Self {
        self.audit_max_records = max_records;
        self
    }
}

/// Lowercase hex, shared by tokens, project ids and op ids.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Random bytes from the operating system (tokens, ids).
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "webprobe-teamserver-{tag}-{}-{:x}",
        std::process::id(),
        random_bytes::<8>()
            .iter()
            .fold(0u64, |a, b| (a << 8) | u64::from(*b))
    ));
    std::fs::create_dir_all(&dir).expect("test dir");
    dir
}
