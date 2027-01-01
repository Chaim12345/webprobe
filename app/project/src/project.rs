//! Project snapshot persistence.
//!
//! Live state stays in memory; this module defines the serializable subset
//! written to a project file and the save/load helpers used by the UI.
//!
//! A project file is one self-describing document: a magic header line
//! (`WEBPROBE PROJECT <version>`) followed by pretty-printed JSON. Older
//! bare-JSON files without the header still load, and files from a newer
//! build are rejected with a clear error instead of being misread.
//!
//! Saves serialize first, then replace the destination through a temporary
//! file in the same directory. A serialization or write failure therefore
//! never truncates an existing project file.

pub mod callbacks;
pub mod db;
pub mod held_back;
pub mod hold;
pub mod kept;
pub mod recovery_log;
pub(crate) mod session_tools;
/// For the test of the agent's Burp import, in the crate above.
#[cfg(any(test, feature = "test-support"))]
pub use session_tools::repeaters_of;

pub use crate::burp_origin::ProjectBurpOrigin;
pub use crate::scan_config::{ProjectLibraryConfig, ProjectScanner};
pub use session_tools::{saved_organizer_item, session_organizer_item};
use std::io::Write;

/// Errors from project save/load, one enum for the project area (issue #34).
/// Display text matches the previous `String` messages byte for byte; callers
/// at the UI edge convert with `ToString` / `From<ProjectError> for String`.
#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error("cannot create project temporary file {}: {source}", .path.display())]
    CreateTemporary {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot write project temporary file {}: {source}", .path.display())]
    WriteTemporary {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot replace project file {}: {source}", .path.display())]
    Replace {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot read project {}: {source}", .path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("project database {}: {source}", .path.display())]
    Database {
        path: PathBuf,
        source: rusqlite::Error,
    },
    /// The save before was killed half way, and what it wrote could not be
    /// taken back: that needs the right to write to the file and its folder.
    #[error(
        "project database {}: its last save was interrupted, and WebProbe must be able to write to the file and its folder to repair it: {source}",
        .path.display()
    )]
    InterruptedSave {
        path: PathBuf,
        source: rusqlite::Error,
    },
    #[error("{} is not a WebProbe project database", .path.display())]
    NotADatabase { path: PathBuf },
    #[error(
        "{} is a project database of format {format}, and this build reads formats up to {newest}: open it with a newer WebProbe",
        .path.display()
    )]
    NewerDatabase {
        path: PathBuf,
        format: u32,
        newest: u32,
    },
    #[error("project database {}: history item {item}: its {part} body is missing", .path.display())]
    MissingBody {
        path: PathBuf,
        item: u64,
        part: &'static str,
    },
    #[error(
        "project database {}: history item {item}: its {part} body is damaged: {reason}",
        .path.display()
    )]
    DamagedBody {
        path: PathBuf,
        item: u64,
        part: &'static str,
        reason: &'static str,
    },
    #[error(
        "another WebProbe has {} open, so this one does not save over it. Use Save as, or close the other one and open the project again",
        .path.display()
    )]
    InUse { path: PathBuf },
    #[error("a message could not be read from the project file: {reason}")]
    Unreadable { reason: String },
    #[error("cannot read project {}: file exceeds {max} bytes", .path.display())]
    TooLarge { path: PathBuf, max: u64 },
    #[error("project path has no file name: {}", .path.display())]
    NoFileName { path: PathBuf },
    #[error("cannot serialize project: {source}")]
    Serialize { source: serde_json::Error },
    #[error("saving {} failed with an internal error", .path.display())]
    SavePanicked { path: PathBuf },
    #[error("project document is not UTF-8: {source}")]
    DocumentNotUtf8 { source: std::string::FromUtf8Error },
    #[error("cannot parse project {label}: not UTF-8 ({source})")]
    ParseNotUtf8 {
        label: String,
        source: std::str::Utf8Error,
    },
    #[error("cannot parse project {label}: {source}")]
    Parse {
        label: String,
        source: serde_json::Error,
    },
    #[error("not a WebProbe project file {label}: missing \"{magic} <version>\" header")]
    MissingHeader { label: String, magic: &'static str },
    #[error(
        "{label} looks like a Burp Suite project file. It cannot be opened as a WebProbe project. In Burp, select the items you need (Proxy history or Target site map) and use Save items to write them as XML, then import that file in WebProbe with Project > Import Burp items (XML). Or import this file with Project > Import Burp project file (.burp), which reads what it can and lists what it leaves out."
    )]
    BurpProject { label: String },
    #[error(
        "not a WebProbe project file {label}: wrong magic header {header:?} (expected {magic:?})"
    )]
    WrongMagic {
        label: String,
        header: String,
        magic: &'static str,
    },
    #[error(
        "invalid project header {header:?} in {label}: version {version_text:?} is not a number"
    )]
    InvalidVersionHeader {
        header: String,
        label: String,
        version_text: String,
    },
    #[error(
        "project version {version} in {label} is newer than this build supports ({supported}); upgrade WebProbe to open it"
    )]
    NewerThanSupported {
        version: u32,
        label: String,
        supported: u32,
    },
    #[error("unsupported project version {version} in {label} (expected {min}..={max})")]
    UnsupportedVersion {
        version: u32,
        label: String,
        min: u32,
        max: u32,
    },
}

impl From<ProjectError> for String {
    fn from(err: ProjectError) -> Self {
        err.to_string()
    }
}
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use webprobe_support::files;
use webprobe_upstream::upstream::UpstreamConfig;

use crate::api_client::ProjectApiClient;
use crate::authz::ProjectAuthz;
use crate::jwt_keys::ProjectJwtKeys;
use crate::sensitive::ProjectSensitive;

/// First token of the header line that identifies a WebProbe project file.
pub const PROJECT_MAGIC: &str = "WEBPROBE PROJECT";

/// Newest project-file format version this build reads and writes. `load`
/// accepts older versions and rejects anything newer.
///
/// Version 3 is written only for a project that names a client-certificate
/// key by keychain reference (#1026): a build from before references would
/// open it, drop the references without a word and save the project
/// without them, so it must refuse the file instead. Every other project is
/// written as [`PROJECT_VERSION_PLAIN`], which those builds still open.
pub const PROJECT_VERSION: u32 = 3;

/// The version written for a project with no keychain reference.
pub const PROJECT_VERSION_PLAIN: u32 = 2;

/// The format version `data` is written with: [`PROJECT_VERSION`] when a
/// client certificate names its key by keychain reference, else
/// [`PROJECT_VERSION_PLAIN`] (#1026).
pub fn written_version(data: &ProjectData) -> u32 {
    if data
        .proxy
        .client_certificates
        .iter()
        .any(|c| !c.key_keychain.is_empty())
    {
        PROJECT_VERSION
    } else {
        PROJECT_VERSION_PLAIN
    }
}

/// `data` as it is written: its format version, and a floor no lower than
/// this build's, so a project opened from an older file and saved again
/// (the headless run does that) still warns an older reader (#886 item 3).
fn normalized_for_write(data: &ProjectData) -> Option<ProjectData> {
    let version = written_version(data);
    let floor = data.version_floor.max(PROJECT_VERSION_FLOOR);
    (data.version != version || data.version_floor != floor).then(|| {
        let mut normalized = data.clone();
        normalized.version = version;
        normalized.version_floor = floor;
        normalized
    })
}

/// Oldest format version `load` still understands. Version 1 files were bare
/// JSON without a header.
const MIN_PROJECT_VERSION: u32 = 1;

/// #698 g: the floor this build writes and understands. Fields were added
/// after version 2 without a format bump (the client-certificate paths,
/// row highlights), and a build that predates them rewrites such a project
/// with the fields gone. The floor gives readers something to warn on:
/// raise it when a build adds fields an older build would silently drop,
/// and a reader whose own floor is lower says so on load instead of
/// dropping them quietly. The header version still rejects what it cannot
/// parse; the floor only warns.
///
/// Floor 2: `project_id` (#642). An older build drops it on save, and the
/// project's Montoya id then changes when the file moves.
/// Floor 3: the scan configuration name on a saved scan task (#830). An
/// older build drops it on save, and the Dashboard card then says it was
/// not recorded.
/// Floor 4: Match and replace "Only apply to in-scope items" for the HTTP
/// rules (#939). An older build drops it on save, and the rules then apply
/// to out-of-scope traffic again.
/// Floor 5: the original request and response of a proxy history item that
/// rules or extensions changed (#942). An older build drops them on save,
/// and History then has no Original view for the item.
/// Floor 6: live tasks added with "New live task" (#1028). An older build
/// drops them on save, and the Dashboard loses them.
/// Floor 7: the Organizer item's Tool (#931). An older build drops it on
/// save, and the Organizer's Tool column then goes blank.
/// Floor 8: a Repeater tab's "Override SNI" name (#972). An older build
/// drops it on save, and the tab then sends the target host as SNI.
/// Floor 9: Decoder stages saved as exact bytes (#958). An older build drops
/// them on save, and a stage holding a lone non-UTF-8 byte comes back lossy.
/// Floor 10: a queued scan task's excluded URL prefixes (#1027). An older
/// build drops them on save, and the resumed scan then requests them.
/// Floor 11: "Drop all out-of-scope requests" (#831). An older build drops
/// it on save, and out-of-scope requests are then sent again.
/// Floor 12: a WebSocket Repeater tab's target and upgrade request
/// (#1131). An older build drops them on save, and the tab then comes back
/// as a blank HTTP tab.
/// Floor 13: Intruder tabs besides the one shown (#663). An older build
/// drops them on save, and their requests, payloads and results are lost.
/// Floor 14: crawl-only scan tasks (#1153). An older build reads them as
/// crawl-and-audit tasks and audits the site when the task resumes.
/// Floor 15: the API client's collections and environments. An older build
/// drops them on save.
/// Floor 16: the tool settings (Sequencer live capture, embedded browser,
/// Collaborator polling, new task auto-start, default Repeater tab group). An
/// older build drops them on save, and each goes back to its default.
/// Floor 17: the Burp file a project was imported from. An older build drops
/// it on save, and an export to Burp then appends the imported rows again.
/// Floor 18: what that file holds beside history rows, and the files exports
/// wrote. An older build drops them on save, and an export then repeats items
/// or leaves changes out.
pub const PROJECT_VERSION_FLOOR: u32 = 18;

fn is_zero_floor(value: &u32) -> bool {
    *value == 0
}

/// #698 g: the load warning for a project written by a newer build, or
/// `None` when there is nothing to say. Re-saving from this build drops
/// the fields the newer build added, so the warning says exactly that.
pub fn version_floor_warning(data: &ProjectData) -> Option<String> {
    (data.version_floor > PROJECT_VERSION_FLOOR).then(|| {
        format!(
            "This project was written by a newer WebProbe (project floor {}, this build reads up to {}); saving it from this build drops the newer fields.",
            data.version_floor, PROJECT_VERSION_FLOOR
        )
    })
}

/// Refuse maliciously large documents before mapping and deserializing them.
pub const MAX_PROJECT_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// One proxy history entry as stored in a project file. The messages are
/// shared handles ([`webprobe_support::body::Body`]), written as text (plus base64 when
/// not UTF-8) only while the file is being written, one entry at a time.
#[derive(Clone)]
pub struct ProjectHistory {
    pub id: u64,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    pub timestamp: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub path: String,
    pub status: String,
    pub request: webprobe_support::body::Body,
    pub response: Option<webprobe_support::body::Body>,
    pub note: Option<String>,
    /// Row highlight, "Edited", resolved IP and listener port: kept so a
    /// reopened project shows the same table (added after version 2; older
    /// files load with the defaults).
    pub highlight: Option<u8>,
    /// F-26 (#1317): stable item identity for the team-server design
    /// (decision D1). Optional so every existing file still loads
    /// (`#[serde(default)]`); never an ordering signal.
    pub item_uuid: Option<String>,
    pub edited: bool,
    pub ip: String,
    pub listener_port: u16,
    /// #942: the messages before match-and-replace, session rules or
    /// extensions changed them; None when that side was not changed.
    pub original_request: Option<webprobe_support::body::Body>,
    pub original_response: Option<webprobe_support::body::Body>,
    /// When the request was sent and how long the response took (Burp's
    /// `timingData()`); None for items saved before it was recorded.
    pub timing: Option<webprobe_support::hist::Timing>,
    /// The tool the item came from (#1666). Written only when it is not
    /// the proxy; a file without it loads as the proxy's.
    pub source: webprobe_support::hist::HistSource,
    /// What the history had worked out from the messages, so that a save does
    /// not read them again for its index. Not in the file, and `None` for an
    /// item that does not come from a history. Whoever changes more of the
    /// item than its id takes it away.
    pub derived: Option<std::sync::Arc<DerivedFields>>,
}

/// See [`ProjectHistory::derived`].
pub struct DerivedFields {
    pub params: bool,
    pub extension: String,
    pub title: String,
    pub cookies: String,
    pub mime: u16,
    pub content_type: String,
    /// The length of the response, which may still be in a project file.
    pub resp_len: usize,
    /// The row's [`webprobe_session::history::Row::mark`].
    pub mark: u64,
}

/// The file form of [`ProjectHistory`] (unchanged since version 2):
/// `request`/`response` text, and the exact bytes in `request_b64` /
/// `response_b64` when they are not valid UTF-8.
#[derive(Serialize)]
struct HistoryOut<'a> {
    id: u64,
    timestamp: u64,
    method: &'a str,
    host: &'a str,
    port: u16,
    https: bool,
    path: &'a str,
    status: &'a str,
    request: std::borrow::Cow<'a, str>,
    response: Option<std::borrow::Cow<'a, str>>,
    note: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    highlight: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    item_uuid: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    edited: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    ip: &'a str,
    #[serde(skip_serializing_if = "is_zero_port")]
    listener_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_request: Option<std::borrow::Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_request_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_response: Option<std::borrow::Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_response_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_sent_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_response_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_response_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
}

#[derive(Deserialize)]
struct HistoryIn {
    id: u64,
    timestamp: u64,
    method: String,
    host: String,
    port: u16,
    #[serde(default)]
    https: bool,
    path: String,
    status: String,
    request: String,
    response: Option<String>,
    note: Option<String>,
    #[serde(default)]
    highlight: Option<u8>,
    #[serde(default)]
    item_uuid: Option<String>,
    #[serde(default)]
    edited: bool,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    listener_port: u16,
    #[serde(default)]
    request_b64: Option<String>,
    #[serde(default)]
    response_b64: Option<String>,
    #[serde(default)]
    original_request: Option<String>,
    #[serde(default)]
    original_request_b64: Option<String>,
    #[serde(default)]
    original_response: Option<String>,
    #[serde(default)]
    original_response_b64: Option<String>,
    #[serde(default)]
    time_sent_ms: Option<u64>,
    #[serde(default)]
    start_response_ns: Option<u64>,
    #[serde(default)]
    end_response_ns: Option<u64>,
    #[serde(default)]
    source: Option<String>,
}

fn is_zero_port(p: &u16) -> bool {
    *p == 0
}

/// Text view and, when the bytes are not UTF-8, their base64.
fn message_out(bytes: &[u8]) -> (std::borrow::Cow<'_, str>, Option<String>) {
    match std::str::from_utf8(bytes) {
        Ok(t) => (std::borrow::Cow::Borrowed(t), None),
        Err(_) => (
            String::from_utf8_lossy(bytes),
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                bytes,
            )),
        ),
    }
}

/// [`message_out`] for a message that may be absent.
fn optional_out(
    m: &Option<webprobe_support::body::Body>,
) -> (Option<std::borrow::Cow<'_, str>>, Option<String>) {
    match m {
        Some(r) => {
            let (t, b) = message_out(r);
            (Some(t), b)
        }
        None => (None, None),
    }
}

impl Serialize for ProjectHistory {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // One that cannot be read is an error here, not an empty message in
        // the file that is written.
        let all = [
            Some(&self.request),
            self.response.as_ref(),
            self.original_request.as_ref(),
            self.original_response.as_ref(),
        ];
        for body in all.into_iter().flatten() {
            body.checked().map_err(serde::ser::Error::custom)?;
        }
        let (request, request_b64) = message_out(&self.request);
        let (response, response_b64) = match &self.response {
            Some(r) => {
                let (t, b) = message_out(r);
                (Some(t), b)
            }
            None => (None, None),
        };
        let (original_request, original_request_b64) = optional_out(&self.original_request);
        let (original_response, original_response_b64) = optional_out(&self.original_response);
        HistoryOut {
            id: self.id,
            timestamp: self.timestamp,
            method: &self.method,
            host: &self.host,
            port: self.port,
            https: self.https,
            path: &self.path,
            status: &self.status,
            request,
            response,
            note: self.note.as_deref(),
            highlight: self.highlight,
            item_uuid: self.item_uuid.as_deref(),
            edited: self.edited,
            ip: &self.ip,
            listener_port: self.listener_port,
            request_b64,
            response_b64,
            original_request,
            original_request_b64,
            original_response,
            original_response_b64,
            time_sent_ms: self.timing.map(|t| t.sent_ms),
            start_response_ns: self.timing.and_then(|t| t.start_nanos),
            end_response_ns: self.timing.and_then(|t| t.end_nanos),
            source: (!self.source.is_proxy()).then(|| self.source.key()),
        }
        .serialize(s)
    }
}

impl ProjectHistory {
    /// The item of a file, its messages put away by `keep`.
    fn of_file(h: HistoryIn, keep: impl Fn(Vec<u8>) -> webprobe_support::body::Body) -> Self {
        let message = |text: &str, b64: &Option<String>| keep(decode_message(text, b64.as_deref()));
        let optional = |text: &Option<String>, b64: &Option<String>| {
            text.as_deref().map(|text| message(text, b64))
        };
        ProjectHistory {
            request: message(&h.request, &h.request_b64),
            response: optional(&h.response, &h.response_b64),
            original_request: optional(&h.original_request, &h.original_request_b64),
            original_response: optional(&h.original_response, &h.original_response_b64),
            id: h.id,
            timestamp: h.timestamp,
            method: h.method,
            host: h.host,
            port: h.port,
            https: h.https,
            path: h.path,
            status: h.status,
            note: h.note,
            highlight: h.highlight,
            item_uuid: h.item_uuid,
            edited: h.edited,
            ip: h.ip,
            listener_port: h.listener_port,
            timing: h
                .time_sent_ms
                .map(|sent_ms| webprobe_support::hist::Timing {
                    sent_ms,
                    start_nanos: h.start_response_ns,
                    end_nanos: h.end_response_ns,
                    connection: 0,
                }),
            source: webprobe_support::hist::HistSource::from_saved(h.source.as_deref()),
            derived: None,
        }
    }
}

impl<'de> Deserialize<'de> for ProjectHistory {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Into the body store as each item is parsed (a no-op for small
        // bodies), so loading a large project does not hold every body.
        let keep = |bytes: Vec<u8>| webprobe_support::body::spill(&bytes.into());
        Ok(Self::of_file(HistoryIn::deserialize(d)?, keep))
    }
}

/// The history of a file that holds its items with their messages, read one
/// after another. Each becomes a row at once, which is what writes its messages
/// to the store: read into the store first, they were written twice (DL-13).
#[derive(Default)]
struct HistoryRead(webprobe_session::history::Prepared);

impl HistoryRead {
    fn push(&mut self, ItemRead(item): ItemRead) {
        self.0.push(item.to_entry());
    }

    fn items(self) -> HistoryItems {
        HistoryItems::of_session(self.0.shot())
    }
}

/// An item whose messages are in memory only, for [`HistoryRead`].
struct ItemRead(ProjectHistory);

impl<'de> Deserialize<'de> for ItemRead {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let item = ProjectHistory::of_file(HistoryIn::deserialize(d)?, Into::into);
        Ok(ItemRead(item))
    }
}

/// A message for a project file: its text, plus the exact bytes in base64
/// when they are not valid UTF-8 (images, compressed or binary bodies).
pub fn encode_message(bytes: &[u8]) -> (String, Option<String>) {
    match std::str::from_utf8(bytes) {
        Ok(t) => (t.to_string(), None),
        Err(_) => (
            String::from_utf8_lossy(bytes).into_owned(),
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                bytes,
            )),
        ),
    }
}

/// The bytes of a stored message: the exact base64 copy when present.
pub fn decode_message(text: &str, b64: Option<&str>) -> Vec<u8> {
    b64.and_then(|b| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b).ok())
        .unwrap_or_else(|| text.as_bytes().to_vec())
}

/// A client TLS certificate presented to the hosts `host` matches (an exact
/// name or `*.example.com`). The certificate is PEM text. The private key is
/// not saved unless the project opts in (`ProjectProxy::embed_client_keys`,
/// issue #571): by default only the paths of the files it was read from are
/// saved, and the key is read from `key_path` again when the project opens.
/// `key_pem` is also what older projects hold, and it is still read.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectClientCertificate {
    pub host: String,
    pub certificate_pem: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_pem: String,
    /// The certificate file (or `.p12`/`.pfx` archive) it came from.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_path: String,
    /// The private key file, when it was a separate one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    /// #690: the keychain reference holding the private key. The project
    /// never holds the secret: opening resolves the reference through the
    /// machine's key store.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_keychain: String,
}

/// What opening a project's client certificates produced.
#[derive(Default)]
pub struct ClientCertLoad {
    pub rules: Vec<crate::net::ClientCertRule>,
    /// Entries that held a cleartext private key although the project does
    /// not opt in to storing keys (a project from before #571).
    pub legacy_embedded: usize,
    /// Hosts whose rule has no usable private key: the key file is gone or
    /// moved, or the key was inside a PKCS#12 archive (its password is never
    /// saved). The user supplies the key again.
    pub key_missing: Vec<String>,
    /// #690: (host, keychain reference) pairs whose reference resolved to
    /// no secret: the store has no entry, or no store is installed (a
    /// headless run). The note names the reference, never a secret.
    pub keychain_missing: Vec<(String, String)>,
    /// #1025: (host, keychain reference) pairs whose stored key was found
    /// but does not make a working identity with the certificate (a key
    /// for another certificate, or damaged).
    pub keychain_invalid: Vec<(String, String)>,
}

// The test lives with the rule type (net), which also needs it; a call
// from net into this module would close a module cycle.
pub use crate::net::has_private_key;

/// The private key blocks of `pem` (what [`strip_private_keys`] removes),
/// each followed by a line break, so a combined certificate-and-key PEM can
/// be split into its certificate and its key (#1021). Blocks are found the
/// way [`strip_private_keys`] finds them.
pub fn private_key_blocks(pem: &str) -> String {
    private_key_blocks_impl(pem)
}

/// `pem` without its private key blocks; certificates and every other
/// block stay. A project saved without the opt-in holds this (issue #571),
/// so a certificate file that also carries the key does not leak it.
///
/// #698 k: stripping works on block markers in the raw text, independent
/// of line breaks. A pasted certificate can carry escaped "\n" or "\r\n"
/// sequences, sometimes mixed with real line breaks; reading by lines
/// fails open on those shapes. A block goes from its "-----BEGIN ...
/// PRIVATE KEY-----" marker through the matching "-----END ... PRIVATE
/// KEY-----", or to the end of the text when the END is missing (fail
/// closed).
pub fn strip_private_keys(pem: &str) -> String {
    strip_private_keys_impl(pem)
}

fn private_key_blocks_impl(pem: &str) -> String {
    let mut out = String::new();
    let mut rest = pem;
    while let Some((start, end)) = crate::net::private_key_begin_marker(rest) {
        let label = &rest[start + "-----BEGIN ".len()..end - 5];
        let end_marker = format!("-----END {label}-----");
        let stop = match rest[end..].find(&end_marker) {
            Some(rel) => end + rel + end_marker.len(),
            None => rest.len(),
        };
        out.push_str(&rest[start..stop]);
        out.push('\n');
        rest = &rest[stop..];
    }
    out
}

fn strip_private_keys_impl(pem: &str) -> String {
    let mut out = String::with_capacity(pem.len());
    let mut rest = pem;
    while let Some((start, end)) = crate::net::private_key_begin_marker(rest) {
        out.push_str(&rest[..start]);
        let label = &rest[start + "-----BEGIN ".len()..end - 5];
        let end_marker = format!("-----END {label}-----");
        rest = match rest[end..].find(&end_marker) {
            Some(rel) => &rest[end + rel + end_marker.len()..],
            // No END: everything from BEGIN on is key material.
            None => "",
        };
    }
    out.push_str(rest);
    out
}

/// Largest key or certificate file read when a project opens.
pub const SAVED_PEM_MAX: u64 = webprobe_support::tls::PEM_FILE_MAX;

/// The text of a key or certificate file a project names (#698 d, e). The
/// path comes from the project file, which may be someone else's, so:
/// only an absolute path (a relative one would mean a file under whatever
/// directory WebProbe was started in), only a regular file (a pipe or a
/// device could block the open for ever), and at most [`SAVED_PEM_MAX`]
/// bytes. Anything else reads as no file, and the rule has no key.
fn read_saved_pem(path: &str) -> Option<String> {
    webprobe_support::tls::read_pem_file(path, SAVED_PEM_MAX)
}

/// Turn a project's client certificates into rules. A saved key is used as
/// it is; otherwise the key file is read from `key_path`. A certificate PEM
/// that carries its own key counts as having one.
pub fn load_client_certificates(
    certs: &[ProjectClientCertificate],
    embed_keys: bool,
    key_store: &dyn crate::keystore::KeyStore,
) -> ClientCertLoad {
    let mut out = ClientCertLoad::default();
    for c in certs {
        let mut cert_pem = c.certificate_pem.clone();
        let mut key_pem = c.key_pem.clone();
        if (!key_pem.is_empty() || has_private_key(&cert_pem)) && !embed_keys {
            out.legacy_embedded += 1;
        }
        // #690: an entry that names a keychain reference resolves it first;
        // a certificate file that also holds the key is only a fallback
        // (#1021). Only a reference this entry's own host and certificate
        // would carry resolves (CTO review of #879, #1023): anything else
        // could point this host at another key, so it reads as missing.
        // (None: no reference; Some(true): the store had the key.)
        let mut keychain_found: Option<bool> = None;
        if key_pem.is_empty() && !has_private_key(&cert_pem) && !c.key_keychain.is_empty() {
            let own = crate::keystore::client_cert_key_reference_matches(
                &c.key_keychain,
                &c.host,
                &cert_pem,
            );
            let secret = own.then(|| key_store.get(&c.key_keychain)).flatten();
            keychain_found = Some(secret.is_some());
            key_pem = secret.unwrap_or_default();
        }
        // #698 b: material re-read from a path the project named is marked,
        // so a save never re-embeds it.
        let mut from_path = false;
        if key_pem.is_empty() && !c.key_path.is_empty() {
            key_pem = read_saved_pem(&c.key_path).unwrap_or_default();
            from_path = !key_pem.is_empty();
        } else if key_pem.is_empty() && !has_private_key(&cert_pem) && !c.cert_path.is_empty() {
            // The key was in the certificate file: that file is the source
            // again, and the rule is what it was before the save.
            if let Some(text) = read_saved_pem(&c.cert_path)
                && has_private_key(&text)
            {
                cert_pem = text;
                from_path = true;
            }
        }
        if webprobe_support::tls::client_identity(&cert_pem, &key_pem).is_err() {
            // Not a working identity: do not keep half a key. A key the
            // store returned that does not fit is not "missing" (#1025).
            key_pem.clear();
            let pair = (c.host.clone(), c.key_keychain.clone());
            match keychain_found {
                Some(true) => out.keychain_invalid.push(pair),
                Some(false) => out.keychain_missing.push(pair),
                None => out.key_missing.push(c.host.clone()),
            }
        }
        out.rules.push(crate::net::ClientCertRule {
            host_pattern: c.host.clone(),
            cert_pem,
            key_pem,
            cert_path: c.cert_path.clone(),
            key_path: c.key_path.clone(),
            key_from_project_path: from_path,
            key_keychain: c.key_keychain.clone(),
        });
    }
    out
}

/// True when a snapshot written to disk would hold client-certificate
/// private keys as cleartext: the opt-in is on and at least one entry
/// carries key material (#698 f), or a held back one does. The save warning reads this, not the
/// live opt-in toggle, so it always describes the file that was written.
pub fn snapshot_holds_client_keys(data: &ProjectData) -> bool {
    let in_force = data.proxy.embed_client_keys
        && data
            .proxy
            .client_certificates
            .iter()
            .any(|c| !c.key_pem.is_empty() || has_private_key(&c.certificate_pem));
    in_force || (data.held_back.as_ref()).is_some_and(|held| held.holds_client_keys())
}

/// The lines to tell the user after opening `data`, from the one read of
/// its key files (#698 i); empty when there is nothing to say.
pub fn notes_for_client_cert_load(load: &ClientCertLoad) -> Vec<String> {
    let mut notes = Vec::new();
    if load.legacy_embedded > 0 {
        notes.push(format!(
            "This project holds {} client certificate private key(s) as cleartext. They work now, but a save no longer writes keys into the project unless \"Store private keys in the project\" is on (Settings > Network). Anyone with the project file can read keys saved this way.",
            load.legacy_embedded
        ));
    }
    if !load.key_missing.is_empty() {
        notes.push(format!(
            "No private key for the client certificate of {}: add it again (Settings > Network).",
            // #886 item 8: project-controlled text, so no line breaks or
            // control characters reach the log and the toast.
            load.key_missing
                .iter()
                .map(|h| h.escape_debug().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for (host, reference) in &load.keychain_missing {
        let (host, reference) = (host.escape_debug(), reference.escape_debug());
        notes.push(format!(
            "No keychain entry {reference} for the client certificate of {host}: store the key again or add it from a file (Settings > Network)."
        ));
    }
    for (host, reference) in &load.keychain_invalid {
        let (host, reference) = (host.escape_debug(), reference.escape_debug());
        notes.push(format!(
            "The key in keychain entry {reference} does not match the client certificate of {host}: add the certificate and its key again (Settings > Network)."
        ));
    }
    notes
}

/// #886 item 6: the notes for the rules in effect. A config-file or
/// command-line rule that replaced a project entry leaves no note about that
/// entry's key: only a host that still has a rule without a key is named.
pub fn notes_for_effective_client_certs(
    load: &ClientCertLoad,
    effective: &[crate::net::ClientCertRule],
) -> Vec<String> {
    let still_keyless = |host: &str| {
        effective
            .iter()
            // Host patterns compare case-insensitively, and a key carried
            // in the certificate PEM counts (#1107 review).
            .any(|r| r.host_pattern.eq_ignore_ascii_case(host) && r.keyless())
    };
    notes_for_client_cert_load(&ClientCertLoad {
        rules: Vec::new(),
        legacy_embedded: load.legacy_embedded,
        key_missing: load
            .key_missing
            .iter()
            .filter(|h| still_keyless(h))
            .cloned()
            .collect(),
        keychain_missing: load
            .keychain_missing
            .iter()
            .filter(|(h, _)| still_keyless(h))
            .cloned()
            .collect(),
        keychain_invalid: load
            .keychain_invalid
            .iter()
            .filter(|(h, _)| still_keyless(h))
            .cloned()
            .collect(),
    })
}

/// The lines to tell the user after opening `data`; empty when there is
/// nothing to say. Reads the key files itself: callers that already applied
/// the project's settings have the one read and should use
/// [`notes_for_client_cert_load`] instead (#698 i).
pub fn client_certificate_notes(data: &ProjectData) -> Vec<String> {
    // No store here: a keychain reference resolves to nothing and its
    // note says so, which is the truth for a caller without the machine's
    // store. Callers with a `Shared` should use apply_engine_settings' one
    // read instead (#698 i).
    let empty = crate::keystore::InMemoryKeyStore::default();
    notes_for_client_cert_load(&load_client_certificates(
        &data.proxy.client_certificates,
        data.proxy.embed_client_keys,
        &empty,
    ))
}

/// The key never goes into a log or a failed assertion.
impl std::fmt::Debug for ProjectClientCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectClientCertificate")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// One match-and-replace rule.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectRule {
    pub enabled: bool,
    pub kind: String,
    pub match_text: String,
    pub replacement: String,
    pub comment: String,
    pub is_regex: bool,
    /// Which part of the message the rule edits ("Request body", "Request
    /// first line", ...). Empty in older files, which saved only the side:
    /// those rules come back as header rules, as they always did.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// #1191: a Script-mode rule's Java source (Settings mode: absent). A
    /// project file never makes it run: it runs only once the user has
    /// trusted this source on this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

/// #940: the disabled preset rules a new project starts with. Burp ships the
/// same set (observed in Burp Suite Professional 2026.7.3 on 2026-12-09: the
/// header names, patterns and user-agent strings, in Burp's order); the
/// labels are WebProbe's own. A project file keeps the rules it saved, so an
/// older project does not gain these.
pub fn preset_match_rules() -> (Vec<ProjectRule>, Vec<ProjectRule>) {
    use webprobe_analysis::rules::{MrRule, MrScope};
    let rule = |scope, is_regex, match_: &str, replacement: &str, comment: &str| MrRule {
        enabled: false,
        match_: match_.into(),
        replacement: replacement.into(),
        is_regex,
        comment: comment.into(),
        scope,
        script: None,
    };
    let req = MrScope::RequestHeader;
    let resp = MrScope::ResponseHeader;
    let ua = r"^User-Agent.*$";
    let request = [
        rule(
            req,
            true,
            ua,
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0",
            "Send a Microsoft Edge (Windows) User-Agent",
        ),
        rule(
            req,
            true,
            ua,
            "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
            "Send an iPhone Safari User-Agent",
        ),
        rule(
            req,
            true,
            ua,
            "User-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36",
            "Send an Android Chrome User-Agent",
        ),
        rule(
            req,
            true,
            r"^If-Modified-Since.*$",
            "",
            "Remove If-Modified-Since (always fetch a fresh response)",
        ),
        rule(
            req,
            true,
            r"^If-None-Match.*$",
            "",
            "Remove If-None-Match (always fetch a fresh response)",
        ),
        rule(req, true, r"^Referer.*$", "", "Remove the Referer header"),
        rule(
            req,
            true,
            r"^Accept-Encoding.*$",
            "",
            "Remove Accept-Encoding (ask for uncompressed responses)",
        ),
        rule(
            req,
            true,
            r"^Host: foo.example.org$",
            "Host: bar.example.org",
            "Example: send another Host header",
        ),
        rule(
            req,
            false,
            "",
            "Origin: foo.example.org",
            "Add an Origin header (CORS testing)",
        ),
    ];
    let response = [
        rule(
            resp,
            true,
            r"^Set-Cookie.*$",
            "",
            "Remove Set-Cookie from responses",
        ),
        rule(
            resp,
            true,
            r"^Strict\-Transport\-Security.*$",
            "",
            "Remove Strict-Transport-Security from responses",
        ),
        rule(
            resp,
            false,
            "",
            "X-XSS-Protection: 0",
            "Add X-XSS-Protection: 0 to responses",
        ),
    ];
    (
        request
            .iter()
            .map(|r| ProjectRule::from_rule("request", r))
            .collect(),
        response
            .iter()
            .map(|r| ProjectRule::from_rule("response", r))
            .collect(),
    )
}

impl ProjectRule {
    pub fn from_rule(kind: &str, rule: &webprobe_analysis::rules::MrRule) -> Self {
        ProjectRule {
            enabled: rule.enabled,
            kind: kind.into(),
            match_text: rule.match_.clone(),
            replacement: rule.replacement.clone(),
            comment: rule.comment.clone(),
            is_regex: rule.is_regex,
            scope: rule.scope.label().into(),
            script: rule.script.clone(),
        }
    }

    /// The live rule. A scope of the other side (a hand-edited file) would
    /// never apply in this list, so it falls back to the side's default.
    pub fn to_rule(&self) -> webprobe_analysis::rules::MrRule {
        let request_side = self.kind != "response";
        let scope = webprobe_analysis::rules::MrScope::for_side(request_side)
            .into_iter()
            .find(|s| s.label() == self.scope)
            .unwrap_or(webprobe_analysis::rules::MrScope::default_for(request_side));
        webprobe_analysis::rules::MrRule {
            enabled: self.enabled,
            match_: self.match_text.clone(),
            replacement: self.replacement.clone(),
            comment: self.comment.clone(),
            is_regex: self.is_regex,
            scope,
            script: self.script.clone(),
        }
    }
}

/// One target-scope entry.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectScope {
    pub enabled: bool,
    pub include: bool,
    pub pattern: String,
    pub is_regex: bool,
}

/// One advanced target-scope entry ("Use advanced scope control"). The
/// protocol is "any", "http" or "https", as in Burp's options file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectAdvancedScope {
    pub enabled: bool,
    pub include: bool,
    pub protocol: String,
    pub host: String,
    pub port: String,
    pub file: String,
}

impl ProjectAdvancedScope {
    pub fn from_rule(rule: &crate::net::AdvancedScopeRule) -> Self {
        Self {
            enabled: rule.enabled,
            include: rule.include,
            protocol: rule.protocol.key().into(),
            host: rule.host.clone(),
            port: rule.port.clone(),
            file: rule.file.clone(),
        }
    }

    pub fn to_rule(&self) -> crate::net::AdvancedScopeRule {
        // A protocol that is none of the three (a hand-edited file) must
        // not read as "any", and the rule must not vanish: a dropped
        // include would leave an include-less scope matching everything,
        // and a dropped exclude would stop excluding. It stays enabled
        // with a protocol that matches no include and every exclude.
        let protocol = crate::net::ScopeProtocol::from_key(&self.protocol)
            .unwrap_or(crate::net::ScopeProtocol::Unknown);
        crate::net::AdvancedScopeRule {
            enabled: self.enabled,
            include: self.include,
            protocol,
            host: self.host.clone(),
            port: self.port.clone(),
            file: self.file.clone(),
        }
    }
}

/// One session-handling rule.
/// Target > Scope > "Out-of-scope request handling" (#831), in Burp's
/// `connections.out_of_scope_requests` terms. Absent: off.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectOutOfScope {
    pub drop_all_out_of_scope: bool,
    /// "suite" or "custom".
    pub scope_option: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<ProjectScope>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub advanced_mode: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advanced: Vec<ProjectAdvancedScope>,
}

impl ProjectOutOfScope {
    /// The saved form, or None for the default (off, suite scope, no
    /// custom rules), which older files leave out.
    pub fn from_setting(s: &crate::net::OutOfScopeRequests) -> Option<Self> {
        let custom = &s.custom;
        let empty = !s.drop_all
            && s.scope == crate::net::OutOfScopeScope::Suite
            && custom.is_empty()
            && custom.advanced_rules().is_empty()
            && !custom.advanced_mode();
        (!empty).then(|| ProjectOutOfScope {
            drop_all_out_of_scope: s.drop_all,
            scope_option: s.scope.key().to_string(),
            scope: custom
                .iter()
                .map(|r| ProjectScope {
                    enabled: r.enabled,
                    include: r.include,
                    pattern: r.pattern.clone(),
                    is_regex: r.is_regex,
                })
                .collect(),
            advanced_mode: custom.advanced_mode(),
            advanced: custom
                .advanced_rules()
                .iter()
                .map(ProjectAdvancedScope::from_rule)
                .collect(),
        })
    }

    /// The setting this saved form puts in force. An unknown scope option
    /// reads as the suite scope, so a drop rule that is on stays on.
    pub fn to_setting(&self) -> crate::net::OutOfScopeRequests {
        crate::net::OutOfScopeRequests {
            drop_all: self.drop_all_out_of_scope,
            scope: crate::net::OutOfScopeScope::from_key(&self.scope_option).unwrap_or_default(),
            custom: crate::net::ScopeRules::with_advanced(
                self.scope
                    .iter()
                    .map(|s| crate::net::ScopeRule {
                        enabled: s.enabled,
                        include: s.include,
                        pattern: s.pattern.clone(),
                        is_regex: s.is_regex,
                    })
                    .collect(),
                self.advanced
                    .iter()
                    .map(ProjectAdvancedScope::to_rule)
                    .collect(),
                self.advanced_mode,
            ),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectSessionRule {
    pub enabled: bool,
    pub name: String,
    pub action: String,
    pub match_text: String,
    pub value: String,
    /// Tool scope. Rules saved before scopes existed ran on proxy traffic
    /// only, so that is what a missing list means.
    #[serde(default = "proxy_only")]
    pub tools: Vec<String>,
    #[serde(default)]
    pub check: String,
    #[serde(default = "yes")]
    pub check_invalid_on_match: bool,
    /// Rules saved before this was kept looked in the headers and the body.
    #[serde(default)]
    pub check_how: crate::net::SessionCheck,
    #[serde(default = "yes")]
    pub tolerate_url_mismatch: bool,
    /// The URL scope in Burp's keys (`session_rules::url_scope_json`);
    /// none for all URLs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_scope: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_params: Vec<String>,
    #[serde(default)]
    pub cookies: crate::net::NameFilter,
    /// Rules saved before this was kept left the parameters alone.
    #[serde(default = "crate::net::NameFilter::none")]
    pub params: crate::net::NameFilter,
    /// #2025: the scheme of a "sign request" rule with its settings, kept
    /// as the API client's auths are. A project from before has none, and
    /// a build from before leaves the rule without effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign: Option<crate::signing::Signing>,
    /// #2098: the method of an "apply authentication" rule with its
    /// settings, kept as `sign` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::authn::Authentication>,
}

impl ProjectSessionRule {
    pub fn of(rule: &crate::net::SessionRule) -> Self {
        let own = !matches!(rule.urls, crate::net::UrlScope::All);
        Self {
            enabled: rule.enabled,
            name: rule.name.clone(),
            action: rule.action.clone(),
            match_text: rule.host_match.clone(),
            value: rule.value.clone(),
            tools: rule.tools.clone(),
            check: rule.check.clone(),
            check_invalid_on_match: rule.check_invalid_on_match,
            check_how: rule.check_how.clone(),
            tolerate_url_mismatch: rule.tolerate_url_mismatch,
            // A scope Burp's keys cannot hold is written as one that cannot
            // be read, which selects nothing.
            url_scope: own.then(|| {
                crate::burp_config::session_rules::url_scope_json(&rule.urls).unwrap_or_default()
            }),
            named_params: rule.named_params.clone(),
            cookies: rule.cookies.clone(),
            params: rule.params.clone(),
            sign: rule.sign.clone(),
            auth: rule.auth.clone(),
        }
    }

    pub fn to_rule(&self) -> crate::net::SessionRule {
        crate::net::SessionRule {
            enabled: self.enabled,
            name: self.name.clone(),
            action: self.action.clone(),
            host_match: self.match_text.clone(),
            value: self.value.clone(),
            tools: self.tools.clone(),
            check: self.check.clone(),
            check_invalid_on_match: self.check_invalid_on_match,
            check_how: self.check_how.clone(),
            tolerate_url_mismatch: self.tolerate_url_mismatch,
            urls: (self.url_scope.as_ref())
                .map(crate::burp_config::session_rules::url_scope_from)
                .unwrap_or_default(),
            named_params: self.named_params.clone(),
            cookies: self.cookies.clone(),
            params: self.params.clone(),
            sign: self.sign.clone(),
            auth: self.auth.clone(),
        }
    }
}

fn proxy_only() -> Vec<String> {
    vec!["Proxy".to_string()]
}

/// One reusable macro request.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectMacro {
    pub name: String,
    pub request: String,
}

/// One entry of a Repeater tab's history (the < > buttons): the request as
/// it was sent, its response and the status line (issue #508; Burp keeps
/// this across a restart).
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectRepeaterHistory {
    pub request: String,
    pub response: Option<String>,
    /// The exact response bytes (base64) when they are not UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    pub status: String,
    /// The exact request body bytes (base64) when `request` holds only a
    /// lossy text view of a captured binary body. Restored on load, so
    /// navigating the tab's history and sending replays the captured bytes.
    /// Absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_b64: Option<String>,
}

/// One Repeater tab.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectRepeater {
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub https: bool,
    pub request: String,
    pub response: Option<String>,
    pub result_line: String,
    /// The exact response bytes (base64) when they are not UTF-8, so a
    /// binary Repeater response survives a save; `response` is then a lossy
    /// text view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    /// The exact request body bytes (base64) when `request` holds only a
    /// lossy text view of a captured binary body (AR-09). Restored on load,
    /// so the tab still sends the captured bytes after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_b64: Option<String>,
    /// The tab's sent history, oldest first. Absent in older files, whose
    /// tabs come back without history.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ProjectRepeaterHistory>,
    /// The tab's "Override SNI" server name (#972). Absent in older files
    /// and for tabs without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// A WebSocket Repeater tab's target and upgrade request (#1131); it
    /// comes back as a disconnected WebSocket tab. Absent for HTTP tabs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<ProjectWsTab>,
    /// Names of conversion tags that came into the tab with somebody else's
    /// text and are not expanded. Absent when there are none and in older
    /// files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_tags: Vec<String>,
    /// A connected agent made the tab (#2105): the name the user gave its
    /// connection, which can be empty. Absent for the user's own tabs and in
    /// older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made_by: Option<String>,
    /// The tab's own settings. Absent for a tab that follows Repeater's and
    /// in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<ProjectRepeaterOptions>,
}

/// What a WebSocket Repeater tab needs to open its connection again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectWsTab {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub handshake: String,
}

/// The saved body bytes when they are the lossy source of `request`'s
/// body text and still match it; `None` when there is none, or when the
/// bytes no longer match the text (the file was edited by hand).
fn saved_request_body(request: &str, body_b64: Option<&str>) -> Option<Vec<u8>> {
    let body = webprobe_support::util::b64_decode(body_b64?).ok()?;
    let head_end = request.find("\r\n\r\n")?;
    (String::from_utf8_lossy(&body) == request[head_end + 4..]).then_some(body)
}

/// Register a saved request's binary body so a later send finds the
/// captured bytes. Nothing happens when there is none, or when the bytes
/// no longer match the text (the file was edited by hand).
fn remember_saved_request_body(request: &str, body_b64: Option<&str>) {
    let Some(body) = saved_request_body(request, body_b64) else {
        return;
    };
    let Some(head_end) = request.find("\r\n\r\n") else {
        return;
    };
    let raw = [&request.as_bytes()[..head_end + 4], body.as_slice()].concat();
    webprobe_support::util::remember_binary_body(&raw);
}

impl ProjectDecoder {
    /// Text for the file, and the exact bytes (base64) when the text cannot
    /// hold them (#958).
    pub fn encode(bytes: &[u8]) -> (String, Option<String>) {
        match std::str::from_utf8(bytes) {
            Ok(text) => (text.to_string(), None),
            Err(_) => (
                String::from_utf8_lossy(bytes).into_owned(),
                Some(webprobe_support::util::b64_encode(bytes)),
            ),
        }
    }

    /// The bytes saved as `text` and `b64` (#958): the exact bytes when
    /// they were saved, else the text (older files).
    pub fn decode(text: &str, b64: Option<&str>) -> Vec<u8> {
        b64.and_then(|b| webprobe_support::util::b64_decode(b).ok())
            .unwrap_or_else(|| text.as_bytes().to_vec())
    }
}

impl ProjectRepeater {
    /// `request_body_b64` for a tab's editor text: the captured body bytes
    /// when the text is their lossy view, else `None`.
    pub fn encode_request_body(request: &str) -> Option<String> {
        webprobe_support::util::binary_body_of(request.as_bytes())
            .map(|b| webprobe_support::util::b64_encode(&b))
    }

    /// Make a loaded tab send its captured binary body again: the saved
    /// bytes are registered for the tab's text. Nothing happens when the
    /// tab has none, or when the bytes no longer match the text (the file
    /// was edited by hand).
    pub fn restore_request_body(&self) {
        remember_saved_request_body(&self.request, self.request_body_b64.as_deref());
    }

    /// `response` and `response_b64` for raw response bytes.
    pub fn encode_response(bytes: Option<&[u8]>) -> (Option<String>, Option<String>) {
        match bytes.map(encode_message) {
            Some((text, b64)) => (Some(text), b64),
            None => (None, None),
        }
    }

    /// The saved response bytes, exact when base64 was stored.
    pub fn response_bytes(&self) -> Option<Vec<u8>> {
        self.response
            .as_deref()
            .map(|r| decode_message(r, self.response_b64.as_deref()))
    }

    /// The bytes the tab sends: its text, with the exact body when that was
    /// stored and still matches.
    pub fn request_bytes(&self) -> Vec<u8> {
        let text = self.request.as_bytes();
        let body = saved_request_body(&self.request, self.request_body_b64.as_deref());
        match (body, self.request.find("\r\n\r\n")) {
            (Some(body), Some(end)) => [&text[..end + 4], &body[..]].concat(),
            _ => text.to_vec(),
        }
    }
}

impl ProjectRepeaterHistory {
    /// The saved response bytes, exact when base64 was stored.
    pub fn response_bytes(&self) -> Option<Vec<u8>> {
        self.response
            .as_deref()
            .map(|r| decode_message(r, self.response_b64.as_deref()))
    }

    /// The entry's own saved body bytes, exact when base64 was stored and
    /// the bytes still match `request`'s body text. Two entries can read
    /// the same lossy text and hold different bodies, so a restore keeps
    /// them on the entry instead of a text lookup.
    pub fn request_body(&self) -> Option<Vec<u8>> {
        saved_request_body(&self.request, self.request_body_b64.as_deref())
    }

    /// Make navigating to this entry send its captured binary body again.
    pub fn restore_request_body(&self) {
        remember_saved_request_body(&self.request, self.request_body_b64.as_deref());
    }
}

/// One Repeater tab group (R-12): its tabs by position in the project's
/// repeater list.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectRepeaterGroup {
    pub name: String,
    #[serde(default)]
    pub colour: u8,
    pub tabs: Vec<usize>,
}

/// One scanner issue.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectIssue {
    pub id: u64,
    pub severity: String,
    pub name: String,
    pub host: String,
    pub path: String,
    pub detail: String,
    /// Burp "False positive" classification (Ze1r line 12); defaults false for
    /// legacy project files.
    #[serde(default)]
    pub false_positive: bool,
    /// Burp confidence (Certain | Firm | Tentative); legacy files load as Firm.
    #[serde(default = "default_confidence")]
    pub confidence: String,
    /// When the issue was reported (unix seconds); 0 in older files.
    #[serde(default)]
    pub timestamp: u64,
    /// Burp's numeric issue type; 0 for WebProbe's own issues and older files.
    #[serde(default)]
    pub type_id: u64,
    /// The exchanges that confirmed the issue; absent in older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ProjectEvidence>,
    /// Burp's pervasive issue identifier (part of the merge key); absent in
    /// older files.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ident: String,
    /// The insertion point an active check found it at (#1411); absent in
    /// older files and for issues without one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub insertion_point: String,
}

/// One confirming request/response pair of an issue, base64 so binary
/// messages survive exactly.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct ProjectEvidence {
    pub request_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    /// Highlight ranges, byte offsets into the decoded messages (#1334).
    /// Additive and optional: a file written before them loads with none,
    /// and evidence without highlights does not write the keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_marks: Vec<(usize, usize)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_marks: Vec<(usize, usize)>,
}

impl ProjectEvidence {
    pub fn encode(request: &[u8], response: Option<&[u8]>) -> Self {
        let b64 = |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b);
        ProjectEvidence {
            request_b64: b64(request),
            response_b64: response.map(b64),
            request_marks: Vec::new(),
            response_marks: Vec::new(),
        }
    }

    /// The request and response bytes; `None` when the stored text is not base64.
    pub fn decode(&self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        let de =
            |t: &str| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, t).ok();
        let request = de(&self.request_b64)?;
        let response = match &self.response_b64 {
            Some(t) => Some(de(t)?),
            None => None,
        };
        Some((request, response))
    }
}

fn default_confidence() -> String {
    "Firm".into()
}

/// One Audit log row (#1336 item 3), as the Dashboard's table shows it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct ProjectAuditLogEntry {
    pub n: u64,
    pub timestamp: u64,
    /// The scan task's id; absent for the live audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<u64>,
    pub action: String,
    pub issue: String,
    pub host: String,
    pub path: String,
    pub severity: String,
    pub confidence: String,
    /// The row's "Comment" (#1336 item 4); absent when there is none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// The issue the row is about (#1336 item 2); absent in older files.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub issue_id: u64,
    /// The row's "Insertion point" (#1411); absent when there is none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub insertion_point: String,
}

impl ProjectAuditLogEntry {
    pub fn from_entry(e: &crate::scan::AuditLogEntry) -> Self {
        ProjectAuditLogEntry {
            n: e.n,
            timestamp: e.ts,
            task: e.task,
            action: e.action.label().into(),
            issue: e.issue.clone(),
            host: e.host.clone(),
            path: e.path.clone(),
            severity: e.sev.clone(),
            confidence: e.confidence.clone(),
            comment: e.comment.clone(),
            issue_id: e.issue_id,
            insertion_point: e.insertion_point.clone(),
        }
    }

    /// The row, or None for an action this build does not know.
    pub fn to_entry(&self) -> Option<crate::scan::AuditLogEntry> {
        Some(crate::scan::AuditLogEntry {
            n: self.n,
            ts: self.timestamp,
            task: self.task,
            action: crate::scan::AuditLogAction::from_label(&self.action)?,
            issue: self.issue.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            sev: self.severity.clone(),
            confidence: self.confidence.clone(),
            comment: self.comment.clone(),
            issue_id: self.issue_id,
            insertion_point: self.insertion_point.clone(),
        })
    }

    /// The whole log as a project saves it.
    pub fn capture(shared: &crate::net::Shared) -> Vec<Self> {
        crate::scan::audit_log_rows(shared)
            .iter()
            .map(Self::from_entry)
            .collect()
    }

    /// Put a saved log back (rows of unknown actions are skipped).
    pub fn restore(shared: &crate::net::Shared, rows: &[Self]) {
        crate::scan::audit_log_restore(shared, rows.iter().filter_map(Self::to_entry).collect());
    }
}

/// One captured WebSocket record.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectWebsocket {
    pub id: u64,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    pub timestamp: u64,
    pub host: String,
    pub direction: String,
    pub opcode: String,
    /// The payload as text when it is valid UTF-8 (older projects: always).
    pub payload: String,
    /// The exact bytes, base64, when they are not valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_base64: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub socket: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// The TLS flag and port of one saved WebSocket connection (#650 item 6), so
/// a reopened project's rows still say where their connection went (the
/// upgrade request itself is the connection's saved handshake row).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectWsService {
    pub socket: u64,
    pub tls: bool,
    pub port: u16,
    /// The port of the proxy listener it came in on; 0 when not known, as in
    /// older projects.
    #[serde(default, skip_serializing_if = "is_zero_port")]
    pub listener: u16,
}

/// Put the listeners of saved connections back, by the ids `renamed` gives
/// them ([`crate::net::WsState::replace_history_with`]).
pub fn restore_ws_listeners(
    shared: &crate::net::Shared,
    renamed: &std::collections::HashMap<u64, u64>,
    services: &[ProjectWsService],
) {
    for service in services.iter().filter(|s| s.listener != 0) {
        if let Some(socket) = renamed.get(&service.socket) {
            shared.ws.came_in(*socket, service.listener);
        }
    }
}

/// The notes and the highlight of one saved WebSocket message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectWsAnnotation {
    /// The message's id.
    pub id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// The place of the colour in the Highlight menu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<u8>,
}

impl ProjectWsAnnotation {
    pub fn capture(shared: &crate::net::Shared) -> Vec<Self> {
        let all = shared.ws.annotations.lock();
        let mut saved: Vec<Self> = (all.iter())
            .filter(|(_, a)| !a.notes.is_empty() || a.highlight.is_some())
            .map(|(id, a)| ProjectWsAnnotation {
                id: *id,
                notes: a.notes.clone(),
                highlight: a.highlight,
            })
            .collect();
        saved.sort_unstable_by_key(|a| a.id);
        saved
    }

    /// Once the messages of the project are in the history.
    pub fn restore(shared: &crate::net::Shared, saved: &[Self]) {
        for one in saved {
            shared.ws.annotate(one.id, |a| {
                a.notes.clone_from(&one.notes);
                a.highlight = one.highlight.filter(|c| *c < 9);
            });
        }
    }
}

/// `(socket, tls, port)` for [`crate::net::WsState::replace_history_with`].
pub fn ws_service_tuples(services: &[ProjectWsService]) -> Vec<(u64, bool, u16)> {
    services.iter().map(|s| (s.socket, s.tls, s.port)).collect()
}

/// The services of the connections `rows` belong to, of the `known` ones
/// ([`crate::net::WsState::known_services`]), with their `listeners`
/// ([`crate::net::WsState::known_listeners`]).
pub fn ws_services_of(
    known: &std::collections::HashMap<u64, (bool, u16)>,
    listeners: &std::collections::BTreeMap<u64, u16>,
    rows: &[ProjectWebsocket],
) -> Vec<ProjectWsService> {
    let mut sockets: Vec<u64> = rows.iter().map(|r| r.socket).filter(|&s| s != 0).collect();
    sockets.sort_unstable();
    sockets.dedup();
    sockets
        .into_iter()
        .filter_map(|socket| {
            known.get(&socket).map(|&(tls, port)| ProjectWsService {
                socket,
                tls,
                port,
                listener: listeners.get(&socket).copied().unwrap_or_default(),
            })
        })
        .collect()
}

impl ProjectWebsocket {
    pub fn from_entry(w: &webprobe_session::ws_history::WsEntry) -> Self {
        let (payload, payload_base64) = match std::str::from_utf8(&w.payload) {
            Ok(t) => (t.to_string(), None),
            Err(_) => (
                String::new(),
                Some(webprobe_support::util::b64_encode(&w.payload)),
            ),
        };
        ProjectWebsocket {
            id: w.id,
            timestamp: w.ts,
            host: w.host.clone(),
            direction: w.direction.clone(),
            opcode: w.opcode.clone(),
            payload,
            payload_base64,
            socket: w.socket,
        }
    }

    pub fn to_entry(&self) -> webprobe_session::ws_history::WsEntry {
        let bytes = self
            .payload_base64
            .as_deref()
            .and_then(|b| webprobe_support::util::b64_decode(b).ok())
            .unwrap_or_else(|| self.payload.clone().into_bytes());
        webprobe_session::ws_history::WsEntry {
            id: self.id,
            ts: self.timestamp,
            host: self.host.clone(),
            direction: self.direction.clone(),
            opcode: self.opcode.clone(),
            payload: bytes.into(),
            socket: self.socket,
        }
    }
}

/// One Logger entry (Burp keeps these separate from proxy history).
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectLoggerEntry {
    pub id: u64,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    pub timestamp: u64,
    /// Tool that produced the entry (`proxy`, `repeater`, `intruder`, ...).
    pub tool: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub https: bool,
    pub path: String,
    pub status: String,
    pub request: String,
    pub response: Option<String>,
    pub note: Option<String>,
    /// Row highlight, an index into Burp's nine highlight colours.
    #[serde(default)]
    pub highlight: Option<u8>,
    #[serde(default)]
    pub req_len: usize,
    #[serde(default)]
    pub resp_len: usize,
    #[serde(default)]
    pub mime: String,
    /// Lowercase tool the row came from (`proxy`, `repeater`, ...). Empty
    /// in older files: the restored rows take it from `tool` (issue #508).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// The proxy history item a proxy row mirrors; its messages are read
    /// from there when the row is selected. Absent for tool rows and in
    /// older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hist_id: Option<u64>,
    /// F-26 (#1317): the row's stable identity. A row mirrored from
    /// history carries the history item's uuid (one exchange, one
    /// identity, design D1); older files load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_uuid: Option<String>,
    /// The scan task whose Scanner sent the row (0 or absent: none).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub task: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_count: Option<u32>,
    /// When the request went out (Unix milliseconds), and the nanoseconds
    /// until the response started and ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<(u64, Option<u64>, Option<u64>)>,
}

/// One Organizer item: a request the user pinned for later.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectOrganizerItem {
    pub id: u64,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    pub timestamp: u64,
    pub title: String,
    pub host: String,
    pub path: String,
    pub request: String,
    pub response: Option<String>,
    /// The exact bytes of a message that is not UTF-8 text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    pub comment: String,
    /// Owning collection id; 0 (default) is the Inbox.
    #[serde(default)]
    pub collection: u64,
    /// NEW, IN_PROGRESS, POSTPONED, DONE or IGNORED; empty reads as NEW.
    #[serde(default)]
    pub status: String,
    /// Row highlight, an index into Burp's nine highlight colours.
    #[serde(default)]
    pub highlight: Option<u8>,
    /// Service captured with the item (issue #584); absent in older files,
    /// where the empty/80/false defaults mean "unknown, parse the Host
    /// header".
    #[serde(default)]
    pub service_host: String,
    #[serde(default)]
    pub service_port: u16,
    #[serde(default)]
    pub service_https: bool,
    /// The tool the item was sent from (#931); absent in older files.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
}

impl ProjectOrganizerItem {
    pub fn request_bytes(&self) -> Vec<u8> {
        decode_message(&self.request, self.request_b64.as_deref())
    }

    /// None when the item has no response.
    pub fn response_bytes(&self) -> Option<Vec<u8>> {
        let text = self.response.as_deref()?;
        Some(decode_message(text, self.response_b64.as_deref())).filter(|r| !r.is_empty())
    }
}

/// A named Organizer collection.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectOrganizerCollection {
    pub id: u64,
    pub name: String,
    /// About-tab description; absent in older projects.
    #[serde(default)]
    pub description: String,
}

/// One Intruder result row, exactly as the results window shows it, so a
/// reopened project brings the finished attack's rows back (issue #508).
/// Files from before results were saved never hold any, so there is no
/// legacy shape to keep.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectIntruderResult {
    /// 1-based request number in matrix order (column "Request").
    pub number: usize,
    /// The payload in each position; `None` = the position kept its text.
    pub payloads: Vec<Option<String>>,
    pub status: String,
    pub length: usize,
    /// Round-trip time in milliseconds.
    pub ms: u64,
    /// No response from the single send attempt; the origin may have
    /// processed it.
    pub error: bool,
    pub attempts: u32,
    /// The request bytes, base64 (a body can be binary).
    pub request_b64: String,
    /// The response bytes, base64; absent when none came back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_b64: Option<String>,
    /// Grep - Match verdict per item.
    pub matches: Vec<bool>,
    /// Grep - Extract capture per item.
    pub extracts: Vec<Option<String>>,
    /// Payload-reflection verdict per position.
    pub reflected: Vec<bool>,
    /// How often each expression and each payload was found. Absent in older
    /// files, which only say whether it was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_counts: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reflected_counts: Vec<u32>,
    /// Milliseconds until the response began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<u64>,
    /// Why there is no response.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// The redirections that were followed, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<ProjectIntruderRedirect>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<u8>,
}

/// A redirection an attack followed: the response that asked for it, and the
/// request made of it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProjectIntruderRedirect {
    pub response_b64: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub https: bool,
    pub request_b64: String,
}

/// Intruder configuration and results as persisted with the project.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectIntruder {
    /// Attack type label (`sniper`, `battering_ram`, `pitchfork`,
    /// `cluster_bomb`).
    pub attack: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub https: bool,
    /// The request template, including its `§` position markers.
    pub base_request: String,
    /// Raw payload text per position, one payload per line.
    #[serde(default)]
    pub payload_sets: Vec<String>,
    #[serde(default)]
    pub results: Vec<ProjectIntruderResult>,
    /// Each payload set's type and its options (numbers, brute forcer, ...).
    /// Empty in older files: the sets are then simple lists, as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<webprobe_intruder::intruder::PayloadSource>,
    /// Resource pool, retries, the Grep settings and payload encoding.
    /// None in older files: the attack settings keep their defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<crate::intruder_run::AttackSettings>,
    /// The finished or running attack's own settings (`RunState::settings`),
    /// captured when the attack ran. Distinct from `settings`, which is the
    /// editor: restored rows are labeled from this copy, so editing grep
    /// items after the attack does not relabel them. None in older files,
    /// which then label restored rows from the editor settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_settings: Option<crate::intruder_run::AttackSettings>,
    /// Extension payload processors applied, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_processors: Vec<String>,
    /// Each payload set's Payload processing rules, in order (#891).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processing_rules: Vec<Vec<webprobe_intruder::intruder::ProcessingRule>>,
    /// "Update Host header to match target". None in older files (on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_host: Option<bool>,
    /// #663: the tab's title; empty in older files (one tab, "1").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tab_name: String,
    /// #663: the tab's target. Empty for the active tab of older files,
    /// whose target is `ProjectEditors::intruder_target`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// Names of conversion tags that came into the tab with somebody else's
    /// text and are not expanded, as in a Repeater tab.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub text_tags: crate::conversion_tags::traffic::Names,
}

impl Default for ProjectIntruder {
    fn default() -> Self {
        Self {
            attack: "sniper".into(),
            host: String::new(),
            port: 443,
            https: false,
            base_request: String::new(),
            payload_sets: Vec::new(),
            results: Vec::new(),
            sources: Vec::new(),
            settings: None,
            run_settings: None,
            extension_processors: Vec::new(),
            processing_rules: Vec::new(),
            update_host: None,
            tab_name: String::new(),
            target: String::new(),
            text_tags: Default::default(),
        }
    }
}

/// #1253: an Intruder attack kept in the attack history and saved to the
/// project file (Burp's "Save to project file"): its number and window
/// title, and the attack as a tab saves its last one (the request
/// template, target, attack type, captured settings and the rows).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectIntruderAttack {
    pub number: usize,
    pub title: String,
    pub attack: ProjectIntruder,
}

/// #1253: Settings > Tools > Intruder > "Behavior when closing result
/// windows", in Burp's codes. `running`: 1 continue in the background,
/// 2 delete, 3 ask (default). `finished`: 1 save to the project file,
/// 2 keep in memory, 3 delete, 4 ask (default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIntruderClose {
    pub running: u8,
    pub finished: u8,
}

impl Default for ProjectIntruderClose {
    fn default() -> Self {
        Self {
            running: 3,
            finished: 4,
        }
    }
}

/// One Decoder conversion step (input and its output).
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectDecoderStep {
    pub input: String,
    pub output: String,
    /// Whether the step's stage showed hex. False in older files.
    #[serde(default)]
    pub hex: bool,
    /// The stage's exact bytes (base64) when they are not UTF-8 text, so a
    /// lone byte such as 0xa0 survives a save (#958); `output` is then a
    /// lossy view. Absent in older files and for text stages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_b64: Option<String>,
    /// The name of the operation that made the stage. Its arguments are not
    /// kept: one may be a key. Absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    /// The bytes of the stage above that the operation was applied to, from
    /// and to. Absent for all of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<(usize, usize)>,
}

/// Decoder pane state: current input, latest output and the step history.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectDecoder {
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub output: String,
    /// `input` / `output` as exact bytes (base64) when they are not UTF-8
    /// text (#958). Absent in older files and for text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_b64: Option<String>,
    #[serde(default)]
    pub steps: Vec<ProjectDecoderStep>,
}

/// One row of the Target site map.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectTargetItem {
    pub host: String,
    pub method: String,
    pub path: String,
    /// History entry this row was derived from (0 when unknown).
    pub history_id: u64,
}

/// One HTTP header of a Collaborator interaction.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectHeader {
    pub name: String,
    pub value: String,
}

/// One Collaborator interaction, flattened to plain data.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectCollaboratorInteraction {
    pub id: u64,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    pub at: u64,
    pub source: String,
    pub token: Option<String>,
    /// `http` or `dns`.
    pub kind: String,
    /// HTTP method (empty for DNS).
    pub method: String,
    /// HTTP request target (empty for DNS).
    pub target: String,
    /// HTTP body, lossy UTF-8 (empty for DNS).
    pub body: String,
    /// DNS query name (empty for HTTP).
    pub qname: String,
    /// DNS query type (0 for HTTP).
    pub qtype: u16,
    #[serde(default)]
    pub headers: Vec<ProjectHeader>,
}

/// Collaborator payloads and observed interactions.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectCollaborator {
    #[serde(default)]
    pub payloads: Vec<String>,
    #[serde(default)]
    pub interactions: Vec<ProjectCollaboratorInteraction>,
    /// Server setting (public default or private `host[:port]`). The auth
    /// token is not saved: it is a secret and stays out of project files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_secs: Option<u64>,
    /// Sessions with ids nothing has proved yet, so a later run collects the
    /// calls that came after the scan ended.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callbacks: Vec<callbacks::ProjectCallbacks>,
}

/// UI appearance persisted with the project (M-05).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Appearance {
    /// `dark`, `light` or `high_contrast`.
    #[serde(default = "default_palette")]
    pub palette: String,
    /// Use the desktop's light or dark mode instead (#2103). Off in a project
    /// from before, whose palette stays.
    #[serde(default)]
    pub follow_system: bool,
    /// `compact` or `comfortable`.
    #[serde(default = "default_density")]
    pub density: String,
    /// Font size multiplier (0.7 - 2.0).
    #[serde(default = "default_font_scale")]
    pub font_scale: f32,
}

fn default_palette() -> String {
    "light".into()
}

fn default_density() -> String {
    "compact".into()
}

fn default_font_scale() -> f32 {
    1.0
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            palette: default_palette(),
            follow_system: true,
            density: default_density(),
            font_scale: default_font_scale(),
        }
    }
}

fn yes() -> bool {
    true
}

/// One extra proxy listener (the primary one is `listener_port`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectListener {
    pub bind: String,
    pub port: u16,
    /// Burp's request_listeners[].enable_http2 (default on).
    #[serde(default = "yes", rename = "enable_http2")]
    pub http2: bool,
    /// Burp's request_listeners[].running; files from before it was kept
    /// hold running listeners only.
    #[serde(default = "yes")]
    pub running: bool,
}

/// Proxy configuration beyond listeners and rules (J-01).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectProxy {
    /// Extra listeners (Proxy settings > Proxy listeners).
    #[serde(default)]
    pub listeners: Vec<ProjectListener>,
    /// WebSocket interception per direction (ProjectDefaults.json default on).
    #[serde(default = "yes")]
    pub ws_intercept_client: bool,
    #[serde(default = "yes")]
    pub ws_intercept_server: bool,
    /// Listener redirects: (listener port, target host, target port). An empty
    /// host or a port of 0 is as the client asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<(u16, String, u16)>,
    /// The listener ports of those redirects that force TLS to the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects_over_tls: Vec<u16>,
    /// The certificate and TLS protocols of the listeners that have their
    /// own, by listener port (#2157). The password of a certificate file is
    /// never here. Absent in older files: the usual ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listener_tls: Vec<(u16, crate::net::ListenerTls)>,
    /// Response interception rules (absent: Burp's defaults, off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_rules: Option<crate::net::ResponseInterceptRules>,
    /// TLS pass-through hosts (exact names or *.example.com).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_pass_through: Vec<String>,
    /// Client TLS certificates, each for the hosts its pattern matches. The
    /// private key is saved only when `embed_client_keys` is on; otherwise
    /// the entry has the file paths (issue #571).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_certificates: Vec<ProjectClientCertificate>,
    /// Save client-certificate private keys inside the project file, as a
    /// Burp project does. Off by default: project files are shared and
    /// attached to reports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub embed_client_keys: bool,
    /// Streaming responses (Burp's project_options.http.streaming_responses,
    /// same key names inside).
    #[serde(default)]
    pub streaming_responses: webprobe_support::streaming::StreamSettings,
    /// The primary listener is switched off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener_off: bool,
    /// The primary listener takes connections on all interfaces.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener_all_interfaces: bool,
    /// The primary listener's "Support HTTP/2" (Burp's
    /// request_listeners[].enable_http2, default on); extra listeners carry
    /// their own in `listeners`.
    #[serde(default = "yes", rename = "enable_http2")]
    pub listener_http2: bool,
    /// Upstream HTTP/2 (Burp's project_options.http.http2.enable_http2,
    /// default on). With it off the Hidden HTTP/2 check does not run.
    #[serde(default = "yes")]
    pub http2_enabled: bool,
    /// HTTP/1 keep-alive for the tools' own requests (Burp's
    /// project_options.http.http1.enable_keep_alive, default off).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http1_keep_alive: bool,
    /// WebProbe's "Use HTTP/3 for servers that advertise it (Alt-Svc)"
    /// (F-27 slice 3; Burp has no HTTP/3). Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http3: bool,
    /// WebSocket match and replace (Burp's proxy.ws_match_replace_rules).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ws_match_replace_rules: Vec<webprobe_session::ws_rules::WsRule>,
    #[serde(default)]
    pub ws_match_replace_disable_out_of_scope: bool,
    /// Match and replace > "Only apply to in-scope items" for the HTTP
    /// rules (#939), off by default as in Burp.
    #[serde(default)]
    pub match_replace_disable_out_of_scope: bool,
    /// proxy.intercept_web_sockets_messages.intercept_in_scope_only.
    #[serde(default)]
    pub ws_intercept_in_scope_only: bool,
    /// proxy.miscellaneous.strip_sec_websocket_extensions_headers_in_incoming_requests.
    #[serde(default = "yes")]
    pub strip_sec_websocket_extensions: bool,
    /// proxy.miscellaneous: strip Proxy-* headers and unsupported
    /// Accept-Encoding values from incoming requests (both on, as in Burp).
    #[serde(
        default,
        skip_serializing_if = "crate::net::IncomingRequestEdits::is_default"
    )]
    pub incoming_request_edits: crate::net::IncomingRequestEdits,
    /// project_options.http.redirections: which redirections the tools
    /// understand (Burp's defaults when absent).
    #[serde(default, skip_serializing_if = "crate::net::Redirections::is_default")]
    pub redirections: crate::net::Redirections,
    /// proxy.response_modification (all off by default, as in Burp).
    #[serde(default)]
    pub response_modification: webprobe_analysis::response_mod::ResponseModification,
}

impl Default for ProjectProxy {
    fn default() -> Self {
        Self {
            client_certificates: Vec::new(),
            embed_client_keys: false,
            listeners: Vec::new(),
            ws_intercept_client: true,
            ws_intercept_server: true,
            redirects: Vec::new(),
            redirects_over_tls: Vec::new(),
            listener_tls: Vec::new(),
            listener_off: false,
            listener_all_interfaces: false,
            response_rules: None,
            tls_pass_through: Vec::new(),
            streaming_responses: webprobe_support::streaming::StreamSettings::default(),
            listener_http2: true,
            http2_enabled: true,
            http1_keep_alive: false,
            http3: false,
            ws_match_replace_rules: Vec::new(),
            ws_match_replace_disable_out_of_scope: false,
            match_replace_disable_out_of_scope: false,
            ws_intercept_in_scope_only: false,
            strip_sec_websocket_extensions: true,
            response_modification: Default::default(),
            incoming_request_edits: Default::default(),
            redirections: Default::default(),
        }
    }
}

/// Dashboard task switches (J-01 task queue). Running active scans and
/// crawls are not resumable; only the standing tasks are restored.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectTasks {
    /// "Live passive crawl from Proxy".
    #[serde(default = "yes")]
    pub live_passive_crawl: bool,
    /// "Live audit from Proxy" (passive scan of proxied traffic).
    #[serde(default = "yes")]
    pub live_audit: bool,
    /// Scan tasks not yet finished; queued again when the project opens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scans: Vec<ProjectScanTask>,
    /// Live tasks added with "New live task" (#1028), beside the two
    /// built-in ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_tasks: Vec<crate::net::LiveTask>,
}

/// An unfinished scan task as saved.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectScanTask {
    /// The task's id when it was saved (#1476): Logger and Audit log rows
    /// name their task by it, and a restored task gets a new one. 0 in
    /// older files.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    pub name: String,
    /// Requests to audit (an audit task).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ProjectHistory>,
    /// URLs to crawl and audit (a crawl-and-audit task).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    #[serde(default)]
    pub audit_only: bool,
    /// New scan > Crawl (#1153): crawl only, no audit. False in older files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crawl_only: bool,
    #[serde(default)]
    pub paused: bool,
    /// The scanner settings the task runs with (#875 review). Absent in
    /// older files: the task then runs with the settings in force when the
    /// project is opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<crate::scan_config::ProjectScanner>,
    /// The scan configuration the task was started with (#830). Absent in
    /// older files: the Dashboard then says it was not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_name: Option<String>,
    /// How an ended task ended ("finished" or "cancelled"); absent for a
    /// task still open. As Burp, an ended task stays on the Dashboard of
    /// the reopened project, with its counts, and is not run again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// An ended task's counts: items audited and in all, issues, failed
    /// requests and scanner requests sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<ProjectTaskCounts>,
}

/// What an ended task's card and Summary show.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct ProjectTaskCounts {
    #[serde(default)]
    pub done: usize,
    #[serde(default)]
    pub total: Option<usize>,
    #[serde(default)]
    pub issues_found: usize,
    #[serde(default)]
    pub errors: usize,
    #[serde(default)]
    pub requests: usize,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub finished: Option<u64>,
}

/// Tasks the project keeps: every one but an agent task (the agent journal
/// is its record, F-22 D1) and one that has not sent its requests yet, which
/// has nothing to start again from.
fn kept_task(t: &crate::tasks::ScanTask) -> bool {
    use crate::tasks::TaskKind;
    !matches!(t.kind, TaskKind::Agent(_) | TaskKind::Send(_))
}

impl ProjectScanTask {
    /// The open tasks of a queue, as saved, each with its scanner settings.
    /// Progress inside a task is not kept: a task starts again from its
    /// first item.
    pub fn save_all(shared: &crate::net::Shared) -> Vec<Self> {
        // UG-2: a live audit's own scan task is not saved: the live task is
        // the record, and it takes its items again when they are next seen.
        let live = crate::net::live_tasks(shared);
        let tasks: Vec<crate::tasks::ScanTask> = (shared.tasks.lock().iter())
            .filter(|t| !live.is_batch(t.id))
            .cloned()
            .collect();
        let mut saved = Self::save_tasks(&tasks);
        for (s, t) in saved.iter_mut().zip(tasks.iter().filter(|t| kept_task(t))) {
            s.settings = crate::tasks::settings_of(shared, t.id).map(|x| x.to_saved());
            if let Some(c) = s.counts.as_mut() {
                c.requests = shared.scan.sends_of(t.id);
            }
        }
        saved
    }

    fn save_tasks(tasks: &[crate::tasks::ScanTask]) -> Vec<Self> {
        tasks
            .iter()
            // Agent tasks are never saved with the project: the agent
            // journal is their durable record, and an unfinished one is
            // journaled as interrupted, never auto-resumed (F-22 D1).
            .filter(|t| kept_task(t))
            .map(|t| {
                let paused = t.state == crate::tasks::TaskState::Paused;
                let ended = match t.state {
                    crate::tasks::TaskState::Finished => Some("finished".to_string()),
                    crate::tasks::TaskState::Cancelled => Some("cancelled".to_string()),
                    _ => None,
                };
                let counts = ended.is_some().then_some(ProjectTaskCounts {
                    done: t.done,
                    total: t.total,
                    issues_found: t.issues_found,
                    errors: t.errors,
                    requests: 0,
                    created: t.created,
                    finished: t.finished,
                });
                let saved = match &t.kind {
                    crate::tasks::TaskKind::Audit(e) => ProjectScanTask {
                        id: t.id,
                        name: t.name.clone(),
                        entries: e.iter().map(ProjectHistory::from_entry).collect(),
                        urls: Vec::new(),
                        audit_only: true,
                        paused,
                        settings: None,
                        config_name: t.config_name.clone(),
                        ended: None,
                        counts: None,
                        crawl_only: false,
                    },
                    crate::tasks::TaskKind::Single { entry, .. } => ProjectScanTask {
                        id: t.id,
                        name: t.name.clone(),
                        entries: vec![ProjectHistory::from_entry(entry.as_ref())],
                        urls: Vec::new(),
                        audit_only: true,
                        paused,
                        settings: None,
                        config_name: t.config_name.clone(),
                        ended: None,
                        counts: None,
                        crawl_only: false,
                    },
                    crate::tasks::TaskKind::CrawlAudit { urls, audit_only } => ProjectScanTask {
                        id: t.id,
                        name: t.name.clone(),
                        entries: Vec::new(),
                        urls: urls.clone(),
                        audit_only: *audit_only,
                        crawl_only: false,
                        paused,
                        settings: None,
                        config_name: t.config_name.clone(),
                        ended: None,
                        counts: None,
                    },
                    crate::tasks::TaskKind::Crawl { urls } => ProjectScanTask {
                        id: t.id,
                        name: t.name.clone(),
                        entries: Vec::new(),
                        urls: urls.clone(),
                        audit_only: false,
                        crawl_only: true,
                        paused,
                        settings: None,
                        config_name: t.config_name.clone(),
                        ended: None,
                        counts: None,
                    },
                    // Filtered above; the match still wants the arm.
                    crate::tasks::TaskKind::Agent(_) | crate::tasks::TaskKind::Send(_) => {
                        unreachable!("filtered before save")
                    }
                };
                ProjectScanTask {
                    ended,
                    counts,
                    ..saved
                }
            })
            .collect()
    }

    /// Queue the saved tasks again. A task saved paused is enqueued paused
    /// (`enqueue_paused`): enqueuing it as waiting and pausing after would
    /// let the runner claim, start or even finish it in between (#1313).
    pub fn restore_all(saved: &[Self], shared: &std::sync::Arc<crate::net::Shared>) {
        let ids = RestoredTaskIds::reserve(saved, shared);
        Self::restore_reserved(saved, shared, &ids);
    }

    /// [`ProjectScanTask::restore_all`] under the ids `ids` reserved, so
    /// the caller can put back the rows that name a task before any of
    /// the tasks can run (#1476).
    pub fn restore_reserved(
        saved: &[Self],
        shared: &std::sync::Arc<crate::net::Shared>,
        ids: &RestoredTaskIds,
    ) {
        for (s, new_id) in saved.iter().zip(ids.first..) {
            let kind = if s.urls.is_empty() {
                crate::tasks::TaskKind::Audit(
                    s.entries.iter().map(ProjectHistory::to_entry).collect(),
                )
            } else if s.crawl_only {
                crate::tasks::TaskKind::Crawl {
                    urls: s.urls.clone(),
                }
            } else {
                crate::tasks::TaskKind::CrawlAudit {
                    urls: s.urls.clone(),
                    audit_only: s.audit_only,
                }
            };
            let settings = match &s.settings {
                Some(saved) => crate::tasks::TaskScanSettings::from_saved(saved),
                None => crate::tasks::TaskScanSettings::current(shared),
            };
            if let Some(ended) = &s.ended {
                let state = if ended == "cancelled" {
                    crate::tasks::TaskState::Cancelled
                } else {
                    crate::tasks::TaskState::Finished
                };
                let c = s.counts.clone().unwrap_or_default();
                let id = crate::tasks::insert_ended(
                    shared,
                    crate::tasks::ScanTask {
                        id: new_id,
                        name: s.name.clone(),
                        kind,
                        state,
                        done: c.done,
                        total: c.total,
                        issues_found: c.issues_found,
                        errors: c.errors,
                        created: c.created,
                        finished: c.finished,
                        config_name: s.config_name.clone(),
                    },
                    settings,
                );
                shared.scan.set_sends(id, c.requests);
                continue;
            }
            let id = crate::tasks::enqueue_reserved(
                shared,
                new_id,
                s.name.clone(),
                kind,
                settings,
                s.paused,
            );
            crate::tasks::set_config_name(shared, id, s.config_name.clone());
        }
    }
}

/// The ids a reopened project's scan tasks get (#1476), taken before the
/// tasks are queued: Logger and Audit log rows name their task by the id
/// it had when saved, and follow it to its new one.
pub struct RestoredTaskIds {
    /// The first new id; the saved tasks take it and the ones after, in
    /// order.
    first: u64,
    /// Saved id to new id. None for an older file, whose tasks were saved
    /// without ids: its rows keep their numbers, as before.
    by_saved: Option<std::collections::HashMap<u64, u64>>,
    /// An id no task has, for Audit log rows of a task the file does not
    /// name: their old number may be another task's new one, and neither
    /// "no task" value (live audit, a scan outside the queue) is theirs.
    orphan: u64,
}

impl RestoredTaskIds {
    pub fn reserve(saved: &[ProjectScanTask], shared: &crate::net::Shared) -> Self {
        let first = crate::tasks::reserve_ids(shared, saved.len() as u64 + 1);
        let orphan = first + saved.len() as u64;
        let by_saved = saved.iter().all(|s| s.id != 0).then(|| {
            saved
                .iter()
                .zip(first..)
                .map(|(s, new)| (s.id, new))
                .collect()
        });
        RestoredTaskIds {
            first,
            by_saved,
            orphan,
        }
    }

    /// A Logger row's task: its task's new id, or none (0) when the file
    /// does not name its task.
    pub fn logger_task(&self, saved: u64) -> u64 {
        match &self.by_saved {
            Some(ids) if saved != 0 => ids.get(&saved).copied().unwrap_or(0),
            _ => saved,
        }
    }

    /// An Audit log row's task: None (live audit) and 0 (a scan outside
    /// the queue) stay; a task's id becomes its new one, or an id no task
    /// has when the file does not name it.
    pub fn audit_task(&self, saved: Option<u64>) -> Option<u64> {
        match (&self.by_saved, saved) {
            (Some(ids), Some(task)) if task != 0 => {
                Some(ids.get(&task).copied().unwrap_or(self.orphan))
            }
            _ => saved,
        }
    }
}

impl Default for ProjectTasks {
    fn default() -> Self {
        Self {
            live_passive_crawl: true,
            live_audit: true,
            scans: Vec::new(),
            live_tasks: Vec::new(),
        }
    }
}

/// UI layout (J-01): selected tool and sub-tabs, splitter, dock.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectLayout {
    /// Top-level tool (`dashboard`, `proxy`, ...). Empty = leave as is.
    #[serde(default)]
    pub tab: String,
    #[serde(default)]
    pub proxy_sub: Option<usize>,
    #[serde(default)]
    pub target_sub: Option<usize>,
    #[serde(default)]
    pub target_view: Option<usize>,
    #[serde(default)]
    pub intruder_sub: Option<usize>,
    #[serde(default)]
    pub sequencer_sub: Option<usize>,
    #[serde(default)]
    pub dashboard_task: Option<usize>,
    #[serde(default)]
    pub dock: Option<usize>,
    #[serde(default)]
    pub split_detail: Option<f32>,
    /// Repeater request|response split (request share of the width).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rep_split: Option<f32>,
    /// How Repeater's request and response stand, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rep_arrangement: Option<String>,
    /// Site map tree | contents split (tree share of the width).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_split: Option<f32>,
    /// API tab: the response pane's share of the height.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_split: Option<f32>,
    /// Site map View > Tab view: the contents table and the messages are in
    /// tabs, not both on screen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_map_tabs: Option<bool>,
    #[serde(default)]
    pub repeater_tab: Option<usize>,
}

/// Sequencer's "Select live capture request" list and "Token location
/// within response". Captured tokens and their analysis are not saved.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProjectSequencer {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<ProjectHistory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<usize>,
    /// 0 cookie, 1 form field, 2 custom location.
    #[serde(default)]
    pub location: usize,
    /// The cookie or form field name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selector: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    /// The regular expression of the custom location. Builds without
    /// `custom_rule` have only this, and look for it in the body.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom: String,
    /// The whole custom location, as the desktop app's form has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rule: Option<serde_json::Value>,
    /// "Ignore tokens whose length deviates by ..." switched off. Older
    /// files carry none: tokens of a deviating length are ignored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_abnormal_length: bool,
}

/// A request and where it was sent, as a Comparer item keeps it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectSent {
    /// The request's bytes in base64.
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub https: bool,
}

/// Editor buffers not covered by the Repeater / Intruder / Decoder sections.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectEditors {
    #[serde(default)]
    pub intruder_target: String,
    #[serde(default)]
    pub comparer_items: Vec<String>,
    /// For a Comparer item whose text is lossy (a binary body or file), its
    /// bytes in base64, by position in `comparer_items`; `None` for a text
    /// item. Absent in older projects, whose binary items load as text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comparer_raws: Vec<Option<String>>,
    /// The request each Comparer item is, or answers, by position in
    /// `comparer_items`; `None` for a pasted or loaded item. Absent when
    /// there is none, as in older projects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comparer_sent: Vec<Option<ProjectSent>>,
    #[serde(default)]
    pub macro_name: String,
    #[serde(default)]
    pub macro_request: String,
    #[serde(default)]
    pub sequencer_manual: String,
}

/// The cookie jar as saved: its cookies and which tools feed and use it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Default)]
pub struct ProjectCookieJar {
    #[serde(default)]
    pub cookies: Vec<ProjectCookie>,
    #[serde(default)]
    pub update_from: Vec<String>,
    #[serde(default)]
    pub apply_to: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct ProjectCookie {
    pub domain: String,
    #[serde(default)]
    pub host_only: bool,
    pub path: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secure: bool,
    /// Unix seconds; absent for a session cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

impl ProjectCookieJar {
    pub fn from_jar(jar: &webprobe_session::cookie_jar::CookieJar) -> Self {
        ProjectCookieJar {
            cookies: jar
                .cookies
                .iter()
                .map(|c| ProjectCookie {
                    domain: c.domain.clone(),
                    host_only: c.host_only,
                    path: c.path.clone(),
                    name: c.name.clone(),
                    value: c.value.clone(),
                    secure: c.secure,
                    expires: c.expires,
                })
                .collect(),
            update_from: jar.update_from.clone(),
            apply_to: jar.apply_to.clone(),
        }
    }

    pub fn to_jar(&self) -> webprobe_session::cookie_jar::CookieJar {
        webprobe_session::cookie_jar::CookieJar {
            cookies: self
                .cookies
                .iter()
                .map(|c| webprobe_session::cookie_jar::Cookie {
                    domain: c.domain.clone(),
                    host_only: c.host_only,
                    path: c.path.clone(),
                    name: c.name.clone(),
                    value: c.value.clone(),
                    secure: c.secure,
                    expires: c.expires,
                })
                .collect(),
            expired: Vec::new(),
            update_from: self.update_from.clone(),
            apply_to: self.apply_to.clone(),
        }
    }
}

/// Repeater's send options (issue #508), or those of one tab; `follow` is
/// the index into `FollowMode::ALL`
/// (0 never, 1 on-site, 2 in-scope, 3 always).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRepeaterOptions {
    pub update_cl: bool,
    pub follow: u8,
    pub process_cookies: bool,
    /// "Allow HTTP/2 ALPN override". Older files carry none: off.
    #[serde(default)]
    pub h2_alpn_override: bool,
    /// "Strip Connection header over HTTP/2". Older files carry none: on.
    #[serde(default = "yes")]
    pub h2_strip_connection: bool,
    /// "Normalize HTTP/1 line endings". Older files carry none: on.
    #[serde(default = "default_normalize_line_endings")]
    pub normalize_line_endings: bool,
    /// "Enforce protocol choice on cross-domain redirections". Older files
    /// carry none: off.
    #[serde(default)]
    pub enforce_protocol_in_redirections: bool,
    /// "HTTP/1 connection reuse". Older files carry none: off.
    #[serde(default)]
    pub reuse_h1: bool,
    /// "HTTP/2 connection reuse". Older files carry none: on.
    #[serde(default = "yes")]
    pub reuse_h2: bool,
    /// "Unpack compressed responses". Older files carry none: on.
    #[serde(default = "yes")]
    pub unpack_responses: bool,
}

fn default_normalize_line_endings() -> bool {
    true
}

fn default_hide_items() -> String {
    // history_filter::DEFAULT_HIDE_EXT. Kept here so a project file does not
    // depend on the UI crate.
    "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg".into()
}

fn default_show_items() -> String {
    "asp,aspx,jsp,php".into()
}

fn default_show_status() -> [bool; 4] {
    [true; 4]
}

fn default_compare_unit() -> String {
    "Words".into()
}

/// Proxy HTTP history display filter (issue #508). The settings popup being
/// open is session chrome and is not stored. Defaults match a new session:
/// CSS and images hidden, the usual static extensions hidden.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectHistoryFilter {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub negative: bool,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub mime: String,
    #[serde(default)]
    pub in_scope_only: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "yes")]
    pub show_html: bool,
    #[serde(default = "yes")]
    pub show_script: bool,
    #[serde(default = "yes")]
    pub show_xml: bool,
    #[serde(default)]
    pub show_css: bool,
    #[serde(default = "yes")]
    pub show_other_text: bool,
    #[serde(default)]
    pub show_images: bool,
    #[serde(default = "yes")]
    pub show_flash: bool,
    #[serde(default = "yes")]
    pub show_other_binary: bool,
    #[serde(default = "default_show_status")]
    pub show_status: [bool; 4],
    #[serde(default = "yes")]
    pub hide_specific: bool,
    #[serde(default = "default_hide_items")]
    pub hide_items: String,
    #[serde(default)]
    pub show_specific: bool,
    #[serde(default = "default_show_items")]
    pub show_items: String,
    #[serde(default)]
    pub only_commented: bool,
    #[serde(default)]
    pub only_highlighted: bool,
    #[serde(default)]
    pub hide_without_response: bool,
    #[serde(default)]
    pub only_parameterized: bool,
    /// #1666: the sources whose rows the filter hides, by their names
    /// ("proxy", "scanner", "crawler"); none by default, so a project
    /// saved before sources existed shows every row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_sources: Vec<String>,
    /// The "Filter by method" ticks (#2104); all on in an older project.
    #[serde(default)]
    pub by_method: webprobe_support::method_filter::MethodFilter,
}

impl Default for ProjectHistoryFilter {
    fn default() -> Self {
        Self {
            text: String::new(),
            regex: false,
            case_sensitive: false,
            negative: false,
            method: String::new(),
            status: String::new(),
            mime: String::new(),
            in_scope_only: false,
            enabled: true,
            show_html: true,
            show_script: true,
            show_xml: true,
            show_css: false,
            show_other_text: true,
            show_images: false,
            show_flash: true,
            show_other_binary: true,
            show_status: default_show_status(),
            hide_specific: true,
            hide_items: default_hide_items(),
            show_specific: false,
            show_items: default_show_items(),
            only_commented: false,
            only_highlighted: false,
            hide_without_response: false,
            only_parameterized: false,
            hidden_sources: Vec::new(),
            by_method: Default::default(),
        }
    }
}

/// Logger's display filter, plus the "Logging on" capture switch that sits
/// on the same bar (issue #508). A fresh session logs, and shows every row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectLoggerFilter {
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_class: Option<u8>,
    #[serde(default)]
    pub mime: String,
    #[serde(default = "yes")]
    pub logging_on: bool,
    /// The Logger's capture filter (Burp's `logger.capture_filter` rules);
    /// absent for the defaults, which capture everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<webprobe_support::logger::CaptureFilter>,
    /// NX-14: the filter expression, highlight rules and extra columns.
    #[serde(
        default,
        skip_serializing_if = "crate::log_expr::LoggerRules::is_empty"
    )]
    pub rules: crate::log_expr::LoggerRules,
    /// The "Filter by method" ticks (#2104); all on in an older project.
    #[serde(default)]
    pub by_method: webprobe_support::method_filter::MethodFilter,
    /// "Filter by request type" and "Filter by annotation".
    #[serde(
        default,
        skip_serializing_if = "webprobe_support::logger::LogTicks::is_empty"
    )]
    pub ticks: webprobe_support::logger::LogTicks,
}

impl Default for ProjectLoggerFilter {
    fn default() -> Self {
        Self {
            text: String::new(),
            tool: None,
            status_class: None,
            mime: String::new(),
            logging_on: true,
            capture: None,
            rules: Default::default(),
            by_method: Default::default(),
            ticks: Default::default(),
        }
    }
}

/// Target site map filter: the text box and the two checkboxes the map offers
/// (issue #508).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectSiteFilter {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub in_scope_only: bool,
    #[serde(default)]
    pub hide_unrequested: bool,
    /// Burp's settings-mode rules; a project saved before they existed
    /// gets Burp's defaults.
    #[serde(default)]
    pub rules: SiteFilterRules,
}

/// The settings-mode rules of Burp's site map filter (`target.filter`),
/// with the defaults of Burp 2026.11.3's `ProjectDefaults.json`: 4xx
/// responses, not-found items, CSS, images and other binary content are
/// hidden.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteFilterRules {
    /// by_status_code.show_2xx..show_5xx
    pub show_status: [bool; 4],
    pub show_html: bool,
    pub show_script: bool,
    pub show_xml: bool,
    pub show_css: bool,
    pub show_other_text: bool,
    pub show_images: bool,
    pub show_flash: bool,
    pub show_other_binary: bool,
    /// by_file_extension.hide_specific and hide_items (comma separated).
    pub hide_specific: bool,
    pub hide_items: String,
    /// by_file_extension.show_only_specific and show_items.
    pub show_specific: bool,
    pub show_items: String,
    pub search: MessageSearch,
    /// by_request_type
    pub hide_not_found: bool,
    pub only_parameterized: bool,
    /// by_annotation
    pub only_commented: bool,
    pub only_highlighted: bool,
    /// by_folders.hide_empty_folders (on): a folder whose items are all
    /// filtered out is not shown.
    #[serde(default = "site_filter_true")]
    pub hide_empty_folders: bool,
    /// by_method (#2104)
    pub by_method: webprobe_support::method_filter::MethodFilter,
}

/// by_search: what the requests and responses of the items are searched for.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MessageSearch {
    pub term: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// Show the items that do not have the term.
    pub negative: bool,
}

impl MessageSearch {
    pub fn is_on(&self) -> bool {
        !self.term.trim().is_empty()
    }
}

/// Whether `extension`, with or without its dot, is in a list with commas.
/// Whether a filter's comma separated `list` has `extension`.
pub fn lists_extension(list: &str, extension: &str) -> bool {
    let extension = extension.trim_start_matches('.');
    let mut listed = list.split(',').map(|x| x.trim().trim_start_matches('.'));
    !extension.is_empty() && listed.any(|x| x.eq_ignore_ascii_case(extension))
}

fn site_filter_true() -> bool {
    true
}

impl Default for SiteFilterRules {
    fn default() -> Self {
        Self {
            show_status: [true, true, false, true],
            show_html: true,
            show_script: true,
            show_xml: true,
            show_css: false,
            show_other_text: true,
            show_images: false,
            show_flash: true,
            show_other_binary: false,
            hide_specific: false,
            hide_items: "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg".into(),
            show_specific: false,
            show_items: "asp,aspx,jsp,php".into(),
            search: Default::default(),
            hide_not_found: true,
            only_parameterized: false,
            only_commented: false,
            only_highlighted: false,
            hide_empty_folders: true,
            by_method: Default::default(),
        }
    }
}

impl SiteFilterRules {
    /// Every rule off: nothing is hidden.
    pub fn show_all() -> Self {
        Self {
            show_status: [true; 4],
            show_css: true,
            show_images: true,
            show_other_binary: true,
            hide_not_found: false,
            ..Default::default()
        }
    }

    /// Whether a requested item passes. `mime` is Burp's MIME family
    /// ("" without a response), `status` the status code text.
    pub fn keeps(&self, mime: &str, status: &str, extension: &str, params: bool) -> bool {
        let shown = match mime {
            "HTML" => self.show_html,
            "script" | "JSON" => self.show_script,
            "XML" => self.show_xml,
            "CSS" => self.show_css,
            "text" | "RTF" => self.show_other_text,
            "PNG" | "JPEG" | "GIF" | "BMP" | "TIFF" | "image" => self.show_images,
            "flash" => self.show_flash,
            "app" | "sound" | "video" | "woff" => self.show_other_binary,
            _ => true,
        };
        if !shown {
            return false;
        }
        let status = status.trim();
        if self.hide_not_found && status.starts_with("404") {
            return false;
        }
        if let Some(d) = status.chars().next().and_then(|c| c.to_digit(10))
            && (2..=5).contains(&d)
            && !self.show_status[(d - 2) as usize]
        {
            return false;
        }
        if self.show_specific && !lists_extension(&self.show_items, extension)
            || self.hide_specific && lists_extension(&self.hide_items, extension)
        {
            return false;
        }
        !self.only_parameterized || params
    }
}

/// Organizer view (issue #508): which collection and item are open, the
/// search box, and About versus Contents. The status menu stays in egui's
/// memory on purpose (issue #271) and is not stored here.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectOrganizerView {
    /// Selected collection; 0 is the Inbox.
    #[serde(default)]
    pub collection: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<u64>,
    #[serde(default)]
    pub search: String,
    /// 0 = About on a custom collection (Contents on the Inbox); 1 = Contents.
    #[serde(default)]
    pub tab: usize,
    /// The "Filter by method" ticks (#2104); all on in an older project.
    #[serde(default)]
    pub by_method: webprobe_support::method_filter::MethodFilter,
}

/// Comparer view (issue #508). The items themselves live in `editors`.
/// `unit` is Words, Bytes or Characters. `bytes` is the window flag a Bytes
/// compare sets (control characters are shown as dots); `hex` is the
/// Text/Hex choice, which the user can change after the window opens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectComparerView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sel1: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sel2: Option<usize>,
    #[serde(default)]
    pub sync: bool,
    #[serde(default = "default_compare_unit")]
    pub unit: String,
    #[serde(default)]
    pub hex: bool,
    #[serde(default)]
    pub bytes: bool,
    #[serde(default)]
    pub window_open: bool,
    /// Both items in one text (#2094).
    #[serde(default)]
    pub inline: bool,
}

impl Default for ProjectComparerView {
    fn default() -> Self {
        Self {
            sel1: None,
            sel2: None,
            sync: false,
            unit: default_compare_unit(),
            hex: false,
            bytes: false,
            window_open: false,
            inline: false,
        }
    }
}

/// A project's history items: a `Vec` whose clone shares the items until one
/// side changes them. A save copies the project to take it apart, and a copy
/// of every item cost more than the rest of a save that adds a few (#1763).
///
/// Of a running session, and of most files that were read, they are rows
/// ([`HistoryItems::of_session`]), and the `Vec` is made only when someone asks for the items: a save to a
/// database reads the ones it writes, and no other (DL-6).
#[derive(Clone, Default)]
pub struct HistoryItems {
    items: std::sync::OnceLock<std::sync::Arc<Vec<ProjectHistory>>>,
    /// The rows the items are of, until one is changed.
    session: Option<webprobe_session::history::Shot>,
    /// The database the items were read from.
    file: Option<std::sync::Arc<Path>>,
}

impl HistoryItems {
    pub fn of_session(rows: webprobe_session::history::Shot) -> Self {
        HistoryItems {
            session: Some(rows),
            ..Default::default()
        }
    }

    fn made(&self) -> &std::sync::Arc<Vec<ProjectHistory>> {
        self.items.get_or_init(|| {
            let rows = self.session.iter().flat_map(|rows| rows.rows());
            std::sync::Arc::new(rows.map(|row| ProjectHistory::from_row(&row)).collect())
        })
    }

    pub fn len(&self) -> usize {
        match &self.session {
            Some(rows) => rows.len(),
            None => self.made().len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Keep the items that `keep` accepts by their service (TLS, host, port)
    /// and path. No message is read for it.
    pub fn keep(&mut self, keep: impl Fn(bool, &str, u16, &str) -> bool) {
        if let Some(rows) = &mut self.session {
            rows.retain(|e| keep(e.https, e.host(), e.port, e.path()));
            self.items = Default::default();
        } else {
            self.retain(|e| keep(e.https, &e.host, e.port, &e.path));
        }
    }

    /// The ids of the items, in their order.
    pub fn ids(&self) -> Vec<u64> {
        match &self.session {
            Some(rows) => rows.rows().map(|row| row.id).collect(),
            None => self.made().iter().map(|item| item.id).collect(),
        }
    }
}

impl std::ops::Deref for HistoryItems {
    type Target = Vec<ProjectHistory>;
    fn deref(&self) -> &Vec<ProjectHistory> {
        self.made()
    }
}

impl std::ops::DerefMut for HistoryItems {
    fn deref_mut(&mut self) -> &mut Vec<ProjectHistory> {
        self.made();
        self.session = None;
        let items = self.items.get_mut().expect("made above");
        std::sync::Arc::make_mut(items)
    }
}

impl From<Vec<ProjectHistory>> for HistoryItems {
    fn from(items: Vec<ProjectHistory>) -> Self {
        HistoryItems {
            items: std::sync::Arc::new(items).into(),
            ..Default::default()
        }
    }
}

impl FromIterator<ProjectHistory> for HistoryItems {
    fn from_iter<I: IntoIterator<Item = ProjectHistory>>(items: I) -> Self {
        Vec::from_iter(items).into()
    }
}

impl IntoIterator for HistoryItems {
    type Item = ProjectHistory;
    type IntoIter = std::vec::IntoIter<ProjectHistory>;
    fn into_iter(self) -> Self::IntoIter {
        self.made();
        let items = self.items.into_inner();
        items
            .map(std::sync::Arc::unwrap_or_clone)
            .unwrap_or_default()
            .into_iter()
    }
}

impl<'a> IntoIterator for &'a HistoryItems {
    type Item = &'a ProjectHistory;
    type IntoIter = std::slice::Iter<'a, ProjectHistory>;
    fn into_iter(self) -> Self::IntoIter {
        self.made().iter()
    }
}

impl<'a> IntoIterator for &'a mut HistoryItems {
    type Item = &'a mut ProjectHistory;
    type IntoIter = std::slice::IterMut<'a, ProjectHistory>;
    fn into_iter(self) -> Self::IntoIter {
        std::ops::DerefMut::deref_mut(self).iter_mut()
    }
}

impl Serialize for HistoryItems {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Not made as a list for this: written one at a time.
        match (&self.session, self.items.get()) {
            (Some(rows), None) => {
                s.collect_seq(rows.rows().map(|row| ProjectHistory::from_row(&row)))
            }
            _ => self.made().serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for HistoryItems {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Items;
        impl<'de> serde::de::Visitor<'de> for Items {
            type Value = HistoryRead;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of history items")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut list: A,
            ) -> Result<HistoryRead, A::Error> {
                let mut read = HistoryRead::default();
                while let Some(item) = list.next_element()? {
                    read.push(item);
                }
                Ok(read)
            }
        }
        d.deserialize_seq(Items).map(HistoryRead::items)
    }
}

/// The history of a project that was read, made ready for a session. Most of
/// the work of opening a large one, and one that needs nothing of the
/// session. A save to the file it came from then knows which rows the file
/// has.
pub fn prepare_history(data: &ProjectData) -> webprobe_session::history::Prepared {
    // Rows already: opened from an index, or made so as they were read.
    if let Some(rows) = &data.history.session {
        return webprobe_session::history::Prepared::of_shot(rows.clone());
    }
    let entries = data.history.iter().map(|item| item.to_entry());
    let ready = webprobe_session::history::Prepared::of(entries);
    db::adopt(&data.history, &ready.shot());
    ready
}

/// Everything the application persists in a project file.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectData {
    pub version: u32,
    /// #698 g: the oldest reader that can rewrite this file without losing
    /// fields. This build writes [`PROJECT_VERSION_FLOOR`]; a build reading
    /// a floor newer than its own warns on load that re-saving from there
    /// drops the newer fields. Absent (0) in files from before the floor.
    #[serde(default, skip_serializing_if = "is_zero_floor")]
    pub version_floor: u32,
    /// Unix timestamp in seconds, matching `util::now_secs`.
    #[serde(default)]
    pub saved_at: u64,
    /// The id Montoya's `project().id()` reports (#642). Saved in the file,
    /// as Burp saves its own, so it stays the same when the file is moved or
    /// copied. Absent in older files: the first open takes the id the path
    /// gave before, so an unmoved project keeps its id.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project_id: String,
    /// How many items [`load`] added from the recovery log (#1771).
    #[serde(skip)]
    pub recovered: usize,
    #[serde(default)]
    pub appearance: Appearance,
    #[serde(default)]
    pub history: HistoryItems,
    #[serde(default)]
    pub match_request: Vec<ProjectRule>,
    #[serde(default)]
    pub match_response: Vec<ProjectRule>,
    #[serde(default)]
    pub scope: Vec<ProjectScope>,
    /// "Use advanced scope control": the advanced rules decide. Absent in
    /// older files, which load with the simple rules in force.
    #[serde(default)]
    pub scope_advanced_mode: bool,
    #[serde(default)]
    pub scope_advanced: Vec<ProjectAdvancedScope>,
    /// #831: "Drop all out-of-scope requests" and its scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_of_scope_requests: Option<ProjectOutOfScope>,
    /// Settings > Network > Connections > Timeouts, in Burp's key names
    /// (`connections.timeouts`, ms). Absent: Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_timeouts: Option<webprobe_support::dns::Timeouts>,
    /// Settings > Network > Connections > Hostname resolution overrides,
    /// in Burp's key names (`dns.hostname_resolution`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostname_resolution: Vec<webprobe_support::dns::HostnameOverride>,
    /// Settings > Network > Connections > Platform authentication
    /// (`connections.platform_authentication`). Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_authentication: Option<crate::net::platform_auth::PlatformAuth>,
    /// Settings > Network > TLS negotiation (`ssl.negotiation`). Absent:
    /// Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_negotiation: Option<webprobe_support::tls::TlsNegotiation>,
    /// Settings > Network > DNS preference and TLS custom CA certificates.
    /// Absent: the system's order and the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::net::NetworkOptions>,
    /// Settings > Project > Logging (`misc.logging`): the files requests
    /// and responses are appended to, per tool. Absent: nothing is logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_logging: Option<crate::traffic_log::TrafficLogging>,
    #[serde(default)]
    pub session_rules: Vec<ProjectSessionRule>,
    /// The session-handling cookie jar; absent in older files, which load
    /// with an empty jar and Burp's default tool selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_jar: Option<ProjectCookieJar>,
    /// Request interception rules; absent in older files (Burp's defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_rules: Option<Vec<webprobe_support::intercept_rules::InterceptRule>>,
    #[serde(default)]
    pub macros: Vec<ProjectMacro>,
    #[serde(default)]
    pub repeaters: Vec<ProjectRepeater>,
    /// Repeater tab groups (R-12); absent in projects from before groups.
    #[serde(default)]
    pub repeater_groups: Vec<ProjectRepeaterGroup>,
    #[serde(default)]
    pub issues: Vec<ProjectIssue>,
    /// The Dashboard's Audit log (#1336 item 3); absent in older files,
    /// which open with an empty log, and not written while it is empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_log: Vec<ProjectAuditLogEntry>,
    #[serde(default)]
    pub websockets: Vec<ProjectWebsocket>,
    /// TLS flag and port of the connections in `websockets` (#650 item 6);
    /// absent in older files, whose rows then fall back to the defaults.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub websocket_services: Vec<ProjectWsService>,
    /// The notes and highlights of the messages in `websockets`; absent in
    /// older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub websocket_annotations: Vec<ProjectWsAnnotation>,
    #[serde(default)]
    pub logger: Vec<ProjectLoggerEntry>,
    #[serde(default)]
    pub organizer: Vec<ProjectOrganizerItem>,
    #[serde(default)]
    pub organizer_collections: Vec<ProjectOrganizerCollection>,
    #[serde(default)]
    pub intruder: ProjectIntruder,
    /// #663: the other Intruder tabs, in order (`intruder` is the one shown,
    /// at `intruder_active`). Empty in older files and with one tab.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intruder_tabs: Vec<ProjectIntruder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intruder_active: Option<usize>,
    /// #1253: the attacks saved from the attack history. Empty in older
    /// files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intruder_attacks: Vec<ProjectIntruderAttack>,
    /// #1253: what closing an attack's results window does. None in older
    /// files: Burp's defaults (ask).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intruder_close: Option<ProjectIntruderClose>,
    #[serde(default)]
    pub decoder: ProjectDecoder,
    #[serde(default)]
    pub target: Vec<ProjectTargetItem>,
    #[serde(default)]
    pub collaborator: ProjectCollaborator,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    /// Per-destination upstream proxy rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_rules: Vec<webprobe_upstream::upstream::UpstreamRule>,
    #[serde(default = "default_listener_port")]
    pub listener_port: u16,
    /// Site-map items requested by the crawler / content discovery (not
    /// proxy history), and unrequested links from the live passive crawl.
    #[serde(default)]
    pub crawl_items: Vec<ProjectHistory>,
    #[serde(default)]
    pub site_links: Vec<(String, String)>,
    /// Likewise the POST forms (#2473); none in older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub site_forms: Vec<crate::net::FoundForm>,
    /// The pages the crawls loaded (#2099); none in older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crawled_pages: Vec<crate::crawled_pages::CrawledPage>,
    #[serde(default)]
    pub scanner: ProjectScanner,
    #[serde(default)]
    pub proxy: ProjectProxy,
    #[serde(default)]
    pub tasks: ProjectTasks,
    #[serde(default)]
    pub layout: ProjectLayout,
    #[serde(default)]
    pub editors: ProjectEditors,
    /// Sequencer: the requests sent to it and where the token is.
    #[serde(default)]
    pub sequencer: ProjectSequencer,
    /// The CA that intercepted this project's HTTPS traffic (its SHA-256
    /// fingerprint). The CA itself is per user, as in Burp; the project only
    /// records which one it was, so opening it under another CA is noticed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_fingerprint: Option<String>,
    /// Montoya extensions' `extensionData()`, by extension (jar path).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub extension_data: std::collections::BTreeMap<String, serde_json::Value>,
    /// Repeater's send options; absent in older files, which keep their
    /// defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeater_options: Option<ProjectRepeaterOptions>,
    /// Proxy history display filter. Absent in older files: the session default.
    #[serde(default)]
    pub history_filter: ProjectHistoryFilter,
    /// Logger display filter and the Logging on switch.
    #[serde(default)]
    pub logger_filter: ProjectLoggerFilter,
    /// Target site map filter.
    #[serde(default)]
    pub site_filter: ProjectSiteFilter,
    /// Organizer collection, selection, search and tab.
    #[serde(default)]
    pub organizer_view: ProjectOrganizerView,
    /// Comparer selection and the open comparison.
    #[serde(default)]
    pub comparer_view: ProjectComparerView,
    /// The API client's collections and environments; absent in older
    /// files, and not written while there are none.
    #[serde(default, skip_serializing_if = "ProjectApiClient::is_empty")]
    pub api_client: ProjectApiClient,
    /// The JWT editor's keys and secrets; absent in older files, and not
    /// written while there are none.
    #[serde(default, skip_serializing_if = "ProjectJwtKeys::is_empty")]
    pub jwt_keys: ProjectJwtKeys,
    /// The sensitive data rules and their switches; absent in older files,
    /// and not written while they are the defaults.
    #[serde(default, skip_serializing_if = "ProjectSensitive::is_empty")]
    pub sensitive: ProjectSensitive,
    /// The authorization matrix's identities (names only) and results, with
    /// credentials taken out.
    #[serde(default, skip_serializing_if = "ProjectAuthz::is_empty")]
    pub authz: ProjectAuthz,
    /// Sequencer live capture, embedded browser, Collaborator polling, new
    /// task auto-start and the default Repeater tab group.
    #[serde(
        default,
        skip_serializing_if = "crate::tool_settings::ToolSettings::is_default"
    )]
    pub tool_settings: crate::tool_settings::ToolSettings,
    /// Set by a Burp project import; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burp_origin: Option<ProjectBurpOrigin>,
    /// The interim responses (100 Continue, 103 Early Hints) that came before
    /// those of history items, for the few that had any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interim_responses: Vec<ProjectInterim>,
    /// What an earlier open could not read, as it was found ([`kept`]). A
    /// database has it in a table of its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<kept::Kept>,
    /// Settings that are out of force until the user decides ([`held_back`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_back: Option<Box<held_back::HeldBack>>,
}

/// The interim heads of one history item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInterim {
    /// The history item's id.
    pub id: u64,
    pub heads_b64: String,
}

impl ProjectInterim {
    pub fn new(id: u64, heads: &[u8]) -> Self {
        Self {
            id,
            heads_b64: webprobe_support::util::b64_encode(heads),
        }
    }

    /// The kept heads of the items in `history`: a deleted item's are not
    /// saved, since its id can be given out again once the project is opened.
    pub fn of_items(
        kept: &[(u64, webprobe_support::body::Body)],
        history: &HistoryItems,
    ) -> Vec<Self> {
        if kept.is_empty() {
            return Vec::new();
        }
        let ids: std::collections::HashSet<u64> = history.ids().into_iter().collect();
        kept.iter()
            .filter(|(id, _)| ids.contains(id))
            .map(|(id, heads)| Self::new(*id, heads))
            .collect()
    }

    /// Put a project's into the session. Its history is in already.
    pub fn restore(shared: &crate::net::Shared, saved: &[Self]) {
        let heads = saved.iter().filter_map(|one| {
            let heads = webprobe_support::util::b64_decode(&one.heads_b64).ok()?;
            Some((one.id, heads))
        });
        crate::net::interim::replace(shared, heads);
    }
}

fn default_listener_port() -> u16 {
    8080
}

impl ProjectData {
    /// A new project: the defaults plus the disabled preset match-and-replace
    /// rules (#940). Loading a file never adds them.
    pub fn new_project() -> Self {
        let (match_request, match_response) = preset_match_rules();
        Self {
            match_request,
            match_response,
            ..Self::default()
        }
    }
}

impl Default for ProjectData {
    fn default() -> Self {
        Self {
            sequencer: ProjectSequencer::default(),
            extension_data: Default::default(),
            version: PROJECT_VERSION_PLAIN,
            version_floor: PROJECT_VERSION_FLOOR,
            saved_at: 0,
            project_id: String::new(),
            recovered: 0,
            appearance: Appearance::default(),
            history: HistoryItems::default(),
            match_request: Vec::new(),
            match_response: Vec::new(),
            scope: Vec::new(),
            scope_advanced_mode: false,
            scope_advanced: Vec::new(),
            out_of_scope_requests: None,
            connection_timeouts: None,
            hostname_resolution: Vec::new(),
            traffic_logging: None,
            platform_authentication: None,
            tls_negotiation: None,
            network: None,
            session_rules: Vec::new(),
            cookie_jar: None,
            intercept_rules: None,
            macros: Vec::new(),
            repeaters: Vec::new(),
            repeater_groups: Vec::new(),
            issues: Vec::new(),
            audit_log: Vec::new(),
            websockets: Vec::new(),
            websocket_services: Vec::new(),
            websocket_annotations: Vec::new(),
            logger: Vec::new(),
            organizer: Vec::new(),
            organizer_collections: Vec::new(),
            intruder: ProjectIntruder::default(),
            intruder_tabs: Vec::new(),
            intruder_active: None,
            intruder_attacks: Vec::new(),
            intruder_close: None,
            decoder: ProjectDecoder::default(),
            target: Vec::new(),
            collaborator: ProjectCollaborator::default(),
            upstream: UpstreamConfig::default(),
            upstream_rules: Vec::new(),
            listener_port: default_listener_port(),
            crawl_items: Vec::new(),
            site_links: Vec::new(),
            site_forms: Vec::new(),
            crawled_pages: Vec::new(),
            scanner: ProjectScanner::default(),
            proxy: ProjectProxy::default(),
            tasks: ProjectTasks::default(),
            layout: ProjectLayout::default(),
            editors: ProjectEditors::default(),
            ca_fingerprint: None,
            repeater_options: None,
            history_filter: ProjectHistoryFilter::default(),
            logger_filter: ProjectLoggerFilter::default(),
            site_filter: ProjectSiteFilter::default(),
            organizer_view: ProjectOrganizerView::default(),
            comparer_view: ProjectComparerView::default(),
            api_client: ProjectApiClient::default(),
            jwt_keys: ProjectJwtKeys::default(),
            sensitive: ProjectSensitive::default(),
            authz: ProjectAuthz::default(),
            tool_settings: Default::default(),
            burp_origin: None,
            interim_responses: Vec::new(),
            kept: Vec::new(),
            held_back: None,
        }
    }
}

/// The header line written before the JSON body.
fn header_line(version: u32) -> String {
    format!("{PROJECT_MAGIC} {version}\n")
}

/// The full document bytes: header, JSON, trailing newline.
fn document_bytes(data: &ProjectData) -> Result<Vec<u8>, ProjectError> {
    let normalized = normalized_for_write(data);
    let normalized = normalized.as_ref().unwrap_or(data);
    let json = serde_json::to_vec_pretty(normalized)
        .map_err(|source| ProjectError::Serialize { source })?;

    let mut bytes = header_line(normalized.version).into_bytes();
    bytes.extend_from_slice(&json);
    bytes.push(b'\n');
    Ok(bytes)
}

impl ProjectHistory {
    /// A history item as saved: text when it is UTF-8, base64 otherwise, so
    /// binary messages survive exactly.
    pub fn from_entry(e: &crate::net::HistEntry) -> Self {
        ProjectHistory {
            id: e.id,
            timestamp: e.ts,
            method: e.method.clone(),
            host: e.host.clone(),
            port: e.port,
            https: e.https,
            path: e.path.clone(),
            status: e.status.clone(),
            request: e.req_raw.clone(),
            response: e.resp_raw.clone(),
            note: e.note.clone(),
            highlight: e.highlight,
            item_uuid: e.item_uuid.clone(),
            edited: e.edited,
            ip: e.ip.clone(),
            listener_port: e.listener_port,
            original_request: e.orig_req.clone(),
            original_response: e.orig_resp.clone(),
            timing: e.timing,
            source: e.source,
            derived: None,
        }
    }

    /// The item of a history row, with what the row has worked out.
    pub fn from_row(row: &webprobe_session::history::Row) -> Self {
        use crate::net::Listed as _;
        let e = row.entry();
        ProjectHistory {
            derived: Some(std::sync::Arc::new(DerivedFields {
                params: e.params,
                extension: e.extension.clone(),
                title: e.title.clone(),
                cookies: e.cookies.clone(),
                mime: row.mime,
                content_type: row.content_type(),
                resp_len: e.resp_len,
                mark: row.mark(),
            })),
            ..Self::from_entry(&e)
        }
    }

    /// The history item back, with the derived columns recomputed.
    pub fn to_entry(&self) -> crate::net::HistEntry {
        let mut e = crate::net::HistEntry {
            id: self.id,
            ts: self.timestamp,
            method: self.method.clone(),
            host: self.host.clone(),
            port: self.port,
            https: self.https,
            path: self.path.clone(),
            status: self.status.clone(),
            // One in a project file is not read for it.
            resp_len: match (&self.response, &self.derived) {
                (Some(resp), Some(known)) if resp.filed_as().is_some() => known.resp_len,
                (Some(resp), _) => resp.len(),
                (None, _) => 0,
            },
            req_raw: self.request.clone(),
            resp_raw: self.response.clone(),
            note: self.note.clone(),
            highlight: self.highlight,
            item_uuid: self.item_uuid.clone(),
            edited: self.edited,
            ip: self.ip.clone(),
            listener_port: self.listener_port,
            orig_req: self.original_request.clone(),
            orig_resp: self.original_response.clone(),
            timing: self.timing,
            source: self.source,
            ..Default::default()
        };
        if let Some(known) = &self.derived {
            e.params = known.params;
            e.extension.clone_from(&known.extension);
            e.title.clone_from(&known.title);
            e.cookies.clone_from(&known.cookies);
            if let Some(response) = &e.resp_raw {
                e.mime_memo = webprobe_support::hist::MimeMemo::known(response, known.mime);
            }
            return e;
        }
        let (params, extension, title, cookies) = crate::net::derive_history_fields(&e);
        e.params = params;
        e.extension = extension;
        e.title = title;
        e.cookies = cookies;
        // The MIME type too, while the project is being read (off the UI
        // thread for a start-up restore): the history table needs it for
        // every row before it can show its first frame.
        crate::net::burp_mime_of(&e);
        e
    }
}

impl ProjectIssue {
    pub fn from_issue(i: &webprobe_support::issues::ScanIssue) -> Self {
        ProjectIssue {
            id: i.id,
            severity: i.sev.clone(),
            name: i.name.clone(),
            host: i.host.clone(),
            path: i.path.clone(),
            detail: i.detail.clone(),
            false_positive: i.false_positive,
            confidence: i.confidence.clone(),
            timestamp: i.ts,
            type_id: i.type_id,
            evidence: i
                .evidence
                .iter()
                .map(|e| ProjectEvidence {
                    request_marks: e.request_marks.clone(),
                    response_marks: e.response_marks.clone(),
                    ..ProjectEvidence::encode(&e.request, e.response.as_deref())
                })
                .collect(),
            ident: i.ident.clone(),
            insertion_point: i.insertion_point.clone(),
        }
    }

    pub fn to_issue(&self) -> webprobe_support::issues::ScanIssue {
        webprobe_support::issues::ScanIssue {
            base_url: None,
            id: self.id,
            sev: self.severity.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            detail: self.detail.clone(),
            false_positive: self.false_positive,
            confidence: self.confidence.clone(),
            ts: self.timestamp,
            type_id: self.type_id,
            evidence: self
                .evidence
                .iter()
                .filter_map(|e| e.decode().map(|m| (m, e)))
                .map(|((req, resp), e)| {
                    webprobe_support::issues::ScanEvidence::new(&req, resp.as_deref())
                        .marked(&e.request_marks, &e.response_marks)
                })
                .collect(),
            ident: self.ident.clone(),
            insertion_point: self.insertion_point.clone(),
        }
    }
}

/// The settings of a project without its data: what "Export settings"
/// writes. Rules, scope, session handling, listeners, scan and proxy options,
/// appearance, macros and live tasks: what [`apply_settings`] takes from a
/// file. Everything else is left out, so a list of project content added
/// later is not written by mistake.
pub fn settings_only(data: &ProjectData) -> ProjectData {
    let mut out = apply_settings(&ProjectData::default(), data);
    // Where a live task has been is traffic.
    for task in &mut out.tasks.live_tasks {
        task.taken.clear();
    }
    ProjectData {
        version: data.version,
        version_floor: data.version_floor,
        saved_at: data.saved_at,
        ..out
    }
}

/// `current` with its settings replaced by those in `settings` ("Import
/// settings"): the project's data, layout and stored cookies are kept. This is
/// the one list of what a setting is. Tasks are project content too: a scan
/// stays, and live tasks give way only to those of a file that has some.
pub fn apply_settings(current: &ProjectData, settings: &ProjectData) -> ProjectData {
    let cookies = current
        .cookie_jar
        .as_ref()
        .map(|j| j.cookies.clone())
        .unwrap_or_default();
    let cookie_jar = match (&settings.cookie_jar, cookies.is_empty()) {
        (Some(j), _) => Some(ProjectCookieJar {
            cookies,
            ..j.clone()
        }),
        (None, false) => Some(ProjectCookieJar {
            cookies,
            update_from: vec!["Proxy".into()],
            apply_to: vec!["Scanner".into()],
        }),
        (None, true) => None,
    };
    ProjectData {
        appearance: settings.appearance.clone(),
        match_request: settings.match_request.clone(),
        match_response: settings.match_response.clone(),
        scope: settings.scope.clone(),
        scope_advanced_mode: settings.scope_advanced_mode,
        scope_advanced: settings.scope_advanced.clone(),
        out_of_scope_requests: settings.out_of_scope_requests.clone(),
        session_rules: settings.session_rules.clone(),
        cookie_jar,
        intercept_rules: settings.intercept_rules.clone(),
        macros: settings.macros.clone(),
        collaborator: ProjectCollaborator {
            payloads: current.collaborator.payloads.clone(),
            interactions: current.collaborator.interactions.clone(),
            callbacks: current.collaborator.callbacks.clone(),
            ..settings.collaborator.clone()
        },
        upstream: settings.upstream.clone(),
        upstream_rules: settings.upstream_rules.clone(),
        connection_timeouts: settings.connection_timeouts,
        hostname_resolution: settings.hostname_resolution.clone(),
        traffic_logging: settings.traffic_logging.clone(),
        platform_authentication: settings.platform_authentication.clone(),
        tls_negotiation: settings.tls_negotiation.clone(),
        network: settings.network.clone(),
        listener_port: settings.listener_port,
        scanner: settings.scanner.clone(),
        proxy: settings.proxy.clone(),
        tasks: ProjectTasks {
            scans: current.tasks.scans.clone(),
            live_tasks: if settings.tasks.live_tasks.is_empty() {
                current.tasks.live_tasks.clone()
            } else {
                settings.tasks.live_tasks.clone()
            },
            ..settings.tasks
        },
        tool_settings: settings.tool_settings.clone(),
        repeater_options: settings.repeater_options,
        intruder_close: settings.intruder_close,
        ..current.clone()
    }
}

/// `current` with every setting back at its default ("Restore defaults").
/// The listening port is kept: restoring defaults should not move the proxy
/// out from under a configured browser.
pub fn with_default_settings(current: &ProjectData) -> ProjectData {
    let defaults = ProjectData {
        listener_port: current.listener_port,
        ..ProjectData::default()
    };
    apply_settings(current, &defaults)
}

/// A settings page whose values can be put back to their defaults on
/// their own (the per-page "Restore defaults").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsSection {
    Appearance,
    /// Listeners, interception rules, match and replace, WebSocket options.
    Proxy,
    /// Session handling rules, macros and the cookie jar's tool scopes
    /// (stored cookies are data and stay).
    Sessions,
    Scope,
    /// Server, poll interval and retention (payloads and interactions stay).
    Collaborator,
    /// Scanner configuration and the live audit / crawl switches (queued
    /// scans stay).
    Tasks,
    /// Upstream proxy servers.
    Network,
}

/// `current` with one settings page back at its defaults; everything else,
/// and the listening port, unchanged.
pub fn with_section_defaults(current: &ProjectData, section: SettingsSection) -> ProjectData {
    let d = ProjectData::default();
    let mut out = current.clone();
    match section {
        SettingsSection::Appearance => out.appearance = d.appearance,
        SettingsSection::Proxy => {
            out.match_request = d.match_request;
            out.match_response = d.match_response;
            out.intercept_rules = d.intercept_rules;
            out.proxy = d.proxy;
        }
        SettingsSection::Sessions => {
            out.session_rules = d.session_rules;
            out.macros = d.macros;
            let cookies = current
                .cookie_jar
                .as_ref()
                .map(|j| j.cookies.clone())
                .unwrap_or_default();
            out.cookie_jar = (!cookies.is_empty()).then(|| ProjectCookieJar {
                cookies,
                update_from: vec!["Proxy".into()],
                apply_to: vec!["Scanner".into()],
            });
        }
        SettingsSection::Scope => {
            out.scope = d.scope;
            out.scope_advanced_mode = d.scope_advanced_mode;
            out.scope_advanced = d.scope_advanced;
        }
        SettingsSection::Collaborator => {
            out.collaborator.server = None;
            out.collaborator.poll_secs = None;
            out.collaborator.retention_secs = None;
            out.tool_settings.collaborator_poll_http = d.tool_settings.collaborator_poll_http;
            out.tool_settings.collaborator_polling_location =
                d.tool_settings.collaborator_polling_location;
            out.tool_settings.collaborator_off = d.tool_settings.collaborator_off;
        }
        SettingsSection::Tasks => {
            out.scanner = d.scanner;
            out.tool_settings.pause_new_tasks = d.tool_settings.pause_new_tasks;
            out.tasks = ProjectTasks {
                scans: current.tasks.scans.clone(),
                // Restoring the task settings keeps the tasks themselves.
                live_tasks: current.tasks.live_tasks.clone(),
                ..d.tasks
            };
        }
        SettingsSection::Network => {
            out.upstream = d.upstream;
            out.upstream_rules = d.upstream_rules;
            out.proxy.client_certificates = d.proxy.client_certificates;
            out.proxy.embed_client_keys = d.proxy.embed_client_keys;
            // The rest of the Network pages: timeouts, hostname
            // overrides, platform credentials and TLS negotiation.
            out.connection_timeouts = d.connection_timeouts;
            out.hostname_resolution = d.hostname_resolution;
            out.platform_authentication = d.platform_authentication;
            out.tls_negotiation = d.tls_negotiation;
            out.network = d.network;
        }
    }
    out
}

/// The entries of Project > Project settings > Restore defaults, one per
/// tool as Burp groups them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectReset {
    All,
    Target,
    Proxy,
    Repeater,
    Sequencer,
    Logger,
    /// Every project setting that belongs to none of the tools above.
    Other,
}

impl ProjectReset {
    /// Whether this entry covers the settings of `part`.
    pub fn covers(self, part: ProjectReset) -> bool {
        self == ProjectReset::All || self == part
    }
}

/// `current` with the project settings of one tool back at their defaults.
/// Data, appearance (a user setting) and the listening port are kept. The
/// Sequencer's and the Logger's options are not applied from a project by a
/// settings install, so the front end resets those on its live state.
pub fn with_project_reset(current: &ProjectData, reset: ProjectReset) -> ProjectData {
    let mut out = current.clone();
    if reset.covers(ProjectReset::Target) {
        out = with_section_defaults(&out, SettingsSection::Scope);
    }
    if reset.covers(ProjectReset::Proxy) {
        let kept = out.proxy.clone();
        out = with_section_defaults(&out, SettingsSection::Proxy);
        // These share the proxy block of the file, but Burp keeps them
        // under Network and HTTP: "Other project settings".
        out.proxy.client_certificates = kept.client_certificates;
        out.proxy.embed_client_keys = kept.embed_client_keys;
        out.proxy.streaming_responses = kept.streaming_responses;
        out.proxy.http2_enabled = kept.http2_enabled;
        out.proxy.http1_keep_alive = kept.http1_keep_alive;
        out.proxy.http3 = kept.http3;
        out.proxy.redirections = kept.redirections;
        out.tool_settings.match_replace_expand_tags = false;
    }
    if reset.covers(ProjectReset::Repeater) {
        out.repeater_options = None;
        out.tool_settings.default_tab_group = String::new();
        out.tool_settings.repeater_expand_tags = false;
    }
    if reset.covers(ProjectReset::Sequencer) {
        let d = crate::tool_settings::ToolSettings::default();
        out.tool_settings.capture_threads = d.capture_threads;
        out.tool_settings.capture_throttle_ms = d.capture_throttle_ms;
        out.tool_settings.max_length_deviation = d.max_length_deviation;
    }
    if reset.covers(ProjectReset::Other) {
        out.tool_settings.intruder_expand_tags = false;
        out.tool_settings.session_rules_expand_tags = false;
        for section in [
            SettingsSection::Sessions,
            SettingsSection::Network,
            SettingsSection::Collaborator,
            SettingsSection::Tasks,
        ] {
            out = with_section_defaults(&out, section);
        }
        let d = ProjectData::default();
        out.proxy.streaming_responses = d.proxy.streaming_responses;
        out.proxy.http2_enabled = d.proxy.http2_enabled;
        out.proxy.http1_keep_alive = d.proxy.http1_keep_alive;
        out.proxy.http3 = d.proxy.http3;
        out.proxy.redirections = d.proxy.redirections;
        out.out_of_scope_requests = d.out_of_scope_requests;
        out.traffic_logging = d.traffic_logging;
        out.intruder_close = d.intruder_close;
        out.tool_settings.browser_without_sandbox = false;
        out.tool_settings.browser_disable_gpu = false;
        out.tool_settings.keep_interim_responses = true;
    }
    out
}

/// Serialize `data` as a project document and atomically replace `path`.
///
/// The destination is only touched after serialization succeeds. The target
/// is written through a uniquely named file in the same directory, flushed,
/// and then renamed into place, so a failed write leaves the previous project
/// intact.
pub fn save(path: &Path, data: &ProjectData) -> Result<(), ProjectError> {
    save_impl(path, data, false)
}

/// [`save`] to the new file `path` for a backup, of the project at `from` when
/// all of it is in `data`: of a database, most is copied from there.
fn save_backup(from: Option<&Path>, path: &Path, data: &ProjectData) -> Result<(), ProjectError> {
    if !db::is_db_path(path) {
        return save(path, data);
    }
    hold::check_save(path)?;
    if let Some(rows) = &data.history.session {
        rows.read_in()
            .map_err(|e| ProjectError::Unreadable { reason: e.0 })?;
    }
    db::save_over_copy(from.filter(|from| db::is_db_path(from)), path, data)
}

/// Atomically install a new project without replacing an existing path. This
/// is suitable for headless output, which does not restore the other project
/// sections. Even a file created after an initial existence check is safe.
pub fn save_new(path: &Path, data: &ProjectData) -> Result<(), ProjectError> {
    save_impl(path, data, true)
}

/// Whether a written project is past the size `load` accepts.
fn written_too_large(len: u64) -> bool {
    len > MAX_PROJECT_FILE_BYTES
}

fn save_impl(path: &Path, data: &ProjectData, new_only: bool) -> Result<(), ProjectError> {
    hold::check_save(path)?;
    // What is still being read of a project just opened is not left out.
    if let Some(rows) = &data.history.session {
        rows.read_in()
            .map_err(|e| ProjectError::Unreadable { reason: e.0 })?;
    }
    if db::is_db_path(path) {
        return db::save(path, data, new_only);
    }
    let temporary = temporary_path(path)?;
    // First run: the default project lives in the per-user data directory,
    // which does not exist yet. Create it so autosave works instead of
    // failing with "No such file or directory" on every tick.
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty())
        && !dir.exists()
    {
        let _ = std::fs::create_dir_all(dir);
    }
    // The temp file is deleted only after create_new succeeds; a failing open
    // must not remove an unrelated file that blocked the unique name.
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
    {
        Ok(file) => file,
        Err(source) => {
            return Err(ProjectError::CreateTemporary {
                path: temporary.clone(),
                source,
            });
        }
    };

    // The replacement keeps the project's permissions: a file the user made
    // private (0600) must not become world-readable on the next save.
    // A new project is private from its first save: it holds captured
    // traffic, cookies and findings.
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = file.set_permissions(meta.permissions());
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                drop(file);
                let _ = files::remove(&temporary);
                return Err(ProjectError::CreateTemporary {
                    path: temporary.clone(),
                    source,
                });
            }
        }
    }
    // Streamed: the document is never held in memory as a whole (bodies
    // are written from their handles one history item at a time).
    let written = (|| -> std::io::Result<()> {
        let mut w = std::io::BufWriter::with_capacity(1 << 20, &file);
        let normalized = normalized_for_write(data);
        let normalized = normalized.as_ref().unwrap_or(data);
        w.write_all(header_line(normalized.version).as_bytes())?;
        serde_json::to_writer_pretty(&mut w, normalized)
            .map_err(|err| std::io::Error::other(format!("cannot serialize project: {err}")))?;
        w.write_all(b"\n")?;
        w.flush()?;
        drop(w);
        file.sync_all()
    })();
    if let Err(source) = written {
        let _ = files::remove(&temporary);
        return Err(ProjectError::WriteTemporary {
            path: temporary.clone(),
            source,
        });
    }
    // A file `load` would refuse must not replace one it can open (#942
    // review: kept originals make history larger).
    if file
        .metadata()
        .is_ok_and(|meta| written_too_large(meta.len()))
    {
        drop(file);
        let _ = files::remove(&temporary);
        return Err(ProjectError::TooLarge {
            path: path.to_path_buf(),
            max: MAX_PROJECT_FILE_BYTES,
        });
    }

    // The temporary file is on the same filesystem as the destination.
    // Ordinary saves replace by rename.
    let installed = if new_only {
        files::place(&temporary, path)
    } else {
        files::replace(&temporary, path)
    };
    if let Err(source) = installed {
        let _ = files::remove(&temporary);
        return Err(ProjectError::Replace {
            path: path.to_path_buf(),
            source,
        });
    }
    if new_only {
        let _ = files::remove(&temporary);
    }

    // Persist the directory entry too; best effort, the file data is already
    // durable and a failure here must not turn a good save into an error.
    sync_parent(path);
    Ok(())
}

/// Project saves off the UI thread (N-06). The UI takes a snapshot, which is
/// cheap now that message bodies are shared handles, and one worker thread
/// writes the queue in order. A newer snapshot for a path that is still
/// waiting replaces it (only the latest state of a file is written); saves
/// to different files are never merged. `wait_for_saves` blocks until the
/// worker is idle (exit, tests).
pub type SaveDone = Box<dyn FnOnce(Result<(), ProjectError>) + Send>;

/// Makes the data to save, on the save worker.
pub type SaveData = Box<dyn FnOnce() -> ProjectData + Send>;

struct Saver {
    pending: std::collections::VecDeque<SaveJob>,
    busy: bool,
}

struct SaveJob {
    path: std::path::PathBuf,
    kind: SaveKind,
    data: SaveData,
    done: SaveDone,
}

enum SaveKind {
    Project,
    /// Of the project in this file ([`backup_in_background`]).
    Backup(Option<std::path::PathBuf>),
}

fn saver() -> &'static (webprobe_support::sync::Mutex<Saver>, std::sync::Condvar) {
    static S: std::sync::OnceLock<(webprobe_support::sync::Mutex<Saver>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    S.get_or_init(|| {
        (
            webprobe_support::sync::Mutex::new(Saver {
                pending: Default::default(),
                busy: false,
            }),
            std::sync::Condvar::new(),
        )
    })
}

/// One queued save, isolated: a panic in serialization or in `done` is
/// reported as an error and never takes the worker down.
fn run_save(job: SaveJob) {
    let SaveJob {
        path,
        kind,
        data,
        done,
    } = job;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &kind {
        SaveKind::Project => save(&path, &data()),
        SaveKind::Backup(project) => save_backup(project.as_deref(), &path, &data()),
    }))
    .unwrap_or_else(|_| Err(ProjectError::SavePanicked { path: path.clone() }));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| done(result)));
}

/// Queue `data` to be written to `path`; `done` runs on the worker with the
/// result. A snapshot for the same path still waiting is replaced (its
/// `done` is dropped).
pub fn save_in_background(path: std::path::PathBuf, data: ProjectData, done: SaveDone) {
    save_made_in_background(path, Box::new(move || data), done);
}

/// [`save_in_background`] of data still to be put together, which for a
/// long history takes longer than a frame.
pub fn save_made_in_background(path: std::path::PathBuf, data: SaveData, done: SaveDone) {
    queue_save(SaveJob {
        path,
        kind: SaveKind::Project,
        data,
        done,
    });
}

/// [`save_made_in_background`] of a backup to the new file `path`. `project` is
/// the file of the project when `data` makes all of it: that is copied then.
/// None when `data` leaves something out, which must not be in the backup.
pub fn backup_in_background(
    project: Option<std::path::PathBuf>,
    path: std::path::PathBuf,
    data: SaveData,
    done: SaveDone,
) {
    queue_save(SaveJob {
        path,
        kind: SaveKind::Backup(project),
        data,
        done,
    });
}

fn queue_save(job: SaveJob) {
    let (lock, cv) = saver();
    let mut s = lock.lock();
    if let Some(slot) = s
        .pending
        .iter_mut()
        .find(|waiting| waiting.path == job.path)
    {
        *slot = job;
    } else {
        s.pending.push_back(job);
    }
    if s.busy {
        return;
    }
    s.busy = true;
    drop(s);
    let worker = move || {
        // Only on a panic: clear `busy` so later saves start a new worker.
        // The normal exit clears it under the same lock that saw the queue
        // empty, so a save queued in between is never stranded.
        struct OnPanic;
        impl Drop for OnPanic {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    let (lock, cv) = saver();
                    let mut s = lock.lock();
                    s.busy = false;
                    cv.notify_all();
                }
            }
        }
        let _guard = OnPanic;
        loop {
            let job = {
                let mut s = lock.lock();
                match s.pending.pop_front() {
                    Some(job) => job,
                    None => {
                        s.busy = false;
                        cv.notify_all();
                        return;
                    }
                }
            };
            run_save(job);
        }
    };
    if let Err(_e) = webprobe_support::util::try_spawn_named("project-save", worker) {
        // No thread: save on this one rather than lose the snapshot.
        tracing::warn!(target: "webprobe", event_code = "project.save.thread_failed", "Project-save worker unavailable; saving inline");
        loop {
            let job = lock.lock().pending.pop_front();
            match job {
                Some(job) => run_save(job),
                None => break,
            }
        }
        let mut s = lock.lock();
        s.busy = false;
        cv.notify_all();
    }
}

/// Block until no save is queued or running.
pub fn wait_for_saves() {
    let (lock, cv) = saver();
    let mut s = lock.lock();
    while s.busy {
        s = cv.wait(s).unwrap_or_else(|p| p.into_inner());
    }
}

/// Read and validate a project file, with what a session that was killed
/// had recorded since its last save ([`recovery_log`]).
///
/// Every message is read and checked. A session opens its project with
/// [`open`].
pub fn load(path: &Path) -> Result<ProjectData, ProjectError> {
    with_recovery(path, load_file(path))
}

/// [`load`] for a session: of a database that a build with an index saved,
/// the messages stay in the file and are read when they are asked for
/// (DL-6). A project another WebProbe has open is read whole, and saves of this
/// one to it are refused ([`hold`]).
pub fn open(path: &Path) -> Result<ProjectData, ProjectError> {
    // A database under another name than .wpdb is saved as JSON, which replaces
    // the file. It is not kept open: Windows does not replace an open file.
    let in_place = db::is_db_path(path) && db::is_db_file(path);
    if !hold::may_open(path) || !in_place || recovery_log::is_open_elsewhere(path) {
        return load(path);
    }
    with_recovery(path, db::open(path))
}

/// `read` from the file at `path`, with what its recovery log adds.
fn with_recovery(
    path: &Path,
    read: Result<ProjectData, ProjectError>,
) -> Result<ProjectData, ProjectError> {
    match read {
        Ok(data) => Ok(recovery_log::recover(path, data).0),
        // Killed before the first save, or while it ran: the file is empty then.
        Err(e)
            if recovery_log::exists(path)
                && std::fs::metadata(path).map_or(true, |file| file.len() == 0) =>
        {
            let blank = ProjectData {
                project_id: String::new(),
                ..ProjectData::new_project()
            };
            match recovery_log::recover(path, blank) {
                (data, true) => Ok(data),
                _ => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// [`load`] without the recovery log.
fn load_file(path: &Path) -> Result<ProjectData, ProjectError> {
    if db::is_db_file(path) {
        return db::load(path);
    }
    let file = std::fs::File::open(path).map_err(|source| ProjectError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let len = file
        .metadata()
        .map_err(|source| ProjectError::Read {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if len > MAX_PROJECT_FILE_BYTES {
        return Err(ProjectError::TooLarge {
            path: path.to_path_buf(),
            max: MAX_PROJECT_FILE_BYTES,
        });
    }
    if len == 0 {
        return decode(b"", &path.display().to_string());
    }
    // Mapped, not read: the file's pages are page cache the kernel can drop,
    // and history bodies go straight to the body store while parsing
    // (HistoryRead), so a large project is not held twice.
    // SAFETY: saves replace the file by rename, so this inode is not
    // modified while it is mapped.
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|source| ProjectError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    decode(&map, &path.display().to_string())
}

/// Render a project document as a string (header plus JSON), for tests and
/// clipboard export.
/// AR-02: what the engine itself holds, as project data: proxy history,
/// scanner issues, the crawled site map and its links, WebSocket history
/// and the cookie jar. The desktop adds its own state (tabs, settings,
/// layout) on top; a headless run has nothing more to add.
pub fn capture_engine(shared: &crate::net::Shared) -> ProjectData {
    let websockets: Vec<ProjectWebsocket> = shared
        .ws
        .history
        .every_row()
        .iter()
        .map(|e| ProjectWebsocket::from_entry(e))
        .collect();
    let websocket_services = ws_services_of(
        &shared.ws.known_services(),
        &shared.ws.known_listeners(),
        &websockets,
    );
    let logger_rules = (*crate::net::log_store(shared).lock().rules).clone();
    let history = HistoryItems::of_session(shared.history.shot());
    ProjectData {
        interim_responses: ProjectInterim::of_items(&crate::net::interim::all(shared), &history),
        history,
        issues: shared
            .issues
            .snapshot()
            .iter()
            .map(ProjectIssue::from_issue)
            .collect(),
        audit_log: ProjectAuditLogEntry::capture(shared),
        crawl_items: (shared.crawl.items.shot().rows())
            .map(|row| ProjectHistory::from_row(&row))
            .collect(),
        site_links: shared.crawl.links.lock().iter().cloned().collect(),
        site_forms: shared.crawl.forms.lock().iter().cloned().collect(),
        crawled_pages: (crate::crawled_pages::all(shared).iter())
            .map(|page| (**page).clone())
            .collect(),
        websockets,
        websocket_services,
        websocket_annotations: ProjectWsAnnotation::capture(shared),
        cookie_jar: Some(ProjectCookieJar::from_jar(
            &shared.session.cookie_jar.lock(),
        )),
        api_client: (*crate::api_client::current(shared)).clone(),
        logger_filter: ProjectLoggerFilter {
            rules: logger_rules,
            ..Default::default()
        },
        jwt_keys: (*crate::jwt_keys::current(shared)).clone(),
        collaborator: ProjectCollaborator {
            callbacks: callbacks::capture(shared),
            ..Default::default()
        },
        sensitive: (*crate::sensitive::current(shared)).clone(),
        authz: (*crate::authz::current(shared)).clone(),
        tool_settings: crate::tool_settings::get(shared),
        burp_origin: crate::burp_origin::origin(shared),
        kept: kept::of(shared).to_vec(),
        repeaters: session_tools::repeaters_of(shared, true),
        organizer: session_tools::organizer_of(shared),
        organizer_collections: session_tools::collections_of(shared),
        ..Default::default()
    }
}

/// A headless run over an opened project: what `capture_engine` holds
/// replaces those lists in `base`, and everything else the project had (its
/// settings, Repeater tabs, Organizer, layout) is kept as it was loaded.
/// The client-certificate keys follow the desktop's rule (#571, #698 a):
/// without the opt-in no private key goes into the file.
pub fn capture_engine_over(shared: &crate::net::Shared, base: ProjectData) -> ProjectData {
    let now = capture_engine(shared);
    let (repeaters, repeater_groups) = session_tools::over(now.repeaters, &base);
    let mut out = ProjectData {
        repeaters,
        repeater_groups,
        organizer: now.organizer,
        organizer_collections: now.organizer_collections,
        history: now.history,
        interim_responses: now.interim_responses,
        issues: now.issues,
        audit_log: now.audit_log,
        crawl_items: now.crawl_items,
        site_links: now.site_links,
        site_forms: now.site_forms,
        crawled_pages: now.crawled_pages,
        websockets: now.websockets,
        websocket_services: now.websocket_services,
        websocket_annotations: now.websocket_annotations,
        cookie_jar: now.cookie_jar,
        api_client: now.api_client,
        burp_origin: now.burp_origin.or_else(|| base.burp_origin.clone()),
        kept: if now.kept.is_empty() {
            base.kept.clone()
        } else {
            now.kept
        },
        logger_filter: ProjectLoggerFilter {
            rules: now.logger_filter.rules,
            ..base.logger_filter.clone()
        },
        jwt_keys: now.jwt_keys,
        collaborator: ProjectCollaborator {
            // With no server saved yet, the newest session's, so that
            // `--collaborator-from-project` finds it.
            server: (base.collaborator.server.clone())
                .or_else(|| (now.collaborator.callbacks.last()).map(|c| c.server.clone())),
            callbacks: now.collaborator.callbacks,
            ..base.collaborator.clone()
        },
        sensitive: now.sensitive,
        authz: now.authz,
        // #642: the id in force (an older file's migrated id included).
        project_id: crate::ext_calls::project_id(shared),
        ..base
    };
    // The network settings in force, which `--config-file` may have set
    // over the project's (or with no project): as in the desktop, the
    // file keeps what the run used. Traffic logging is left as loaded: a
    // project's log files are not put in force when it opens.
    let timeouts = webprobe_support::dns::project_timeouts();
    out.connection_timeouts =
        (timeouts != webprobe_support::dns::Timeouts::default()).then_some(timeouts);
    out.hostname_resolution = webprobe_support::dns::hostname_overrides();
    let auth = crate::net::platform_auth::settings(shared);
    out.platform_authentication = (auth != Default::default()).then_some(auth);
    let negotiation = crate::net::tls_negotiation(shared);
    out.tls_negotiation = (!negotiation.is_default()).then_some(negotiation);
    let network = crate::net::network_options(shared);
    out.network = (!network.is_default()).then_some(network);
    // The tool settings in force: `--config-file` may have set them.
    out.tool_settings = now.tool_settings;
    // Hosts the run added to TLS pass through after a client refused the
    // certificate are kept, as the desktop keeps them.
    if crate::net::incoming_request_edits(shared).tls_pass_through_auto_add {
        out.proxy.tls_pass_through = shared.egress.tls_bypass.lock().clone();
    }
    // #1666: whether the run listed its scanner and crawler requests in
    // history (`--scanner-history` over the project's setting), so the
    // file's switch agrees with the rows it holds.
    out.proxy.incoming_request_edits.tool_requests_in_history =
        crate::net::incoming_request_edits(shared).tool_requests_in_history;
    if !out.proxy.embed_client_keys {
        for c in &mut out.proxy.client_certificates {
            c.certificate_pem = strip_private_keys(&c.certificate_pem);
            c.key_pem.clear();
        }
    }
    // The format it will be written in, so a save needs no normalized copy.
    out.version = written_version(&out);
    out
}

/// The project settings the engine itself acts on, put into `shared`:
/// match and replace, scope, the cookie jar, session handling rules and
/// macros, upstream proxies, the scanner's configuration, and the proxy's
/// connection, streaming, TLS pass-through and WebSocket rules. The desktop
/// app and the headless binary both restore them through here; listeners,
/// interception and everything a window shows are the caller's. Returns the
/// one read of the project's client-certificate key files (#698 i), for the
/// open notes of [`notes_for_client_cert_load`].
pub fn apply_engine_settings(shared: &crate::net::Shared, data: &ProjectData) -> ClientCertLoad {
    use std::sync::atomic::Ordering;
    let rules_of = |list: &[ProjectRule], kind: &str| {
        std::sync::Arc::new(webprobe_analysis::rules::CompiledMrRules::new(
            list.iter()
                .filter(|r| r.kind == kind)
                .map(ProjectRule::to_rule)
                .collect(),
        ))
    };
    // #939: the scope-only flag first, so the new rules never run under the
    // previous project's setting.
    crate::net::set_mr_in_scope_only(shared, data.proxy.match_replace_disable_out_of_scope);
    crate::net::set_out_of_scope_requests(
        shared,
        data.out_of_scope_requests
            .as_ref()
            .map(ProjectOutOfScope::to_setting)
            .unwrap_or_default(),
    );
    webprobe_support::dns::set_project_timeouts(data.connection_timeouts.unwrap_or_default());
    webprobe_support::dns::set_hostname_overrides(data.hostname_resolution.clone());
    // The log files a project names are not written to: opening
    // someone else's project must not start copying traffic (credentials
    // included) to paths that file chose. The settings page, an options
    // import in the desktop app and --config-file put logging in force.
    crate::traffic_log::set(shared, Default::default());
    if data.traffic_logging.as_ref().is_some_and(|l| !l.is_empty()) {
        shared.log(
            "this project names traffic log files; logging stays off until it is set in Settings > Project > Logging or by --config-file",
        );
    }
    crate::net::platform_auth::set(
        shared,
        data.platform_authentication.clone().unwrap_or_default(),
    );
    // Before the negotiation settings, whose verifying config reads the roots.
    for note in crate::net::set_network_options(shared, data.network.clone().unwrap_or_default()) {
        shared.log(&note);
    }
    // Settings this build cannot honour leave the defaults in force.
    if let Some(e) = crate::net::restore_tls_negotiation(
        shared,
        data.tls_negotiation.clone().unwrap_or_default(),
    ) {
        shared.log(&format!(
            "TLS negotiation: {e}; all supported protocols and ciphers are offered, the project's certificate verification setting is kept"
        ));
    }
    *shared.mr.request.lock() = rules_of(&data.match_request, "request");
    *shared.mr.response.lock() = rules_of(&data.match_response, "response");
    *shared.scope.lock() = crate::net::ScopeRules::with_advanced(
        data.scope
            .iter()
            .map(|s| crate::net::ScopeRule {
                enabled: s.enabled,
                include: s.include,
                pattern: s.pattern.clone(),
                is_regex: s.is_regex,
            })
            .collect(),
        data.scope_advanced
            .iter()
            .map(ProjectAdvancedScope::to_rule)
            .collect(),
        data.scope_advanced_mode,
    );
    crate::net::log_store(shared).lock().rules =
        std::sync::Arc::new(data.logger_filter.rules.clone());
    *shared.session.cookie_jar.lock() = data
        .cookie_jar
        .as_ref()
        .map(|j| j.to_jar())
        .unwrap_or_default();
    *shared.session.rules.lock() = data
        .session_rules
        .iter()
        .map(ProjectSessionRule::to_rule)
        .collect();
    shared.session.forget_checks();
    *shared.session.macros.lock() = data
        .macros
        .iter()
        .map(|m| crate::net::Macro {
            name: m.name.clone(),
            request: m.request.clone(),
        })
        .collect();
    *shared.egress.upstream.lock() = data.upstream.clone();
    *shared.egress.rules.lock() = data.upstream_rules.clone();
    let s = &data.scanner;
    *crate::scan_config::shared_config(shared).lock() =
        crate::scan_config::ScanConfig::from_saved(s);
    shared
        .scan_cfg
        .speed
        .store(s.speed.min(2), Ordering::SeqCst);
    shared
        .scan_cfg
        .accuracy
        .store(s.accuracy.min(2), Ordering::SeqCst);
    shared
        .scan_cfg
        .extra_checks
        .store(s.extra_checks, Ordering::SeqCst);
    shared.scan_cfg.concurrency.store(
        s.concurrency
            .unwrap_or(crate::net::DEFAULT_SCAN_CONCURRENCY)
            .clamp(1, crate::net::MAX_SCAN_CONCURRENCY),
        Ordering::SeqCst,
    );
    crate::resource_pool::pool_state(shared)
        .set_options(s.resource_pool.clone().unwrap_or_default());
    *shared.streaming().lock() = data.proxy.streaming_responses.clone();
    crate::scan_config::apply_http_options(
        shared,
        &crate::burp_config::HttpOptions {
            http2_enabled: data.proxy.http2_enabled,
            keep_alive: data.proxy.http1_keep_alive,
        },
    );
    *shared.ws.rules.lock() =
        webprobe_session::ws_rules::CompiledWsRules::new(data.proxy.ws_match_replace_rules.clone());
    shared.ws.rules_in_scope_only.store(
        data.proxy.ws_match_replace_disable_out_of_scope,
        Ordering::SeqCst,
    );
    shared
        .ws
        .strip_extensions
        .store(data.proxy.strip_sec_websocket_extensions, Ordering::SeqCst);
    crate::net::set_response_modification(shared, data.proxy.response_modification);
    crate::net::set_incoming_request_edits(shared, data.proxy.incoming_request_edits);
    crate::tool_settings::set(shared, data.tool_settings.clone());
    crate::net::set_redirections(shared, data.proxy.redirections);
    *shared.egress.tls_bypass.lock() = data.proxy.tls_pass_through.clone();
    shared
        .egress
        .embed_client_keys
        .store(data.proxy.embed_client_keys, Ordering::SeqCst);
    // #698 i: the one read of the project's key files serves the rules and
    // the open notes alike, so the two can never disagree.
    let key_store = crate::keystore::key_store();
    let client_certs = load_client_certificates(
        &data.proxy.client_certificates,
        data.proxy.embed_client_keys,
        &*key_store,
    );
    *shared.egress.client_certs.lock() = client_certs.rules.clone();
    shared
        .crawl
        .capture
        .store(data.tasks.live_passive_crawl, Ordering::SeqCst);
    crate::net::live_tasks(shared).replace_all(data.tasks.live_tasks.clone());
    shared
        .scan_cfg
        .enabled
        .store(data.tasks.live_audit, Ordering::SeqCst);
    client_certs
}

/// The lists `capture_engine` saves, put back: proxy history, issues, the
/// crawled site map and WebSocket history. Ids handed out afterwards start
/// above the restored ones.
pub fn apply_engine_content(shared: &crate::net::Shared, data: &ProjectData) {
    apply_engine_traffic(shared, data);
    session_tools::replace(shared, data);
}

/// [`apply_engine_content`] without the Repeater tabs and Organizer items:
/// the session keeps its own.
pub(crate) fn apply_engine_traffic(shared: &crate::net::Shared, data: &ProjectData) {
    shared.history.replace_with(prepare_history(data));
    ProjectInterim::restore(shared, &data.interim_responses);
    // #1479: the live crawl's record, queue, counters and log were the
    // replaced history's.
    shared.crawl.reset_for_project();
    *shared.issues.lock() = data.issues.iter().map(ProjectIssue::to_issue).collect();
    ProjectAuditLogEntry::restore(shared, &data.audit_log);
    crate::api_client::replace(shared, data.api_client.clone());
    crate::burp_origin::set_origin(shared, data.burp_origin.clone());
    kept::replace(shared, data.kept.clone());
    crate::jwt_keys::replace(shared, data.jwt_keys.clone());
    callbacks::restore(shared, &data.collaborator.callbacks);
    crate::sensitive::replace(shared, data.sensitive.clone());
    crate::authz::replace(shared, data.authz.clone());
    shared
        .crawl
        .items
        .replace_all(data.crawl_items.iter().map(|h| h.to_entry()));
    *shared.crawl.links.lock() = data.site_links.iter().cloned().collect();
    *shared.crawl.forms.lock() = data.site_forms.iter().cloned().collect();
    crate::crawled_pages::replace(shared, data.crawled_pages.clone());
    let renamed = shared.ws.replace_history_with(
        data.websockets
            .iter()
            .map(ProjectWebsocket::to_entry)
            .collect(),
        &ws_service_tuples(&data.websocket_services),
    );
    restore_ws_listeners(shared, &renamed, &data.websocket_services);
    ProjectWsAnnotation::restore(shared, &data.websocket_annotations);
    recount_ids(shared);
}

/// Ids handed out after a restore must not collide with restored ones. Each
/// list has its own counter; older project files kept one shared counter,
/// so every list is recounted from its own rows.
pub fn recount_ids(shared: &crate::net::Shared) {
    use std::sync::atomic::Ordering;
    shared
        .ids
        .next_id
        .fetch_max(shared.history.max_id() + 1, Ordering::SeqCst);
    shared
        .ids
        .next_crawl
        .fetch_max(shared.crawl.items.max_id() + 1, Ordering::SeqCst);
    let issue_max = shared.issues.lock().iter().map(|i| i.id).max().unwrap_or(0);
    shared
        .ids
        .next_issue
        .fetch_max(issue_max + 1, Ordering::SeqCst);
    let (mut ws_max, mut socket_max) = (0, 0);
    shared.ws.history.walk(|w| {
        ws_max = ws_max.max(w.id);
        socket_max = socket_max.max(w.socket);
        std::ops::ControlFlow::Continue(())
    });
    shared.ws.next_id.fetch_max(ws_max + 1, Ordering::SeqCst);
    // A restored handshake row still names its connection. A new connection
    // must not reuse that socket id, or the history would attach the new
    // URL to the old row.
    shared
        .ws
        .next_socket
        .fetch_max(socket_max + 1, Ordering::SeqCst);
}

pub fn export_json(data: &ProjectData) -> Result<String, ProjectError> {
    let bytes = document_bytes(data)?;
    String::from_utf8(bytes).map_err(|source| ProjectError::DocumentNotUtf8 { source })
}

/// Parse a project document from a string. Accepts both the header format and
/// legacy bare-JSON files.
pub fn import_json(text: &str) -> Result<ProjectData, ProjectError> {
    decode(text.as_bytes(), "input")
}

/// Split a document into its header version (if any) and the JSON body.
///
/// A body that starts with `{` is treated as a legacy headerless file.
fn split_document<'a>(text: &'a str, label: &str) -> Result<(Option<u32>, &'a str), ProjectError> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return Ok((None, trimmed));
    }

    let (header, body) = trimmed
        .split_once('\n')
        .ok_or_else(|| ProjectError::MissingHeader {
            label: label.to_string(),
            magic: PROJECT_MAGIC,
        })?;
    let header = header.trim_end_matches('\r');

    let rest = match header.strip_prefix(PROJECT_MAGIC) {
        Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace) => rest,
        _ => {
            return Err(ProjectError::WrongMagic {
                label: label.to_string(),
                header: header.to_string(),
                magic: PROJECT_MAGIC,
            });
        }
    };

    let version_text = rest.trim();
    let version = version_text
        .parse::<u32>()
        .map_err(|_| ProjectError::InvalidVersionHeader {
            header: header.to_string(),
            label: label.to_string(),
            version_text: version_text.to_string(),
        })?;
    Ok((Some(version), body))
}

/// Reject versions this build cannot read.
fn check_supported(version: u32, label: &str) -> Result<(), ProjectError> {
    if version > PROJECT_VERSION {
        return Err(ProjectError::NewerThanSupported {
            version,
            label: label.to_string(),
            supported: PROJECT_VERSION,
        });
    }
    if version < MIN_PROJECT_VERSION {
        return Err(ProjectError::UnsupportedVersion {
            version,
            label: label.to_string(),
            min: MIN_PROJECT_VERSION,
            max: PROJECT_VERSION,
        });
    }
    Ok(())
}

/// A binary file (a NUL byte in its first 4 KiB): a Burp project, never a
/// WebProbe one, which is text.
fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(4096).any(|b| *b == 0)
}

/// Parse a project document from raw bytes, validating the header and version.
fn decode(bytes: &[u8], label: &str) -> Result<ProjectData, ProjectError> {
    if looks_binary(bytes) {
        return Err(ProjectError::BurpProject {
            label: label.to_string(),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|source| ProjectError::ParseNotUtf8 {
        label: label.to_string(),
        source,
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let (header_version, body) = split_document(text, label)?;
    if let Some(version) = header_version {
        check_supported(version, label)?;
    }

    let mut data: ProjectData =
        serde_json::from_str(body).map_err(|source| ProjectError::Parse {
            label: label.to_string(),
            source,
        })?;

    // The body carries a version too; the header wins when both are present,
    // so a headerless legacy file is still checked against this build.
    check_supported(data.version, label)?;
    // `version` keeps the format the file was written in (summaries report
    // it); a save writes [`written_version`] whatever it holds. The floor
    // is raised to this build's here, once, so saving what was loaded needs
    // no normalized copy of the whole project (#1099 review).
    if let Some(version) = header_version {
        data.version = version;
    }
    data.version_floor = data.version_floor.max(PROJECT_VERSION_FLOOR);
    Ok(data)
}

/// A unique sibling of the destination, so rename stays on one filesystem.
fn temporary_path(path: &Path) -> Result<PathBuf, ProjectError> {
    if path.file_name().is_none() {
        return Err(ProjectError::NoFileName {
            path: path.to_path_buf(),
        });
    }

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);

    Ok(parent.join(format!(
        ".webprobe-project-{}-{stamp}-{sequence}.tmp",
        std::process::id()
    )))
}

/// Flush the directory entry after a rename (POSIX only; best effort).
fn sync_parent(path: &Path) {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
mod tests {
    /// G-6: a binary file (a Burp project) gets the message that names the
    /// import path, not a UTF-8 or header error.
    #[test]
    fn a_burp_project_file_gets_an_actionable_message() {
        let mut burp = b"\x00\x00\x00\x01burp project".to_vec();
        burp.extend_from_slice(&[0xff, 0xfe, 0x00]);
        let Err(err) = decode(&burp, "old.burp") else {
            panic!("a binary file decoded");
        };
        assert!(matches!(err, ProjectError::BurpProject { .. }), "{err}");
        assert!(err.to_string().contains("Import Burp items (XML)"), "{err}");
    }

    /// F-26 (#1317): the stable item identity round-trips through the file
    /// when present, and a file written before the field existed still
    /// loads with `None` (serde default, AGENTS.md rule).
    #[test]
    fn item_uuid_round_trips_and_older_files_load_without_it() {
        let mut entry = crate::net::HistEntry {
            id: 7,
            method: "GET".into(),
            host: "example.com".into(),
            path: "/".into(),
            ..Default::default()
        };
        entry.item_uuid = Some("0190a5d2-3f4e-7c1b-8f2a-1d2c3b4a5968".into());
        let saved = ProjectHistory::from_entry(&entry);
        let json = serde_json::to_value(&saved).unwrap();
        assert_eq!(
            json.get("item_uuid").and_then(|v| v.as_str()),
            Some("0190a5d2-3f4e-7c1b-8f2a-1d2c3b4a5968")
        );
        let loaded: ProjectHistory = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(loaded.item_uuid.as_deref(), entry.item_uuid.as_deref());
        assert_eq!(loaded.to_entry().item_uuid, entry.item_uuid);
        // An older file without the field loads with `None`.
        let mut old = json;
        old.as_object_mut().unwrap().remove("item_uuid");
        let loaded: ProjectHistory = serde_json::from_value(old).unwrap();
        assert_eq!(loaded.item_uuid, None);
        // And a `None` identity is not written back out.
        let none = ProjectHistory::from_entry(&crate::net::HistEntry::default());
        assert!(
            serde_json::to_value(&none)
                .unwrap()
                .get("item_uuid")
                .is_none()
        );
    }

    /// #940: a new project lists every preset, all disabled; an older file
    /// without the rule lists keeps none; the presets do what they say.
    #[test]
    fn new_project_starts_with_disabled_presets_and_old_files_gain_none() {
        let fresh = ProjectData::new_project();
        assert_eq!(
            (fresh.match_request.len(), fresh.match_response.len()),
            (9, 3)
        );
        assert!(
            fresh
                .match_request
                .iter()
                .chain(&fresh.match_response)
                .all(|r| !r.enabled),
            "every preset starts disabled"
        );
        assert!(ProjectData::default().match_request.is_empty());
        let mut old = serde_json::to_value(ProjectData::default()).unwrap();
        let obj = old.as_object_mut().unwrap();
        obj.remove("match_request");
        obj.remove("match_response");
        let loaded: ProjectData = serde_json::from_value(old).unwrap();
        assert!(loaded.match_request.is_empty() && loaded.match_response.is_empty());

        let enabled = |list: &[ProjectRule], label: &str| {
            let mut rule = list
                .iter()
                .find(|r| r.comment == label)
                .unwrap_or_else(|| panic!("no preset {label:?}"))
                .to_rule();
            rule.enabled = true;
            webprobe_analysis::rules::CompiledMrRules::new(vec![rule])
        };
        let resp = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\n\r\n";
        let out = enabled(
            &fresh.match_response,
            "Remove Strict-Transport-Security from responses",
        )
        .apply(resp);
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("Strict-Transport-Security"), "{text}");
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"),
            "{text}"
        );
        let req = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let out = enabled(&fresh.match_request, "Add an Origin header (CORS testing)").apply(req);
        assert!(String::from_utf8_lossy(&out).contains("Origin: foo.example.org\r\n"));
    }

    use super::*;

    /// Issue #571: every private key block goes, certificates stay.
    #[test]
    fn strip_private_keys_keeps_certificates_only() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\
-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n\
-----BEGIN RSA PRIVATE KEY-----\nDDDD\n-----END RSA PRIVATE KEY-----\n\
-----BEGIN ENCRYPTED PRIVATE KEY-----\nEEEE\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(has_private_key(pem));
        let out = strip_private_keys(pem);
        assert!(!has_private_key(&out));
        assert!(!out.contains("PRIVATE KEY") && !out.contains("BBBB") && !out.contains("DDDD"));
        assert_eq!(out.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(out.contains("AAAA") && out.contains("CCCC"));
        assert!(!has_private_key(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
    }

    /// #698 k: a certificate pasted as one line with escaped "\n"
    /// sequences still loses its key block; the output keeps the escaped
    /// form so it can go back where it came from.
    #[test]
    fn strip_private_keys_handles_escaped_newlines() {
        let pem = "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n-----BEGIN PRIVATE KEY-----\\nBBBB\\n-----END PRIVATE KEY-----\\n";
        let out = strip_private_keys(pem);
        assert!(!out.contains("BBBB"), "{out}");
        assert!(!out.contains("PRIVATE KEY"), "{out}");
        assert!(out.contains("AAAA"), "{out}");
        assert!(out.contains("-----BEGIN CERTIFICATE-----"), "{out}");
        // The certificate survives in the same escaped shape it arrived in.
        assert!(out.contains("\\n"), "{out}");
        assert!(!out.contains('\n'), "{out}");
    }

    /// #698 k, CTO hold: line-based stripping fails open when a pasted
    /// certificate mixes escaped "\n" sequences with even one real line
    /// break, and on escaped "\r\n" (a literal backslash-r keeps the BEGIN
    /// line from matching). Strip by block markers on the raw text: BEGIN
    /// through the matching END, or to the end of the text when the END is
    /// missing (fail closed). has_private_key finds the BEGIN marker
    /// anywhere, so the save warning cannot stay silent either.
    #[test]
    fn strip_private_keys_fails_closed_on_mixed_line_break_shapes() {
        let cert = "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----";
        let key = "-----BEGIN PRIVATE KEY-----\\nBBBB\\n-----END PRIVATE KEY-----";

        // Escaped sequences plus even one real newline: the escaped check
        // reads it as not-escaped, and the one long line ends with the
        // certificate's END, so no line is recognised as a key and the
        // whole text, key included, would be saved.
        let mixed = format!("{key}\\n{cert}\n");
        assert!(has_private_key(&mixed));
        let out = strip_private_keys(&mixed);
        assert!(
            !out.contains("BBBB") && !out.contains("PRIVATE KEY"),
            "{out}"
        );
        assert!(out.contains("AAAA"), "{out}");

        // Escaped CRLF: a literal backslash-r before the escaped \n.
        let crlf = "-----BEGIN CERTIFICATE-----\\r\\nAAAA\\r\\n-----END CERTIFICATE-----\\r\\n-----BEGIN PRIVATE KEY-----\\r\\nBBBB\\r\\n-----END PRIVATE KEY-----\\r\\n";
        assert!(has_private_key(crlf));
        let out = strip_private_keys(crlf);
        assert!(
            !out.contains("BBBB") && !out.contains("PRIVATE KEY"),
            "{out}"
        );
        assert!(out.contains("AAAA"), "{out}");

        // Real CRLF line endings.
        let real_crlf = "-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----\r\n-----BEGIN PRIVATE KEY-----\r\nBBBB\r\n-----END PRIVATE KEY-----\r\n";
        assert!(has_private_key(real_crlf));
        let out = strip_private_keys(real_crlf);
        assert!(
            !out.contains("BBBB") && !out.contains("PRIVATE KEY"),
            "{out}"
        );
        assert!(out.contains("AAAA"), "{out}");

        // A truncated block with no END: everything from BEGIN is key
        // material, so it all goes (fail closed).
        let truncated = format!("{cert}\n-----BEGIN PRIVATE KEY-----\\nBBBB");
        assert!(has_private_key(&truncated));
        let out = strip_private_keys(&truncated);
        assert!(
            !out.contains("BBBB") && !out.contains("PRIVATE KEY"),
            "{out}"
        );
        assert!(out.contains("AAAA"), "{out}");

        // Two key blocks in one paste.
        let two = format!("{key}\n{key}");
        let out = strip_private_keys(&two);
        assert!(
            !out.contains("PRIVATE KEY") && !out.contains("BBBB"),
            "{out}"
        );

        // Certificate-only text is unchanged, byte for byte.
        let only = format!("{cert}\n");
        assert_eq!(strip_private_keys(&only), only);
    }

    /// #698 k, CTO re-review: an unterminated "-----BEGIN X" (no closing
    /// dashes of its own) right before a real key marker must not swallow
    /// the key marker's leading dashes: the key is still found, stripped
    /// and warned about.
    #[test]
    fn strip_private_keys_finds_a_key_after_an_unterminated_begin() {
        let pem = "-----BEGIN X-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(has_private_key(pem));
        let out = strip_private_keys(pem);
        assert!(
            !out.contains("BBBB") && !out.contains("PRIVATE KEY"),
            "{out}"
        );
        assert!(out.contains("AAAA"), "{out}");
    }

    /// #698 f: the save warning reads the written snapshot, not the live
    /// opt-in toggle.
    #[test]
    fn snapshot_holds_client_keys_follows_the_written_data() {
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let mut data = ProjectData::default();
        data.proxy.client_certificates = vec![ProjectClientCertificate {
            host: "h.test".into(),
            certificate_pem: cert_pem,
            key_pem: key_pem.clone(),
            ..Default::default()
        }];
        // Opt-in off: no keys written, whatever the entries hold.
        assert!(!snapshot_holds_client_keys(&data));
        // Opt-in on with key material: keys written.
        data.proxy.embed_client_keys = true;
        assert!(snapshot_holds_client_keys(&data));
        // Opt-in on but the entries carry no key: nothing to warn about.
        data.proxy.client_certificates[0].key_pem.clear();
        assert!(!snapshot_holds_client_keys(&data));
        // A combined certificate-plus-key text counts as key material.
        data.proxy.client_certificates[0].certificate_pem = format!(
            "{}{}",
            data.proxy.client_certificates[0].certificate_pem, key_pem
        );
        assert!(snapshot_holds_client_keys(&data));
    }

    /// #698 i: apply_engine_settings returns the one read of the project's
    /// key files, and the open notes come from that same read. A key file
    /// that is there when the project opens and gone straight after shows
    /// it (#886): a second read would report the key missing, the notes
    /// from the open do not.
    #[test]
    fn apply_engine_settings_returns_the_client_cert_load_for_the_notes() {
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let (present_cert, present_key) = shared.mitm.client_certificate("client3").unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wp-698i-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("client.key");
        std::fs::write(&key_file, &present_key).unwrap();
        let mut data = ProjectData::default();
        data.proxy.client_certificates = vec![
            // A pre-#571 project: a cleartext key, no opt-in.
            ProjectClientCertificate {
                host: "legacy.test".into(),
                certificate_pem: cert_pem,
                key_pem,
                ..Default::default()
            },
            // A key file that moved.
            ProjectClientCertificate {
                host: "moved.test".into(),
                certificate_pem: shared.mitm.client_certificate("client2").unwrap().0,
                key_path: "/definitely/not/there/key.pem".into(),
                ..Default::default()
            },
            // A key file that is there when the project opens.
            ProjectClientCertificate {
                host: "present.test".into(),
                certificate_pem: present_cert,
                key_path: key_file.to_string_lossy().into_owned(),
                ..Default::default()
            },
        ];
        let load = apply_engine_settings(&shared, &data);
        let notes_before = client_certificate_notes(&data);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(load.legacy_embedded, 1);
        assert_eq!(load.key_missing, vec!["moved.test".to_string()]);
        let rules = shared.egress.client_certs.lock().clone();
        assert_eq!(rules.len(), 3);
        assert!(!rules[2].key_pem.is_empty(), "the open read the key file");
        let notes = notes_for_client_cert_load(&load);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert_eq!(notes, notes_before);
        // A second read now finds the key file gone; the notes of the open
        // still describe the rules the open installed.
        let reread = client_certificate_notes(&data);
        assert_ne!(reread, notes, "a re-read sees the deleted key file");
        assert!(
            !notes.iter().any(|n| n.contains("present.test")),
            "{notes:?}"
        );
    }

    /// #698 b: a key re-read from a path the project file named is marked,
    /// so a save can refuse to re-embed it. A key that was already in the
    /// project file (legacy cleartext) is not marked: re-saving it adds
    /// nothing the file did not hold.
    #[test]
    fn keys_read_from_project_named_paths_are_marked() {
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wp-698b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("client.key");
        std::fs::write(&key_file, &key_pem).unwrap();
        let empty_store = crate::keystore::InMemoryKeyStore::default();
        let load = load_client_certificates(
            &[
                ProjectClientCertificate {
                    host: "named.test".into(),
                    certificate_pem: cert_pem.clone(),
                    key_path: key_file.to_str().unwrap().into(),
                    ..Default::default()
                },
                ProjectClientCertificate {
                    host: "legacy.test".into(),
                    certificate_pem: shared.mitm.client_certificate("client2").unwrap().0,
                    key_pem,
                    ..Default::default()
                },
                ProjectClientCertificate {
                    host: "missing.test".into(),
                    certificate_pem: shared.mitm.client_certificate("client3").unwrap().0,
                    key_path: "/definitely/not/there/key.pem".into(),
                    ..Default::default()
                },
            ],
            true,
            &empty_store,
        );
        assert!(load.rules[0].key_from_project_path);
        assert!(!load.rules[1].key_from_project_path);
        // Nothing was read: no material to mark.
        assert!(!load.rules[2].key_from_project_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #690: a project entry's keychain reference resolves through the key
    /// store; an unresolvable reference gets its own note naming the
    /// reference, never a secret.
    #[test]
    fn a_keychain_reference_resolves_through_the_store() {
        use crate::keystore::KeyStore;
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let store = crate::keystore::InMemoryKeyStore::default();
        let reference =
            crate::keystore::new_client_cert_key_reference("kc.test", &cert_pem).unwrap();
        store.set(&reference, &key_pem).unwrap();
        let entry = |host: &str, keychain: &str| ProjectClientCertificate {
            host: host.into(),
            certificate_pem: cert_pem.clone(),
            key_keychain: keychain.into(),
            ..Default::default()
        };
        let load = load_client_certificates(
            &[
                entry("kc.test", &reference),
                // gone.test's own reference, so the store is asked and has
                // nothing (#1025: the old test's reference was refused by
                // the host check before any lookup).
                entry(
                    "gone.test",
                    &crate::keystore::new_client_cert_key_reference("gone.test", &cert_pem)
                        .unwrap(),
                ),
            ],
            false,
            &store,
        );
        assert_eq!(load.rules[0].key_pem, key_pem);
        assert_eq!(load.rules[0].key_keychain, reference);
        assert!(!load.rules[0].key_from_project_path);
        assert!(load.rules[1].key_pem.is_empty());
        assert!(load.key_missing.is_empty());
        assert_eq!(load.keychain_missing.len(), 1);
        assert_eq!(load.keychain_missing[0].0, "gone.test");
        let notes = notes_for_client_cert_load(&load);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("keychain:client-cert-key/gone.test"),
            "{notes:?}"
        );
        assert!(!notes[0].contains(&key_pem));
        assert!(load.keychain_invalid.is_empty());
    }

    /// #1023, #1025: per-rule references keep two certificates for one host
    /// apart; a stored key that does not fit its certificate is reported as
    /// not matching, not as missing.
    #[test]
    fn per_rule_keychain_references_resolve_and_a_wrong_key_is_not_missing() {
        use crate::keystore::{KeyStore, new_client_cert_key_reference};
        let shared = crate::net::Shared::in_memory();
        let (cert_a, key_a) = shared.mitm.client_certificate("a").unwrap();
        let (cert_b, key_b) = shared.mitm.client_certificate("b").unwrap();
        let store = crate::keystore::InMemoryKeyStore::default();
        let ref_a = new_client_cert_key_reference("two.test", &cert_a).unwrap();
        let ref_b = new_client_cert_key_reference("two.test", &cert_b).unwrap();
        assert_ne!(ref_a, ref_b);
        store.set(&ref_a, &key_a).unwrap();
        store.set(&ref_b, &key_b).unwrap();
        let entry = |cert: &str, keychain: &str| ProjectClientCertificate {
            host: "two.test".into(),
            certificate_pem: cert.into(),
            key_keychain: keychain.into(),
            ..Default::default()
        };
        let load = load_client_certificates(
            &[entry(&cert_a, &ref_a), entry(&cert_b, &ref_b)],
            false,
            &store,
        );
        assert_eq!(load.rules[0].key_pem, key_a);
        assert_eq!(load.rules[1].key_pem, key_b);
        // Certificate A naming B's reference does not resolve.
        let load = load_client_certificates(&[entry(&cert_a, &ref_b)], false, &store);
        assert!(load.rules[0].key_pem.is_empty());
        assert_eq!(load.keychain_missing.len(), 1);
        // A damaged key under A's own reference: found, so not missing, but
        // not a working identity.
        let damaged = "not a PEM key";
        store.set(&ref_a, damaged).unwrap();
        let load = load_client_certificates(&[entry(&cert_a, &ref_a)], false, &store);
        assert!(load.rules[0].key_pem.is_empty());
        assert!(
            load.keychain_missing.is_empty(),
            "{:?}",
            load.keychain_missing
        );
        assert_eq!(
            load.keychain_invalid,
            vec![("two.test".to_string(), ref_a.clone())]
        );
        let notes = notes_for_client_cert_load(&load);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("does not match"), "{notes:?}");
        assert!(!notes[0].contains(damaged));
    }

    /// #1021: a combined PEM splits into its certificate and its key blocks.
    #[test]
    fn private_key_blocks_split_a_combined_pem() {
        let shared = crate::net::Shared::in_memory();
        let (cert, key) = shared.mitm.client_certificate("c").unwrap();
        let combined = format!("{cert}\n{key}");
        let blocks = private_key_blocks(&combined);
        assert!(has_private_key(&blocks));
        assert!(!blocks.contains("CERTIFICATE"));
        let rest = strip_private_keys(&combined);
        assert!(!has_private_key(&rest));
        assert!(webprobe_support::tls::client_identity(&rest, &blocks).is_ok());
        assert!(private_key_blocks(&cert).is_empty());
    }

    /// #690, CTO review of #879: an entry whose keychain reference is not
    /// the one its own host would carry reads as unresolvable - a crafted
    /// project cannot point a host at another host's key.
    #[test]
    fn a_keychain_reference_for_another_host_does_not_resolve() {
        use crate::keystore::KeyStore;
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let store = crate::keystore::InMemoryKeyStore::default();
        // The store holds victim.test's key; a crafted entry for evil.test
        // names victim.test's reference.
        let victim =
            crate::keystore::new_client_cert_key_reference("victim.test", &cert_pem).unwrap();
        store.set(&victim, &key_pem).unwrap();
        let entry = |host: &str, keychain: &str| ProjectClientCertificate {
            host: host.into(),
            certificate_pem: cert_pem.clone(),
            key_keychain: keychain.into(),
            ..Default::default()
        };
        let load = load_client_certificates(&[entry("evil.test", &victim)], false, &store);
        assert!(load.rules[0].key_pem.is_empty());
        assert_eq!(load.keychain_missing.len(), 1);
        assert_eq!(load.keychain_missing[0].0, "evil.test");
        assert_eq!(load.keychain_missing[0].1, victim);
        // The reference this host would carry still resolves.
        let own = crate::keystore::new_client_cert_key_reference("evil.test", &cert_pem).unwrap();
        store.set(&own, &key_pem).unwrap();
        let load = load_client_certificates(&[entry("evil.test", &own)], false, &store);
        assert_eq!(load.rules[0].key_pem, key_pem);
        assert!(load.keychain_missing.is_empty());
        // Review of #1096: the host-only form older builds wrote can be
        // named by anyone, so it does not resolve even when the store has it.
        let legacy = crate::keystore::client_cert_key_reference("evil.test");
        store.set(&legacy, &key_pem).unwrap();
        let load = load_client_certificates(&[entry("evil.test", &legacy)], false, &store);
        assert!(load.rules[0].key_pem.is_empty());
        assert_eq!(load.keychain_missing.len(), 1);
    }

    /// Advanced scope rules and the mode survive a save and a load, reach
    /// the engine, and a file from before them loads with simple scope.
    #[test]
    fn advanced_scope_round_trips_and_reaches_the_engine() {
        let data = ProjectData {
            scope_advanced_mode: true,
            scope_advanced: vec![ProjectAdvancedScope {
                enabled: true,
                include: true,
                protocol: "https".into(),
                host: "^a\\.test$".into(),
                port: "^443$".into(),
                file: String::new(),
            }],
            ..Default::default()
        };
        let back = import_json(&export_json(&data).unwrap()).unwrap();
        assert!(back.scope_advanced_mode);
        assert_eq!(back.scope_advanced, data.scope_advanced);
        let shared = crate::net::Shared::in_memory();
        apply_engine_settings(&shared, &back);
        let scope = shared.scope.lock().clone();
        assert!(scope.advanced_mode());
        assert!(scope.in_scope("https://a.test/x") && !scope.in_scope("http://a.test/x"));
        assert_eq!(
            ProjectAdvancedScope::from_rule(&scope.advanced_rules()[0]),
            data.scope_advanced[0]
        );
        let old = import_json("{\"version\":1,\"scope\":[]}").unwrap();
        assert!(!old.scope_advanced_mode && old.scope_advanced.is_empty());
        // Resetting the Scope page clears both lists and the mode.
        let reset = with_section_defaults(&back, SettingsSection::Scope);
        assert!(!reset.scope_advanced_mode && reset.scope_advanced.is_empty());
    }

    #[test]
    fn one_settings_page_resets_and_the_rest_stays() {
        let mut cur = ProjectData {
            scope: vec![ProjectScope {
                enabled: true,
                include: true,
                pattern: "https://a/".into(),
                is_regex: false,
            }],
            listener_port: 6566,
            ..Default::default()
        };
        cur.collaborator.poll_secs = Some(30);
        cur.collaborator.payloads = vec!["p".into()];
        let out = with_section_defaults(&cur, SettingsSection::Collaborator);
        assert_eq!(out.collaborator.poll_secs, None);
        assert_eq!(
            out.collaborator.payloads,
            vec!["p".to_string()],
            "data stays"
        );
        assert_eq!(out.scope.len(), 1, "other pages untouched");
        assert_eq!(out.listener_port, 6566);
        let out = with_section_defaults(&cur, SettingsSection::Scope);
        assert!(out.scope.is_empty());
        assert_eq!(out.collaborator.poll_secs, Some(30));
        // The Network page also clears hostname overrides, platform
        // credentials and TLS negotiation.
        cur.hostname_resolution = vec![webprobe_support::dns::HostnameOverride {
            enabled: true,
            hostname: "a.test".into(),
            ip_address: "127.0.0.1".into(),
        }];
        cur.platform_authentication = Some(Default::default());
        cur.tls_negotiation = Some(Default::default());
        let out = with_section_defaults(&cur, SettingsSection::Network);
        assert!(out.hostname_resolution.is_empty());
        assert!(out.platform_authentication.is_none() && out.tls_negotiation.is_none());
        assert_eq!(out.scope.len(), 1);
    }

    /// #642: the project id is saved, read back, absent in an older file,
    /// and not carried by a settings file.
    #[test]
    fn project_id_is_saved_and_not_in_a_settings_file() {
        let data = sample();
        let text = serde_json::to_string(&data).unwrap();
        let back: ProjectData = serde_json::from_str(&text).unwrap();
        assert_eq!(back.project_id, data.project_id);
        let mut old: serde_json::Value = serde_json::from_str(&text).unwrap();
        old.as_object_mut().unwrap().remove("project_id");
        let old: ProjectData = serde_json::from_value(old).unwrap();
        assert_eq!(old.project_id, "", "an older file has none");
        assert_eq!(settings_only(&data).project_id, "");
        let blank = serde_json::to_value(ProjectData::default()).unwrap();
        assert!(
            blank.get("project_id").is_none(),
            "an empty id is not written"
        );
    }

    #[test]
    fn tool_settings_are_kept_by_a_project_file_and_put_in_force() {
        let shared = crate::net::Shared::in_memory();
        let want = crate::tool_settings::ToolSettings {
            capture_threads: 2,
            capture_throttle_ms: 100,
            max_length_deviation: 1,
            collaborator_poll_http: true,
            collaborator_polling_location: "poll.example".into(),
            default_tab_group: "Login".into(),
            ..Default::default()
        };
        crate::tool_settings::set(&shared, want.clone());
        let data = capture_engine(&shared);
        let loaded = import_json(&export_json(&data).unwrap()).unwrap();
        assert_eq!(loaded.tool_settings, want);
        assert_eq!(settings_only(&loaded).tool_settings, want);
        assert!(with_default_settings(&loaded).tool_settings.is_default());
        let fresh = crate::net::Shared::in_memory();
        apply_engine_settings(&fresh, &loaded);
        assert_eq!(crate::tool_settings::get(&fresh), want);
    }

    fn sample() -> ProjectData {
        ProjectData {
            interim_responses: vec![ProjectInterim::new(1, b"HTTP/1.1 100 Continue\r\n\r\n")],
            out_of_scope_requests: None,
            connection_timeouts: None,
            hostname_resolution: Vec::new(),
            traffic_logging: None,
            platform_authentication: None,
            tls_negotiation: None,
            network: None,
            audit_log: Vec::new(),
            intruder_tabs: Vec::new(),
            intruder_active: None,
            intruder_attacks: Vec::new(),
            intruder_close: None,
            sequencer: ProjectSequencer::default(),
            extension_data: [(
                "/opt/ext/demo.jar".to_string(),
                serde_json::json!({"String": {"k": "v"}}),
            )]
            .into_iter()
            .collect(),
            version: PROJECT_VERSION_PLAIN,
            version_floor: PROJECT_VERSION_FLOOR,
            saved_at: 1_760_000_002,
            project_id: "0f1e2d3c-4b5a-4968-8776-655443322110".into(),
            recovered: 0,
            appearance: Appearance {
                palette: "light".into(),
                follow_system: true,
                density: "compact".into(),
                font_scale: 1.1,
            },
            history: vec![ProjectHistory {
                item_uuid: Default::default(),
                id: 7,
                timestamp: 1_760_000_000,
                method: "GET".into(),
                host: "example.com".into(),
                port: 443,
                https: true,
                path: "/index.html".into(),
                status: "200".into(),
                request: "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
                response: Some("HTTP/1.1 200 OK\r\n\r\nok".into()),
                note: Some("checked".into()),
                highlight: None,
                edited: false,
                ip: String::new(),
                listener_port: 0,
                original_request: None,
                original_response: None,
                timing: None,
                source: Default::default(),
                derived: None,
            }]
            .into(),
            match_request: vec![ProjectRule {
                enabled: true,
                kind: "request".into(),
                match_text: "old".into(),
                replacement: "new".into(),
                comment: "rewrite".into(),
                is_regex: false,
                scope: String::new(),
                script: None,
            }],
            match_response: vec![ProjectRule {
                enabled: false,
                kind: "response".into(),
                match_text: "server".into(),
                replacement: "hidden".into(),
                comment: String::new(),
                is_regex: true,
                scope: String::new(),
                script: None,
            }],
            scope: vec![ProjectScope {
                enabled: true,
                include: true,
                pattern: "example\\.com".into(),
                is_regex: true,
            }],
            scope_advanced_mode: false,
            scope_advanced: vec![ProjectAdvancedScope {
                enabled: true,
                include: false,
                protocol: "http".into(),
                host: "10.0.0.0/24".into(),
                port: String::new(),
                file: "^/admin".into(),
            }],
            session_rules: vec![ProjectSessionRule {
                enabled: true,
                name: "auth".into(),
                action: "set header".into(),
                match_text: "example.com".into(),
                value: "Authorization: Bearer token".into(),
                tools: vec!["Scanner".into(), "Repeater".into()],
                check: "Please log in".into(),
                check_invalid_on_match: false,
                check_how: crate::net::SessionCheck {
                    in_redirect: true,
                    by_macro: "Login".into(),
                    ..Default::default()
                },
                tolerate_url_mismatch: false,
                url_scope: Some(serde_json::json!({
                    "exclude_from_scope": [],
                    "include_in_scope": [{"enabled": true, "include_subdomains": false,
                                          "prefix": "https://example.com/api"}],
                    "url_scope": "custom",
                    "url_scope_advanced_mode": false,
                })),
                named_params: vec!["csrf".into()],
                cookies: crate::net::NameFilter {
                    only: true,
                    names: vec!["sid".into()],
                },
                params: Default::default(),
                sign: None,
                auth: None,
            }],
            cookie_jar: Some(ProjectCookieJar {
                cookies: vec![
                    ProjectCookie {
                        domain: "example.com".into(),
                        host_only: false,
                        path: "/".into(),
                        name: "sid".into(),
                        value: "abc".into(),
                        secure: true,
                        expires: Some(1_900_000_000),
                    },
                    ProjectCookie {
                        domain: "app.example.com".into(),
                        host_only: true,
                        path: "/account".into(),
                        name: "pref".into(),
                        value: "1".into(),
                        secure: false,
                        expires: None,
                    },
                ],
                update_from: vec!["Proxy".into(), "Repeater".into()],
                apply_to: vec!["Scanner".into()],
            }),
            intercept_rules: Some(webprobe_support::intercept_rules::defaults()),
            macros: vec![ProjectMacro {
                name: "login".into(),
                request: "POST /login HTTP/1.1\r\n\r\nuser=a".into(),
            }],
            repeaters: vec![ProjectRepeater {
                name: "Repeater 1".into(),
                host: "example.com".into(),
                port: 443,
                https: true,
                request: "GET / HTTP/1.1\r\n\r\n".into(),
                response: Some("HTTP/1.1 200 OK\r\n\r\n".into()),
                result_line: "200 OK".into(),
                response_b64: None,
                request_body_b64: None,
                history: vec![ProjectRepeaterHistory {
                    request: "GET /first HTTP/1.1\r\n\r\n".into(),
                    response: Some("HTTP/1.1 200 OK\r\n\r\nok".into()),
                    response_b64: None,
                    status: "200 OK".into(),
                    request_body_b64: None,
                }],
                sni: None,
                made_by: None,
                options: None,
                text_tags: Vec::new(),
                ws: None,
            }],
            repeater_groups: Vec::new(),
            issues: vec![ProjectIssue {
                id: 11,
                severity: "medium".into(),
                name: "Missing header".into(),
                host: "example.com".into(),
                path: "/index.html".into(),
                detail: "Content-Security-Policy is absent".into(),
                false_positive: false,
                confidence: "Firm".into(),
                timestamp: 1_760_000_006,
                type_id: 5_244_416,
                evidence: vec![ProjectEvidence::encode(
                    b"GET /index.html HTTP/1.1\r\n\r\n",
                    Some(&[b'H', 0xff, 0x00, b'\n']),
                )],
                ident: "Session: sid".into(),
                insertion_point: String::new(),
            }],
            websockets: vec![
                ProjectWebsocket {
                    id: 13,
                    timestamp: 1_760_000_001,
                    host: "example.com".into(),
                    direction: "out".into(),
                    opcode: "text".into(),
                    payload: "hello".into(),
                    payload_base64: None,
                    socket: 0,
                },
                ProjectWebsocket::from_entry(&webprobe_session::ws_history::WsEntry {
                    id: 14,
                    ts: 1,
                    host: "example.com".into(),
                    direction: "server -> client".into(),
                    opcode: "binary".into(),
                    payload: vec![0xff, 0x00, 0xc3, 0x28].into(),
                    socket: 7,
                }),
            ],
            websocket_annotations: vec![ProjectWsAnnotation {
                id: 1,
                notes: "seen".into(),
                highlight: Some(2),
            }],
            websocket_services: vec![ProjectWsService {
                socket: 3,
                tls: true,
                port: 8443,
                listener: 8081,
            }],
            logger: vec![ProjectLoggerEntry {
                id: 17,
                timestamp: 1_760_000_003,
                tool: "proxy".into(),
                method: "POST".into(),
                host: "api.example.com".into(),
                port: 8443,
                https: true,
                path: "/v1/items".into(),
                status: "201".into(),
                request: "POST /v1/items HTTP/1.1\r\n\r\n{\"a\":1}".into(),
                response: Some("HTTP/1.1 201 Created\r\n\r\n{}".into()),
                note: Some("logger note".into()),
                highlight: Some(3),
                req_len: 30,
                resp_len: 27,
                mime: "JSON".into(),
                source: "proxy".into(),
                hist_id: Some(7),
                item_uuid: None,
                task: 4,
                param_count: Some(1),
                timing: Some((1_760_000_003_000, Some(2_000_000), None)),
            }],
            organizer: vec![ProjectOrganizerItem {
                id: 19,
                timestamp: 1_760_000_004,
                title: "Interesting endpoint".into(),
                host: "example.com".into(),
                path: "/admin".into(),
                request: "GET /admin HTTP/1.1\r\n\r\n".into(),
                response: Some("HTTP/1.1 403 Forbidden\r\n\r\n".into()),
                request_b64: None,
                response_b64: None,
                comment: "check auth bypass".into(),
                collection: 0,
                status: "DONE".into(),
                highlight: Some(1),
                service_host: "example.com".into(),
                service_port: 8443,
                service_https: true,
                tool: "Proxy".into(),
            }],
            organizer_collections: Vec::new(),
            intruder: ProjectIntruder {
                attack: "cluster_bomb".into(),
                host: "example.com".into(),
                port: 443,
                https: true,
                base_request: "GET /?a=§1§&b=§2§ HTTP/1.1\r\n\r\n".into(),
                payload_sets: vec!["x\ny".into(), "1\n2".into()],
                results: vec![ProjectIntruderResult {
                    number: 1,
                    payloads: vec![Some("x".into()), Some("1".into())],
                    status: "200".into(),
                    length: 1234,
                    ms: 42,
                    error: false,
                    attempts: 1,
                    request_b64: "R0VUIC8/YT14JmI9MSBIVFRQLzEuMQ0KDQo=".into(),
                    response_b64: Some("SFRUUC8xLjEgMjAwIE9LDQoNCg==".into()),
                    match_counts: vec![3],
                    reflected_counts: vec![1, 0],
                    matches: vec![true],
                    extracts: vec![None],
                    reflected: vec![true, false],
                    first_byte_ms: None,
                    why: String::new(),
                    redirects: Vec::new(),
                    comment: String::new(),
                    highlight: None,
                }],
                ..Default::default()
            },
            decoder: ProjectDecoder {
                input: "aGVsbG8=".into(),
                output: "hello".into(),
                steps: vec![ProjectDecoderStep {
                    input: "aGVsbG8=".into(),
                    output: "hello".into(),
                    hex: false,
                    output_b64: None,
                    op: Some("base64-decode".into()),
                    part: Some((0, 1)),
                }],
                input_b64: None,
                output_b64: None,
            },
            target: vec![ProjectTargetItem {
                host: "example.com".into(),
                method: "GET".into(),
                path: "/index.html".into(),
                history_id: 7,
            }],
            collaborator: ProjectCollaborator {
                payloads: vec!["http://127.0.0.1:9000/token".into()],
                interactions: vec![ProjectCollaboratorInteraction {
                    id: 23,
                    at: 1_760_000_005,
                    source: "10.0.0.5".into(),
                    token: Some("token".into()),
                    kind: "http".into(),
                    method: "GET".into(),
                    target: "/token".into(),
                    body: "ping".into(),
                    qname: String::new(),
                    qtype: 0,
                    headers: vec![ProjectHeader {
                        name: "Host".into(),
                        value: "127.0.0.1".into(),
                    }],
                }],
                server: Some("oast.example.com:8443".into()),
                poll_secs: Some(10),
                retention_secs: Some(3600),
                callbacks: Vec::new(),
            },
            upstream: UpstreamConfig::default(),
            upstream_rules: Vec::new(),
            listener_port: 8080,
            crawl_items: vec![ProjectHistory {
                item_uuid: Default::default(),
                id: 29,
                timestamp: 1_760_000_007,
                method: "GET".into(),
                host: "example.com".into(),
                port: 443,
                https: true,
                path: "/admin/".into(),
                status: "200".into(),
                request: "GET /admin/ HTTP/1.1\r\n\r\n".into(),
                response: Some("HTTP/1.1 200 OK\r\n\r\n".into()),
                note: None,
                highlight: None,
                edited: false,
                ip: String::new(),
                listener_port: 0,
                original_request: None,
                original_response: None,
                timing: None,
                source: Default::default(),
                derived: None,
            }],
            site_links: vec![("https://example.com".into(), "/unvisited".into())],
            site_forms: vec![crate::net::FoundForm {
                origin: "https://example.com".into(),
                path: "/order".into(),
                fields: vec!["city".into()],
                request: "POST /order HTTP/1.1\r\nHost: example.com\r\n\r\ncity=".into(),
            }],
            crawled_pages: vec![crate::crawled_pages::CrawledPage::new(
                "https://example.com/crawled#top",
                "Crawled",
            )],
            scanner: ProjectScanner {
                speed: 2,
                accuracy: 0,
                extra_checks: true,
                disabled_checks: vec!["active.csrf".into()],
                disabled_insertion_points: vec!["header".into()],
                crawl_max_depth: Some(2),
                crawl_max_locations: Some(100),
                crawl_robots: Some(false),
                crawl_sitemap: Some(true),
                crawl_engine: Some("Lightpanda".into()),
                ..Default::default()
            },
            proxy: ProjectProxy {
                client_certificates: vec![ProjectClientCertificate {
                    host: "*.mtls.test".into(),
                    certificate_pem: "cert".into(),
                    key_pem: "key".into(),
                    ..Default::default()
                }],
                embed_client_keys: true,
                listeners: vec![ProjectListener {
                    bind: "127.0.0.1".into(),
                    port: 18_090,
                    http2: false,
                    running: false,
                }],
                listener_off: true,
                listener_all_interfaces: true,
                ws_intercept_client: false,
                ws_intercept_server: true,
                redirects: vec![(18_090, "127.0.0.1".into(), 3001)],
                redirects_over_tls: vec![18_090],
                listener_tls: vec![(
                    18_090,
                    crate::net::ListenerTls {
                        certificate: crate::net::CertificateMode::FixedHost {
                            host: "app.test".into(),
                        },
                        protocols: vec![webprobe_support::tls::ListenerProtocol::Tls13],
                    },
                )],
                response_rules: Some(crate::net::ResponseInterceptRules {
                    enabled: true,
                    ..Default::default()
                }),
                tls_pass_through: vec!["*.bank.example".into()],
                streaming_responses: webprobe_support::streaming::StreamSettings {
                    urls: vec!["https://api.example/stream".into()],
                    event_stream: false,
                    store: false,
                    strip_chunked: true,
                    ..Default::default()
                },
                http1_keep_alive: true,
                http3: true,
                listener_http2: false,
                http2_enabled: false,
                ws_match_replace_rules: vec![webprobe_session::ws_rules::WsRule::new(
                    true, "a", "b",
                )],
                ws_match_replace_disable_out_of_scope: true,
                match_replace_disable_out_of_scope: true,
                ws_intercept_in_scope_only: true,
                strip_sec_websocket_extensions: false,
                redirections: crate::net::Redirections {
                    understand_javascript_driven: true,
                    understand_refresh_header: false,
                    ..Default::default()
                },
                incoming_request_edits: crate::net::IncomingRequestEdits {
                    strip_proxy_headers: false,
                    remove_unsupported_encodings: true,
                    suppress_error_messages: true,
                    use_http1_keep_alive: false,
                    connection_close_on_responses: true,
                    disable_logging: false,
                    disable_out_of_scope_logging: true,
                    http10_to_server: true,
                    http10_to_client: false,
                    unpack_responses: false,
                    unpack_requests: true,
                    intercept_requests: false,
                    fix_request_newlines: true,
                    update_request_length: false,
                    update_response_length: false,
                    disable_web_interface: true,
                    tool_requests_in_history: false,
                    set_connection_header_on_requests: false,
                    tls_pass_through_auto_add: true,
                    tls_pass_through_out_of_scope: false,
                },
                response_modification: webprobe_analysis::response_mod::ResponseModification {
                    unhide_hidden_form_fields: true,
                    remove_secure_flag_from_cookies: true,
                    ..Default::default()
                },
            },
            tasks: ProjectTasks {
                live_passive_crawl: false,
                live_audit: true,
                live_tasks: Vec::new(),
                scans: vec![ProjectScanTask {
                    id: 0,
                    name: "Audit of https://example.com/".into(),
                    entries: Vec::new(),
                    urls: vec!["https://example.com/".into()],
                    audit_only: true,
                    paused: true,
                    settings: None,
                    config_name: Some("Audit checks - critical issues only".into()),
                    crawl_only: false,
                    ended: None,
                    counts: None,
                }],
            },
            layout: ProjectLayout {
                tab: "repeater".into(),
                proxy_sub: Some(1),
                target_sub: Some(2),
                target_view: Some(0),
                intruder_sub: Some(1),
                sequencer_sub: Some(0),
                dashboard_task: Some(2),
                dock: Some(1),
                split_detail: Some(300.0),
                rep_split: Some(0.4),
                rep_arrangement: Some("rows".into()),
                map_split: Some(0.3),
                api_split: Some(0.6),
                site_map_tabs: Some(true),
                repeater_tab: Some(1),
            },
            editors: ProjectEditors {
                intruder_target: "https://example.com".into(),
                comparer_items: vec!["a".into(), "b".into()],
                comparer_raws: Vec::new(),
                comparer_sent: Vec::new(),
                macro_name: "Macro 1".into(),
                macro_request: "GET /login HTTP/1.1\r\n\r\n".into(),
                sequencer_manual: "tok1\ntok2".into(),
            },
            ca_fingerprint: Some("AB:CD".into()),
            repeater_options: Some(ProjectRepeaterOptions {
                update_cl: false,
                follow: 2,
                process_cookies: true,
                h2_alpn_override: true,
                h2_strip_connection: false,
                normalize_line_endings: false,
                enforce_protocol_in_redirections: true,
                reuse_h1: true,
                reuse_h2: false,
                unpack_responses: false,
            }),
            history_filter: ProjectHistoryFilter {
                text: "admin".into(),
                regex: true,
                case_sensitive: true,
                negative: true,
                method: "POST".into(),
                status: "500".into(),
                mime: "JSON".into(),
                in_scope_only: true,
                enabled: false,
                show_html: false,
                show_script: true,
                show_xml: false,
                show_css: true,
                show_other_text: false,
                show_images: true,
                show_flash: false,
                show_other_binary: false,
                show_status: [false, true, false, true],
                hide_specific: false,
                hide_items: "php".into(),
                show_specific: true,
                show_items: "json".into(),
                only_commented: true,
                only_highlighted: true,
                hide_without_response: true,
                only_parameterized: true,
                hidden_sources: vec!["scanner".into()],
                by_method: webprobe_support::method_filter::MethodFilter {
                    show_options: false,
                    ..Default::default()
                },
            },
            logger_filter: ProjectLoggerFilter {
                text: "api".into(),
                tool: Some("Repeater".into()),
                status_class: Some(4),
                mime: "json".into(),
                ticks: webprobe_support::logger::LogTicks {
                    only_notes: true,
                    ..Default::default()
                },
                logging_on: false,
                capture: Some(webprobe_support::logger::CaptureFilter {
                    by_tool: webprobe_support::logger::CaptureTool {
                        dropped: vec!["Scanner".into()],
                    },
                    ..Default::default()
                }),
                rules: crate::log_expr::LoggerRules {
                    expression: "status >= 400".into(),
                    ..Default::default()
                },
                by_method: webprobe_support::method_filter::MethodFilter {
                    show_get: false,
                    ..Default::default()
                },
            },
            site_filter: ProjectSiteFilter {
                text: "shop".into(),
                in_scope_only: true,
                hide_unrequested: true,
                rules: SiteFilterRules {
                    show_images: true,
                    hide_specific: true,
                    ..Default::default()
                },
            },
            organizer_view: ProjectOrganizerView {
                collection: 3,
                selected: Some(19),
                search: "login".into(),
                tab: 1,
                by_method: webprobe_support::method_filter::MethodFilter {
                    show_other: false,
                    ..Default::default()
                },
            },
            comparer_view: ProjectComparerView {
                sel1: Some(0),
                sel2: Some(1),
                sync: true,
                unit: "Bytes".into(),
                hex: true,
                bytes: true,
                window_open: true,
                inline: true,
            },
            api_client: ProjectApiClient::default(),
            jwt_keys: ProjectJwtKeys::default(),
            sensitive: ProjectSensitive::default(),
            authz: ProjectAuthz::default(),
            tool_settings: Default::default(),
            burp_origin: Some(ProjectBurpOrigin {
                path: "/home/user/engagement.burp".into(),
                length: 524_288,
                next_free: 453_879,
                last_number: 9,
                newest_time: 1_797_936_926,
                imported: vec![(1, 9)],
                numbers: vec![(1, 9, 1)],
                ..Default::default()
            }),
            kept: vec![kept::Kept::row(
                7,
                None,
                Some(b"{\"item\":{\"id\":7,\xff"),
                "cut off".into(),
            )],
            held_back: Some(Box::new(held_back::HeldBack {
                browser_without_sandbox: true,
                ..Default::default()
            })),
        }
    }

    fn temporary_project(tag: &str) -> PathBuf {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "webprobe-project-test-{tag}-{}-{stamp}-{sequence}.burp",
            std::process::id()
        ))
    }

    fn expect_error(result: Result<ProjectData, ProjectError>) -> String {
        match result {
            Ok(_) => panic!("expected project load to fail"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn scan_task_keeps_its_configuration_name() {
        // #830: saved from the task, given back to the task on open; an
        // older file without the field loads with none recorded.
        let task = crate::tasks::ScanTask {
            id: 7,
            name: "Crawl and audit of http://127.0.0.1:9/".into(),
            kind: crate::tasks::TaskKind::CrawlAudit {
                urls: vec!["http://127.0.0.1:9/".into()],
                audit_only: true,
            },
            state: crate::tasks::TaskState::Paused,
            done: 0,
            total: None,
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
            config_name: Some("Audit checks - light active".into()),
        };
        let saved = ProjectScanTask::save_tasks(std::slice::from_ref(&task));
        assert_eq!(
            saved[0].config_name.as_deref(),
            Some("Audit checks - light active")
        );
        let shared = crate::net::Shared::in_memory();
        ProjectScanTask::restore_all(&saved, &shared);
        let restored = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.name == task.name)
            .cloned()
            .unwrap();
        assert_eq!(
            restored.config_name.as_deref(),
            Some("Audit checks - light active")
        );
        let old: ProjectScanTask = serde_json::from_str(r#"{"name":"t"}"#).unwrap();
        assert!(old.config_name.is_none());
    }

    /// #2175: an ended crawl and audit comes back with the number of audit
    /// items it had and how many it audited.
    #[test]
    fn an_ended_crawl_and_audit_keeps_its_audit_item_numbers() {
        use crate::tasks::{ScanTask, TaskKind, TaskScanSettings, TaskState};
        let shared = crate::net::Shared::in_memory();
        let task = ScanTask {
            id: 0,
            name: "crawl and audit".into(),
            kind: TaskKind::CrawlAudit {
                urls: vec!["http://127.0.0.1:1/".into()],
                audit_only: false,
            },
            state: TaskState::Finished,
            done: 6,
            total: Some(7),
            issues_found: 3,
            errors: 0,
            created: 10,
            finished: Some(20),
            config_name: None,
        };
        let settings = TaskScanSettings::current(&shared);
        crate::tasks::insert_ended(&shared, task, settings);
        let saved = ProjectScanTask::save_all(&shared);
        let text = serde_json::to_string(&saved).unwrap();
        let saved: Vec<ProjectScanTask> = serde_json::from_str(&text).unwrap();

        let opened = crate::net::Shared::in_memory();
        ProjectScanTask::restore_all(&saved, &opened);
        let tasks = opened.tasks.lock();
        assert_eq!(tasks.len(), 1);
        assert_eq!((tasks[0].done, tasks[0].total), (6, Some(7)));
        assert_eq!(tasks[0].state, TaskState::Finished);
    }

    /// #1028: added live tasks survive the project file; an older file has
    /// none.
    #[test]
    fn live_tasks_round_trip_through_the_project() {
        let task = crate::net::LiveTask {
            id: 3,
            kind: crate::net::LiveKind::PassiveCrawl,
            proxy: false,
            repeater: true,
            intruder: true,
            url_scope: crate::net::LiveUrlScope::Custom(vec!["https://a.test/".into()]),
            skip_duplicates: true,
            paused: true,
            taken: vec!["https:a.test:443:GET:/:".into()],
            crawl: crate::net::LiveCrawlOptions {
                add_all_urls: true,
                ..Default::default()
            },
            active: false,
            configs: Vec::new(),
            settings: None,
            pool: None,
        };
        // UG-2: an active audit keeps its configuration and pool too.
        let active = crate::net::LiveTask {
            id: 4,
            kind: crate::net::LiveKind::Audit,
            active: true,
            configs: vec!["Lightweight".into()],
            settings: Some(serde_json::json!({"speed": 2})),
            pool: Some(serde_json::json!({"name": "slow", "limit": 2})),
            ..task.clone()
        };
        // #2473: a scope with rules of its own.
        let scoped = crate::net::LiveTask {
            id: 5,
            url_scope: crate::net::LiveUrlScope::Own(crate::net::ScopeRules::new(vec![
                crate::net::ScopeRule::for_prefix("https://a.test/", true),
                crate::net::ScopeRule::for_prefix("https://a.test/logout", false),
            ])),
            ..task.clone()
        };
        let tasks = ProjectTasks {
            live_tasks: vec![task.clone(), active.clone(), scoped.clone()],
            ..Default::default()
        };
        let back: ProjectTasks =
            serde_json::from_str(&serde_json::to_string(&tasks).unwrap()).unwrap();
        assert_eq!(back.live_tasks, [task, active, scoped]);
        let old: ProjectTasks = serde_json::from_str("{}").unwrap();
        assert!(old.live_tasks.is_empty());
    }

    /// #942: an auto-modified history item keeps its original request and
    /// response through the project file, binary bytes included; an item
    /// from an older file has none.
    #[test]
    fn history_originals_round_trip_and_older_items_load_without_them() {
        let entry = crate::net::HistEntry {
            id: 7,
            req_raw: b"GET / HTTP/1.1\r\nX-Probe: after\r\n\r\n".to_vec().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nrule".to_vec().into()),
            orig_req: Some(b"GET / HTTP/1.1\r\nX-Probe: before\r\n\r\n".to_vec().into()),
            orig_resp: Some(b"HTTP/1.1 200 OK\r\n\r\n\xff\x00raw".to_vec().into()),
            edited: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&ProjectHistory::from_entry(&entry)).unwrap();
        let back: ProjectHistory = serde_json::from_str(&json).unwrap();
        let e = back.to_entry();
        assert_eq!(e.orig_req.as_deref(), entry.orig_req.as_deref());
        assert_eq!(e.orig_resp.as_deref(), entry.orig_resp.as_deref());

        let plain = crate::net::HistEntry {
            id: 8,
            req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
            ..Default::default()
        };
        let json = serde_json::to_string(&ProjectHistory::from_entry(&plain)).unwrap();
        assert!(!json.contains("original_"), "{json}");
        let back: ProjectHistory = serde_json::from_str(&json).unwrap();
        assert!(back.original_request.is_none() && back.original_response.is_none());
    }

    fn sourced_rows() -> Vec<ProjectHistory> {
        use webprobe_support::hist::HistSource;
        [
            (1, HistSource::Proxy),
            (2, HistSource::Scanner),
            (3, HistSource::Crawler),
        ]
        .into_iter()
        .map(|(id, source)| {
            ProjectHistory::from_entry(&crate::net::HistEntry {
                id,
                method: "GET".into(),
                host: "lab.test".into(),
                port: 80,
                path: format!("/{id}"),
                status: "200".into(),
                req_raw: format!("GET /{id} HTTP/1.1\r\nHost: lab.test\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec().into()),
                source,
                ..Default::default()
            })
        })
        .collect()
    }

    /// #1666: a history row's source survives the project file, in the
    /// JSON form and in the database form, and comes back on the rows the
    /// engine holds. A proxied row is written as it always was.
    #[test]
    fn history_source_survives_a_json_and_a_database_project() {
        use webprobe_support::hist::HistSource;
        let json_path = temporary_project("source-json");
        let db_path = json_path.with_extension("wpdb");
        let data = ProjectData {
            history: sourced_rows().into(),
            ..Default::default()
        };
        for path in [&json_path, &db_path] {
            save(path, &data).unwrap();
            let loaded = load(path).unwrap();
            let sources: Vec<HistSource> = loaded.history.iter().map(|h| h.source).collect();
            assert_eq!(
                sources,
                [HistSource::Proxy, HistSource::Scanner, HistSource::Crawler],
                "{}",
                path.display()
            );
            let shared = crate::net::Shared::in_memory();
            apply_engine_content(&shared, &loaded);
            let held: Vec<HistSource> =
                shared.history.snapshot().iter().map(|e| e.source).collect();
            assert_eq!(held, sources);
            assert_eq!((shared.history.len(), shared.history.proxied_len()), (3, 1));
            // And out again: what the engine holds saves the same sources.
            let again = capture_engine(&shared);
            assert_eq!(
                again.history.iter().map(|h| h.source).collect::<Vec<_>>(),
                sources
            );
        }
        assert!(db::is_db_file(&db_path) && !db::is_db_file(&json_path));
        // The row forms: a name for a tool's row, nothing for the proxy's.
        let rows: Vec<String> = data
            .history
            .iter()
            .map(|h| serde_json::to_string(h).unwrap())
            .collect();
        assert!(!rows[0].contains("source"), "{}", rows[0]);
        assert!(rows[1].contains(r#""source":"scanner""#), "{}", rows[1]);
        assert!(rows[2].contains(r#""source":"crawler""#), "{}", rows[2]);
        let _ = std::fs::remove_file(&json_path);
        let _ = std::fs::remove_file(&db_path);
    }

    /// #1666: a project from before sources and the setting existed has
    /// neither key. Its rows load as the proxy's and the setting loads on.
    /// A source name a newer build wrote is kept apart from proxy traffic.
    #[test]
    fn an_older_project_loads_proxy_rows_and_the_history_setting_on() {
        use webprobe_support::hist::HistSource;
        let path = temporary_project("source-older");
        let mut data = ProjectData {
            history: sourced_rows().into(),
            ..Default::default()
        };
        data.history.truncate(1);
        save(&path, &data).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        // The file a build without the feature would have written.
        assert!(!text.contains("\"source\""), "{text}");
        assert!(!text.contains("tool_requests_in_history"), "{text}");
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.history[0].source, HistSource::Proxy);
        assert_eq!(loaded.history[0].to_entry().source, HistSource::Proxy);
        assert!(loaded.proxy.incoming_request_edits.tool_requests_in_history);
        let shared = crate::net::Shared::in_memory();
        apply_engine_settings(&shared, &loaded);
        assert!(crate::net::incoming_request_edits(&shared).tool_requests_in_history);
        let _ = std::fs::remove_file(&path);

        // A proxy section written before the switch, with other switches.
        let proxy: ProjectProxy =
            serde_json::from_str(r#"{"incoming_request_edits":{"disable_logging":true}}"#).unwrap();
        assert!(proxy.incoming_request_edits.disable_logging);
        assert!(proxy.incoming_request_edits.tool_requests_in_history);

        let row = serde_json::to_string(&data.history[0]).unwrap();
        let newer = row.replacen('{', r#"{"source":"intruder","#, 1);
        let back: ProjectHistory = serde_json::from_str(&newer).unwrap();
        assert_eq!(back.source, HistSource::Other);
        assert!(!back.to_entry().source.is_proxy());
    }

    /// #1666: the setting is saved with the project when it is off, and a
    /// headless run's save keeps the switch the run used over the one the
    /// project was opened with.
    #[test]
    fn the_history_setting_is_saved_with_the_project() {
        let path = temporary_project("source-setting");
        let mut data = ProjectData::default();
        data.proxy.incoming_request_edits.tool_requests_in_history = false;
        save(&path, &data).unwrap();
        let loaded = load(&path).unwrap();
        assert!(!loaded.proxy.incoming_request_edits.tool_requests_in_history);
        let _ = std::fs::remove_file(&path);

        let shared = crate::net::Shared::in_memory();
        apply_engine_settings(&shared, &loaded);
        assert!(!crate::net::incoming_request_edits(&shared).tool_requests_in_history);
        // The run turns it on (`--scanner-history on`).
        let mut edits = crate::net::incoming_request_edits(&shared);
        edits.tool_requests_in_history = true;
        crate::net::set_incoming_request_edits(&shared, edits);
        let saved = capture_engine_over(&shared, loaded);
        assert!(saved.proxy.incoming_request_edits.tool_requests_in_history);
        // The project's other switches are kept as loaded.
        assert_eq!(
            saved.proxy.incoming_request_edits,
            crate::net::IncomingRequestEdits::default()
        );
    }

    /// A history item keeps when its request was sent and how long the
    /// response took through the project file (Burp's `timingData()`); an
    /// unmeasured duration stays unmeasured, and an older item has none.
    #[test]
    fn history_timing_round_trips_and_older_items_load_without_it() {
        let timing = webprobe_support::hist::Timing {
            sent_ms: 1_796_000_000_123,
            start_nanos: Some(61_000_000),
            end_nanos: Some(212_500_000),
            connection: 0,
        };
        let entry = crate::net::HistEntry {
            id: 9,
            req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
            timing: Some(timing),
            ..Default::default()
        };
        let json = serde_json::to_string(&ProjectHistory::from_entry(&entry)).unwrap();
        let back: ProjectHistory = serde_json::from_str(&json).unwrap();
        assert_eq!(back.to_entry().timing, Some(timing));

        let half = webprobe_support::hist::Timing {
            start_nanos: None,
            ..timing
        };
        let entry = crate::net::HistEntry {
            timing: Some(half),
            ..entry
        };
        let json = serde_json::to_string(&ProjectHistory::from_entry(&entry)).unwrap();
        assert!(!json.contains("start_response_ns"), "{json}");
        let back: ProjectHistory = serde_json::from_str(&json).unwrap();
        assert_eq!(back.to_entry().timing, Some(half));

        let old: ProjectHistory = serde_json::from_str(
            r#"{"id":1,"timestamp":1,"method":"GET","host":"a","port":80,"path":"/","status":"","request":"GET / HTTP/1.1\r\n\r\n","response":null,"note":null}"#,
        )
        .unwrap();
        assert!(old.to_entry().timing.is_none());
    }

    /// #942 review: save refuses what load would refuse.
    #[test]
    fn save_refuses_a_file_past_the_load_limit() {
        assert!(!written_too_large(MAX_PROJECT_FILE_BYTES));
        assert!(written_too_large(MAX_PROJECT_FILE_BYTES + 1));
    }

    #[test]
    fn round_trip_preserves_every_field() {
        let path = temporary_project("round-trip");
        let data = sample();

        save(&path, &data).unwrap();
        let loaded = load(&path).unwrap();

        assert_eq!(
            serde_json::to_value(&loaded).unwrap(),
            serde_json::to_value(&data).unwrap()
        );
        assert_eq!(loaded.version, written_version(&data));
        let _ = std::fs::remove_file(&path);
    }

    /// #698 g: a project file carries the oldest reader that can rewrite it
    /// without losing fields (`version_floor`). The floor survives a
    /// load/save round trip: a build must not silently drop it the way the
    /// post-v2 path fields were dropped by older builds.
    #[test]
    fn version_floor_round_trips_through_the_file() {
        let path = temporary_project("floor");
        let body = serde_json::json!({
            "version": PROJECT_VERSION,
            "version_floor": PROJECT_VERSION + 1,
        });
        std::fs::write(&path, format!("{PROJECT_MAGIC} {PROJECT_VERSION}\n{body}")).unwrap();
        let loaded = load(&path).unwrap();
        let out = temporary_project("floor-out");
        save(&out, &loaded).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            text.contains("\"version_floor\""),
            "the floor was dropped on rewrite"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    /// #698 g: a build that reads a floor newer than its own warns on load:
    /// re-saving from here drops the newer fields. A file at or below the
    /// build's floor, or with none, loads without the warning.
    #[test]
    fn a_newer_version_floor_warns_on_load() {
        let mut data = ProjectData::default();
        assert_eq!(data.version_floor, PROJECT_VERSION_FLOOR);
        assert!(version_floor_warning(&data).is_none());
        data.version_floor = 0;
        assert!(version_floor_warning(&data).is_none());
        data.version_floor = PROJECT_VERSION_FLOOR + 1;
        let warning = version_floor_warning(&data).unwrap();
        assert!(warning.contains("newer"), "{warning}");
        assert!(
            warning.contains(&(PROJECT_VERSION_FLOOR + 1).to_string()),
            "{warning}"
        );
    }

    /// #802: a project saved before the three protocol flags existed has
    /// Repeater options without them: off, on, off (the new-app defaults).
    #[test]
    fn older_repeater_options_get_the_protocol_flag_defaults() {
        let o: ProjectRepeaterOptions =
            serde_json::from_str(r#"{"update_cl":true,"follow":1,"process_cookies":true}"#)
                .unwrap();
        assert!(!o.h2_alpn_override);
        assert!(o.h2_strip_connection);
        assert!(o.normalize_line_endings && o.unpack_responses);
        assert!(!o.enforce_protocol_in_redirections);
    }

    /// Issue #508: a file written before tab history, the Logger row's
    /// tool/source link, the Decoder step's hex flag, saved Intruder
    /// results and Repeater options existed still loads, with defaults.
    #[test]
    fn a_project_from_before_keeps_its_palette_and_a_new_one_follows_the_system() {
        let old: Appearance = serde_json::from_str(r#"{"palette":"dark"}"#).unwrap();
        assert_eq!(old.palette, "dark");
        assert!(!old.follow_system);
        assert!(Appearance::default().follow_system);
    }

    #[test]
    fn a_project_with_the_old_method_field_shows_every_other_method() {
        let old: ProjectHistoryFilter =
            serde_json::from_str(r#"{"method":"POST","show_css":true}"#).unwrap();
        assert_eq!(old.method, "POST");
        assert!(old.by_method.is_all() && old.show_css);
        let old: ProjectLoggerFilter = serde_json::from_str(r#"{"mime":"json"}"#).unwrap();
        assert!(old.by_method.is_all());
        let old: SiteFilterRules = serde_json::from_str(r#"{"show_css":true}"#).unwrap();
        assert!(old.by_method.is_all());
        let old: ProjectOrganizerView = serde_json::from_str(r#"{"tab":1}"#).unwrap();
        assert!(old.by_method.is_all());
    }

    #[test]
    fn older_project_loads_without_the_issue_508_fields() {
        let mut v = serde_json::to_value(sample()).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj["repeaters"][0]
            .as_object_mut()
            .unwrap()
            .remove("history");
        obj["logger"][0].as_object_mut().unwrap().remove("source");
        obj["logger"][0].as_object_mut().unwrap().remove("hist_id");
        obj["decoder"]["steps"][0]
            .as_object_mut()
            .unwrap()
            .remove("hex");
        obj["intruder"].as_object_mut().unwrap().remove("results");
        obj.remove("repeater_options");
        for k in [
            "history_filter",
            "logger_filter",
            "site_filter",
            "organizer_view",
            "comparer_view",
        ] {
            obj.remove(k);
        }
        let d = import_json(&serde_json::to_string(&v).unwrap()).unwrap();
        assert!(d.repeaters[0].history.is_empty());
        assert_eq!(d.logger[0].source, "");
        assert_eq!(d.logger[0].hist_id, None);
        assert!(!d.decoder.steps[0].hex);
        assert!(d.intruder.results.is_empty());
        assert!(d.repeater_options.is_none());
        assert_eq!(d.history_filter, ProjectHistoryFilter::default());
        assert!(d.history_filter.hide_specific && !d.history_filter.show_css);
        assert_eq!(d.logger_filter, ProjectLoggerFilter::default());
        assert!(d.logger_filter.logging_on);
        assert_eq!(d.site_filter, ProjectSiteFilter::default());
        assert_eq!(d.organizer_view, ProjectOrganizerView::default());
        assert_eq!(d.comparer_view, ProjectComparerView::default());
        assert_eq!(d.comparer_view.unit, "Words");
    }

    /// J-01: a file written before the scanner / proxy / tasks / layout /
    /// editors / crawl sections existed still loads, with defaults.
    #[test]
    fn pre_j01_file_loads_with_defaults_for_new_sections() {
        let mut v = serde_json::to_value(sample()).unwrap();
        let obj = v.as_object_mut().unwrap();
        for k in [
            "crawl_items",
            "site_links",
            "site_forms",
            "crawled_pages",
            "scanner",
            "proxy",
            "tasks",
            "layout",
            "editors",
        ] {
            assert!(obj.remove(k).is_some(), "{k} missing from sample");
        }
        obj["issues"][0]
            .as_object_mut()
            .unwrap()
            .remove("timestamp");
        obj["logger"][0].as_object_mut().unwrap().remove("mime");
        let text = format!("{PROJECT_MAGIC} 2\n{}", serde_json::to_string(&v).unwrap());
        let d = import_json(&text).unwrap();
        assert_eq!(d.scanner, ProjectScanner::default());
        assert_eq!(d.scanner.speed, 1);
        assert_eq!(d.proxy, ProjectProxy::default());
        assert!(d.proxy.ws_intercept_client && d.tasks.live_audit && d.tasks.live_passive_crawl);
        assert_eq!(d.layout, ProjectLayout::default());
        assert_eq!(d.editors, ProjectEditors::default());
        assert!(d.crawl_items.is_empty() && d.site_links.is_empty());
        assert!(d.site_forms.is_empty());
        assert!(d.crawled_pages.is_empty());
        assert_eq!(d.issues[0].timestamp, 0);
        assert_eq!(d.logger[0].mime, "");
        assert_eq!(d.history.len(), 1);
        // And the new sections round-trip.
        let back = import_json(&export_json(&sample()).unwrap()).unwrap();
        assert_eq!(back.layout.tab, "repeater");
        assert_eq!(back.proxy.listeners[0].port, 18_090);
        assert_eq!(
            back.editors.comparer_items,
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn comparer_bytes_round_trip_and_older_projects_load_without_them() {
        let mut data = sample();
        data.editors.comparer_raws = vec![None, Some("AP/+QQ==".into())];
        let back = import_json(&export_json(&data).unwrap()).unwrap();
        assert_eq!(back.editors.comparer_raws, data.editors.comparer_raws);
        // No bytes: the field is left out of the file, and a file without it
        // still loads.
        let plain = export_json(&sample()).unwrap();
        assert!(!plain.contains("comparer_raws"));
        assert!(
            import_json(&plain)
                .unwrap()
                .editors
                .comparer_raws
                .is_empty()
        );
    }

    #[test]
    fn comparer_requests_round_trip_and_older_projects_load_without_them() {
        let mut data = sample();
        data.editors.comparer_sent = vec![
            None,
            Some(ProjectSent {
                request: "R0VUIC8=".into(),
                host: "a.test".into(),
                port: 8443,
                https: true,
            }),
        ];
        let back = import_json(&export_json(&data).unwrap()).unwrap();
        assert_eq!(back.editors.comparer_sent, data.editors.comparer_sent);
        let plain = export_json(&sample()).unwrap();
        assert!(!plain.contains("comparer_sent"));
        let old = import_json(&plain).unwrap();
        assert!(old.editors.comparer_sent.is_empty());
    }

    #[test]
    fn save_new_never_replaces_an_existing_project() {
        let path = temporary_project("exclusive");
        let _ = std::fs::remove_file(&path);
        let original = sample();
        save_new(&path, &original).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(save_new(&path, &ProjectData::default()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let restored = load(&path).unwrap();
        assert_eq!(restored.repeaters.len(), original.repeaters.len());
        assert_eq!(restored.scope.len(), original.scope.len());
        assert_eq!(restored.layout.tab, original.layout.tab);
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn save_new_refuses_a_dangling_symlink() {
        let path = temporary_project("exclusive-link");
        let _ = std::fs::remove_file(&path);
        std::os::unix::fs::symlink(path.with_extension("absent"), &path).unwrap();
        assert!(save_new(&path, &ProjectData::default()).is_err());
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn save_writes_magic_header_before_json() {
        let path = temporary_project("header");
        save(&path, &sample()).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let first = text.lines().next().unwrap();
        assert_eq!(first, format!("{PROJECT_MAGIC} {PROJECT_VERSION_PLAIN}"));
        assert!(text.trim_start_matches(first).trim_start().starts_with('{'));
        let _ = std::fs::remove_file(&path);
    }

    /// #1026 (2): a project that names a key by keychain reference is
    /// written as format 3, which builds from before references refuse to
    /// open (they read up to 2); every other project stays format 2. Both
    /// load here, and the reference survives.
    #[test]
    fn a_project_with_a_key_reference_needs_the_newer_format() {
        let path = temporary_project("keychain-version");
        let mut data = sample();
        save(&path, &data).unwrap();
        let header = |path: &Path| {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(header(&path), format!("{PROJECT_MAGIC} 2"));
        data.proxy
            .client_certificates
            .push(ProjectClientCertificate {
                host: "kc.test".into(),
                key_keychain: "keychain:client-cert-key/kc.test/ab/cd".into(),
                ..Default::default()
            });
        save(&path, &data).unwrap();
        assert_eq!(header(&path), format!("{PROJECT_MAGIC} 3"));
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            body.contains("\"version\": 3"),
            "the body agrees with the header"
        );
        let loaded = load(&path).unwrap();
        assert_eq!(
            loaded
                .proxy
                .client_certificates
                .last()
                .unwrap()
                .key_keychain,
            "keychain:client-cert-key/kc.test/ab/cd"
        );
        // An older build's check: it reads up to format 2.
        const { assert!(PROJECT_VERSION > PROJECT_VERSION_PLAIN) };
        assert!(matches!(
            check_supported(PROJECT_VERSION + 1, "x"),
            Err(ProjectError::NewerThanSupported { .. })
        ));
        let _ = std::fs::remove_file(&path);
    }

    /// #886 item 3: a project opened from a file with no floor (an older
    /// build's) and saved again carries this build's floor, so an older
    /// reader still warns before dropping fields.
    #[test]
    fn a_resaved_project_carries_this_builds_floor() {
        let path = temporary_project("floor-resave");
        let mut data = sample();
        data.version_floor = 0;
        save(&path, &data).unwrap();
        assert_eq!(load(&path).unwrap().version_floor, PROJECT_VERSION_FLOOR);
        let bytes = document_bytes(&data).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(&format!("\"version_floor\": {PROJECT_VERSION_FLOOR}")),
            "{}",
            &text[..200.min(text.len())]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_accepts_legacy_bare_json() {
        let path = temporary_project("legacy");
        let legacy = r#"{
            "version": 1,
            "saved_at": 123,
            "history": [{
                "id": 1, "timestamp": 2, "method": "GET", "host": "old.test",
                "port": 80, "path": "/", "status": "200",
                "request": "GET / HTTP/1.1\r\n\r\n", "response": null, "note": null
            }]
        }"#;
        std::fs::write(&path, legacy).unwrap();

        let loaded = load(&path).unwrap();
        assert_eq!(loaded.history.len(), 1);
        assert_eq!(loaded.history[0].host, "old.test");
        assert_eq!(loaded.version, 1, "the format the file was written in");
        assert!(loaded.logger.is_empty());
        assert!(loaded.organizer.is_empty());
        assert!(loaded.target.is_empty());
        assert_eq!(loaded.listener_port, 8080);
        assert_eq!(loaded.appearance, Appearance::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_accepts_older_header_version() {
        let path = temporary_project("older-header");
        std::fs::write(
            &path,
            b"WEBPROBE PROJECT 1\n{\"version\":1,\"history\":[]}\n",
        )
        .unwrap();

        let loaded = load(&path).unwrap();
        assert_eq!(loaded.version, 1, "the header's format");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_wrong_magic() {
        let path = temporary_project("magic");
        std::fs::write(&path, b"WEBPROBE PROJECTX 2\n{\"version\":2}").unwrap();

        let err = expect_error(load(&path));
        assert!(err.contains("magic"), "{err}");

        std::fs::write(&path, b"some other tool's file\n{}").unwrap();
        let err = expect_error(load(&path));
        assert!(err.contains("magic"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_newer_version() {
        let path = temporary_project("version");
        let newer = PROJECT_VERSION + 1;
        std::fs::write(
            &path,
            format!("{PROJECT_MAGIC} {newer}\n{{\"version\":{newer}}}"),
        )
        .unwrap();

        let err = expect_error(load(&path));
        assert!(err.contains("version"), "{err}");
        assert!(err.contains("newer"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_truncated_file() {
        let path = temporary_project("truncated");
        save(&path, &sample()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();

        let err = expect_error(load(&path));
        assert!(err.contains("parse"), "{err}");
        let _ = std::fs::remove_file(&path);

        // A header with no body is also truncated.
        std::fs::write(&path, b"WEBPROBE PROJECT 2\n").unwrap();
        let err = expect_error(load(&path));
        assert!(err.contains("parse"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_malformed_json() {
        let path = temporary_project("malformed");
        std::fs::write(&path, b"{\"version\": 1").unwrap();

        let err = expect_error(load(&path));

        assert!(err.contains("parse"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_reports_missing_file() {
        let path = temporary_project("missing");
        let err = expect_error(load(&path));

        assert!(err.contains("read"), "{err}");
    }

    #[test]
    fn save_rejects_path_without_file_name() {
        let err = match save(Path::new("/"), &sample()) {
            Ok(()) => panic!("expected save to fail"),
            Err(err) => err.to_string(),
        };

        assert!(err.contains("file name"), "{err}");
    }

    #[test]
    fn save_creates_missing_parent_directory() {
        let root = temporary_project("missing-parent");
        let path = root.join("share").join("webprobe").join("project.burp");
        assert!(!path.parent().unwrap().exists());

        save(&path, &sample()).unwrap();
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn save_leaves_no_temporary_file() {
        // A private directory: parallel tests in this process also write temp
        // files into the shared temp dir, so a global count would race.
        let dir = temporary_project("atomic-dir");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("project.burp");

        save(&path, &sample()).unwrap();
        assert!(path.exists());

        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["project.burp".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unicode_and_crlf_bodies_survive() {
        let path = temporary_project("unicode");
        let mut data = sample();
        let request = "GET /caf\u{e9}/\u{65e5}\u{672c}\u{8a9e}?q=\u{2713} HTTP/1.1\r\nHost: ex\u{e4}mple.test\r\nX-Emoji: \u{1f600}\r\n\r\nna\u{ef}ve\r\n";
        let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\u{4f60}\u{597d}\r\n\u{1f680}";
        data.history[0].request = request.into();
        data.history[0].response = Some(response.into());
        data.history[0].note = Some("n\u{f6}te \u{2713}".into());
        data.decoder.input = "\u{fffd}\u{4e16}\u{754c}".into();

        save(&path, &data).unwrap();
        let loaded = load(&path).unwrap();

        assert_eq!(loaded.history[0].request, request);
        assert_eq!(
            loaded.history[0].response.as_deref(),
            Some(response.as_bytes())
        );
        assert_eq!(
            loaded.history[0].note.as_deref(),
            Some("n\u{f6}te \u{2713}")
        );
        assert_eq!(loaded.decoder.input, "\u{fffd}\u{4e16}\u{754c}");
        assert!(loaded.history[0].request.windows(2).any(|w| w == b"\r\n"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn settings_export_import_and_restore_defaults_leave_the_data_alone() {
        let full = sample();
        let exported = settings_only(&full);
        // Data is gone, settings stay.
        assert!(
            exported.history.is_empty()
                && exported.issues.is_empty()
                && exported.repeaters.is_empty()
                && exported.websockets.is_empty()
        );
        assert_eq!(exported.session_rules.len(), full.session_rules.len());
        assert_eq!(exported.scope.len(), full.scope.len());
        assert_eq!(exported.intercept_rules, full.intercept_rules);
        let jar = exported.cookie_jar.as_ref().unwrap();
        assert!(jar.cookies.is_empty());
        assert_eq!(jar.update_from, ["Proxy", "Repeater"]);

        // Import those settings into another project: its traffic and its
        // stored cookies survive, its rules are replaced.
        let other = ProjectData {
            history: full.history.clone(),
            cookie_jar: Some(ProjectCookieJar {
                cookies: full.cookie_jar.as_ref().unwrap().cookies.clone(),
                update_from: vec!["Proxy".into()],
                apply_to: Vec::new(),
            }),
            ..Default::default()
        };
        let merged = apply_settings(&other, &exported);
        assert_eq!(merged.history.len(), full.history.len());
        assert_eq!(merged.session_rules.len(), full.session_rules.len());
        let jar = merged.cookie_jar.as_ref().unwrap();
        assert_eq!(jar.cookies.len(), 2);
        assert_eq!(jar.update_from, ["Proxy", "Repeater"]);

        // Restore defaults: rules cleared, data and port kept.
        let mut configured = full.clone();
        configured.listener_port = 9191;
        let reset = with_default_settings(&configured);
        assert!(
            reset.session_rules.is_empty() && reset.scope.is_empty() && reset.macros.is_empty()
        );
        assert!(
            reset.intercept_rules.is_none(),
            "None restores Burp's default rules on load"
        );
        assert_eq!(reset.history.len(), full.history.len());
        assert_eq!(reset.listener_port, 9191);
        assert_eq!(reset.cookie_jar.as_ref().unwrap().cookies.len(), 2);
        assert_eq!(reset.cookie_jar.as_ref().unwrap().update_from, ["Proxy"]);
    }

    /// #1980: a settings file holds settings alone, and all of them go in and
    /// back to their defaults.
    #[test]
    fn settings_go_both_ways_and_nothing_else_does() {
        const CONTENT: &str = "content-of-the-project";
        let intruder = ProjectIntruder {
            base_request: CONTENT.into(),
            ..sample().intruder
        };
        let live_task: crate::net::LiveTask = serde_json::from_value(serde_json::json!({
            "id": 1, "kind": "Audit", "proxy": true, "repeater": false, "intruder": false,
            "url_scope": "Suite", "skip_duplicates": true, "taken": [CONTENT],
        }))
        .unwrap();
        let project = ProjectData {
            out_of_scope_requests: Some(ProjectOutOfScope {
                drop_all_out_of_scope: true,
                scope_option: "suite".into(),
                ..Default::default()
            }),
            intruder: intruder.clone(),
            intruder_tabs: vec![intruder],
            sequencer: ProjectSequencer {
                field: CONTENT.into(),
                ..Default::default()
            },
            collaborator: ProjectCollaborator {
                payloads: vec![CONTENT.into()],
                poll_secs: Some(7),
                ..Default::default()
            },
            tasks: ProjectTasks {
                scans: vec![
                    serde_json::from_value(serde_json::json!({ "name": CONTENT })).unwrap(),
                ],
                live_tasks: vec![live_task],
                ..Default::default()
            },
            ..sample()
        };
        let exported = settings_only(&project);
        let text = export_json(&exported).unwrap();
        assert!(!text.contains(CONTENT), "{text}");
        assert_eq!(exported.tasks.live_tasks.len(), 1);

        let loaded = apply_settings(&ProjectData::default(), &exported);
        assert!(loaded.out_of_scope_requests.unwrap().drop_all_out_of_scope);
        assert_eq!(loaded.collaborator.poll_secs, Some(7));

        let reset = with_default_settings(&project);
        assert!(reset.out_of_scope_requests.is_none());
        assert_eq!(reset.collaborator.poll_secs, None);
        assert_eq!(reset.collaborator.payloads, [CONTENT]);
        assert_eq!(
            (reset.tasks.scans.len(), reset.tasks.live_tasks.len()),
            (1, 1)
        );
        assert_eq!(reset.intruder_tabs.len(), 1);
    }

    /// Review finding 16: a binary Repeater response survives save and load.
    /// AR-09: a tab whose request body is binary keeps the bytes in the
    /// project file, and a load makes the send path find them again.
    #[test]
    fn binary_repeater_request_body_survives_a_save_and_load() {
        let body = [0x00, 0xff, 0xfe, 0x00, 0xc3, 0x28, 0x41, 0x52, 0x30, 0x39];
        let head = "POST /ar09-save HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
        let raw = [head.as_bytes(), &body].concat();
        webprobe_support::util::remember_binary_body(&raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let tab = ProjectRepeater {
            name: "1".into(),
            host: "h".into(),
            port: 80,
            https: false,
            request: text.clone(),
            response: None,
            result_line: String::new(),
            response_b64: None,
            request_body_b64: ProjectRepeater::encode_request_body(&text),
            history: Vec::new(),
            sni: None,
            made_by: None,
            options: None,
            text_tags: Vec::new(),
            ws: None,
        };
        assert!(tab.request_body_b64.is_some());
        let json = serde_json::to_string(&tab).unwrap();
        // A second body with the same lossy text takes the registry slot, as
        // a restart would have emptied it.
        let other = [
            head.as_bytes(),
            &[0x00, 0xfd, 0xfc, 0x00, 0xc3, 0x28, 0x41, 0x52, 0x30, 0x39],
        ]
        .concat();
        assert_eq!(String::from_utf8_lossy(&other), text);
        webprobe_support::util::remember_binary_body(&other);
        assert_eq!(
            webprobe_support::util::restore_binary_body(text.as_bytes()),
            other
        );
        let back: ProjectRepeater = serde_json::from_str(&json).unwrap();
        back.restore_request_body();
        assert_eq!(
            webprobe_support::util::restore_binary_body(text.as_bytes()),
            raw
        );
        // A text body stores nothing, and an older file without the field loads.
        assert!(ProjectRepeater::encode_request_body("POST / HTTP/1.1\r\n\r\nplain").is_none());
        let old: ProjectRepeater = serde_json::from_str(
            r#"{"name":"1","host":"h","port":80,"request":"GET / HTTP/1.1\r\n\r\n","response":null,"result_line":""}"#,
        )
        .unwrap();
        assert!(old.request_body_b64.is_none());
        old.restore_request_body();
    }

    /// A Repeater history entry keeps a binary request body the same way the
    /// live tab does, and an older entry without the field still loads.
    #[test]
    fn repeater_history_keeps_a_binary_request_body_and_old_entries_load() {
        let body = [0xff, 0xfe];
        let head = "POST /hist-core HTTP/1.1\r\nHost: h\r\n\r\n";
        let raw = [head.as_bytes(), &body].concat();
        webprobe_support::util::remember_binary_body(&raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let entry = ProjectRepeaterHistory {
            request: text.clone(),
            response: None,
            response_b64: None,
            status: "200".into(),
            request_body_b64: ProjectRepeater::encode_request_body(&text),
        };
        assert!(entry.request_body_b64.is_some());
        let json = serde_json::to_string(&entry).unwrap();
        // Same lossy text, different bytes: the registry now holds the other
        // body, as a restart would have emptied it.
        let other = [head.as_bytes(), &[0xfd, 0xfc]].concat();
        assert_eq!(String::from_utf8_lossy(&other), text);
        webprobe_support::util::remember_binary_body(&other);
        assert_eq!(
            webprobe_support::util::restore_binary_body(text.as_bytes()),
            other
        );
        let back: ProjectRepeaterHistory = serde_json::from_str(&json).unwrap();
        back.restore_request_body();
        assert_eq!(
            webprobe_support::util::restore_binary_body(text.as_bytes()),
            raw
        );
        let old: ProjectRepeaterHistory = serde_json::from_str(
            r#"{"request":"GET / HTTP/1.1\r\n\r\n","response":null,"status":"200"}"#,
        )
        .unwrap();
        assert!(old.request_body_b64.is_none());
        old.restore_request_body();
    }

    /// AR-02: a headless save holds everything the engine recorded, and the
    /// file loads back.
    #[test]
    fn capture_engine_keeps_history_issues_site_map_links_and_websockets() {
        let shared = crate::net::Shared::new();
        let entry = |id: u64, path: &str| crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: path.into(),
            status: "200".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        shared.history.push(entry(1, "/seen"));
        shared.add_crawl_items([entry(2, "/crawled")]);
        shared
            .crawl
            .links
            .lock()
            .insert(("http://h.test".into(), "/linked".into()));
        crate::scan::add_issues(
            &shared,
            vec![crate::scan::mk("low", "Found", &entry(1, "/seen"), "d")],
        );
        shared
            .ws
            .history
            .push(webprobe_session::ws_history::WsEntry {
                id: 0,
                ts: 1,
                host: "h.test".into(),
                direction: "client -> server".into(),
                opcode: "text".into(),
                payload: b"hi".to_vec().into(),
                socket: 1,
            });
        let data = capture_engine(&shared);
        assert_eq!(data.history.len(), 1);
        assert_eq!(data.crawl_items.len(), 1);
        assert_eq!(
            data.site_links,
            [("http://h.test".to_string(), "/linked".to_string())]
        );
        assert_eq!(data.issues.len(), 1);
        assert_eq!(data.websockets.len(), 1);
        assert!(data.cookie_jar.is_some());
        let back = import_json(&export_json(&data).unwrap()).unwrap();
        assert_eq!(back.crawl_items.len(), 1);
        assert_eq!(back.websockets.len(), 1);
    }

    /// #650 item 6: a saved connection keeps its TLS flag and port when the
    /// project is opened again (under the connection's new id).
    #[test]
    fn a_reopened_websocket_row_keeps_its_service() {
        let shared = crate::net::Shared::new();
        for (socket, payload) in [(1, "hi"), (2, "other")] {
            shared
                .ws
                .history
                .push(webprobe_session::ws_history::WsEntry {
                    id: 0,
                    ts: 1,
                    host: "h.test".into(),
                    direction: "client -> server".into(),
                    opcode: "text".into(),
                    payload: payload.as_bytes().to_vec().into(),
                    socket,
                });
        }
        shared.ws.closed.lock().insert(1, true, 8443);
        shared.ws.came_in(1, 8081);
        let data = capture_engine(&shared);
        assert_eq!(
            data.websocket_services,
            [ProjectWsService {
                socket: 1,
                tls: true,
                port: 8443,
                listener: 8081
            }],
            "only connections WebProbe knows"
        );
        let back = import_json(&export_json(&data).unwrap()).unwrap();
        let reopened = crate::net::Shared::new();
        reopened.ws.next_socket.store(40, Ordering::SeqCst);
        apply_engine_content(&reopened, &back);
        let socket_of = |payload: &str| {
            let rows = reopened.ws.history.every_row();
            rows.iter()
                .find(|r| &r.payload[..] == payload.as_bytes())
                .map(|r| r.socket)
                .unwrap()
        };
        assert_ne!(socket_of("hi"), 1, "renumbered");
        assert_eq!(reopened.ws.service_of(socket_of("hi")), Some((true, 8443)));
        assert_eq!(reopened.ws.service_of(socket_of("other")), None);
        assert_eq!(reopened.ws.listener_of(socket_of("hi")), Some(8081));
        assert_eq!(reopened.ws.listener_of(socket_of("other")), None);
        let old: ProjectData = {
            let mut v = serde_json::to_value(&data).unwrap();
            v.as_object_mut().unwrap().remove("websocket_services");
            serde_json::from_value(v).unwrap()
        };
        assert!(old.websocket_services.is_empty(), "an older file has none");
    }

    #[test]
    fn binary_repeater_response_round_trips() {
        let bytes = vec![b'H', 0xff, 0x00, 0xfe];
        let (response, response_b64) = ProjectRepeater::encode_response(Some(&bytes));
        let tab = ProjectRepeater {
            name: "1".into(),
            host: "h".into(),
            port: 80,
            https: false,
            request: String::new(),
            response,
            result_line: String::new(),
            response_b64,
            request_body_b64: None,
            history: Vec::new(),
            sni: None,
            made_by: None,
            options: None,
            text_tags: Vec::new(),
            ws: None,
        };
        let back: ProjectRepeater =
            serde_json::from_str(&serde_json::to_string(&tab).unwrap()).unwrap();
        assert_eq!(back.response_bytes(), Some(bytes));
    }

    /// Review finding 12: saving keeps the project file's permissions.
    #[cfg(unix)]
    #[test]
    fn save_keeps_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wp-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json");
        save(&path, &ProjectData::default()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        save(&path, &ProjectData::default()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #247: a project that does not exist yet is private from its first
    /// save. The project holds captured traffic, cookies and findings.
    #[cfg(unix)]
    #[test]
    fn first_save_creates_a_private_project_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wp-perm-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("new.json");
        assert!(!path.exists());
        save(&path, &ProjectData::default()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "the first save must not inherit the process umask"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review finding 12: saves to different files are queued, not merged,
    /// so a settings snapshot can never replace a pending project autosave.
    #[test]
    fn background_saves_to_different_files_all_land() {
        let dir = std::env::temp_dir().join(format!("wp-saver2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..5u64 {
            for name in ["a.json", "b.json"] {
                let data = ProjectData {
                    saved_at: i,
                    ..Default::default()
                };
                save_in_background(dir.join(name), data, Box::new(|r| r.unwrap()));
            }
        }
        // A `done` that panics does not take the worker down.
        save_in_background(
            dir.join("c.json"),
            ProjectData::default(),
            Box::new(|_| panic!("callback failure")),
        );
        save_in_background(
            dir.join("d.json"),
            ProjectData::default(),
            Box::new(|r| r.unwrap()),
        );
        wait_for_saves();
        for name in ["a.json", "b.json"] {
            assert_eq!(load(&dir.join(name)).unwrap().saved_at, 4, "{name}");
        }
        assert!(
            load(&dir.join("d.json")).is_ok(),
            "the queue kept running after a panicking callback"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Saves queued while one is running collapse to the latest snapshot,
    /// and `wait_for_saves` returns only once that one is on disk.
    #[test]
    fn background_saves_keep_the_latest_snapshot() {
        let dir = std::env::temp_dir().join(format!("wp-saver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json");
        let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for i in 0..20u64 {
            let data = ProjectData {
                saved_at: i,
                history: (0..200)
                    .map(|k| {
                        ProjectHistory::from_entry(&crate::net::HistEntry {
                            id: k,
                            req_raw: vec![b'x'; 2000].into(),
                            ..Default::default()
                        })
                    })
                    .collect(),
                ..Default::default()
            };
            let d = done.clone();
            save_in_background(
                path.clone(),
                data,
                Box::new(move |r| {
                    r.unwrap();
                    d.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }),
            );
        }
        wait_for_saves();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.saved_at, 19, "the last snapshot wins");
        assert_eq!(loaded.history.len(), 200);
        let n = done.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=20).contains(&n), "{n} saves ran");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Proxy history keeps bodies in the on-disk store, and a project
    /// written from those handles reads back byte for byte.
    #[test]
    fn history_bodies_are_spilled_and_saved_exactly() {
        let shared = crate::net::Shared::new();
        let body: Vec<u8> = (0..5000u32).map(|i| (i % 256) as u8).collect();
        shared.push_history(crate::net::HistEntry {
            id: 1,
            req_raw: b"GET / HTTP/1.1\r\n\r\n".into(),
            resp_raw: Some(body.clone().into()),
            ..Default::default()
        });
        let e = shared.history.snapshot()[0].clone();
        if cfg!(unix) {
            assert!(e.resp_raw.as_ref().unwrap().is_stored());
        }
        let dir = std::env::temp_dir().join(format!("wp-spill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json");
        let data = ProjectData {
            history: vec![ProjectHistory::from_entry(&e)].into(),
            ..Default::default()
        };
        save(&path, &data).unwrap();
        let back = load(&path).unwrap().history[0].to_entry();
        assert_eq!(back.resp_raw.unwrap(), body);
        assert_eq!(back.req_raw, "GET / HTTP/1.1\r\n\r\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// N-06 baseline (WEBPROBE_BENCH=1, WEBPROBE_BENCH_N items, default
    /// 20000): memory held by history and the time of one full project
    /// save, which autosave repeats every minute on the UI thread.
    #[test]
    fn history_memory_and_save_baseline() {
        if std::env::var("WEBPROBE_BENCH").as_deref() != Ok("1") {
            return;
        }
        // Anonymous memory: what history costs the process. File-backed
        // pages of the body store are reported apart; the kernel can drop
        // and reread them.
        let field = |name: &str| {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with(name))
                        .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
                })
                .unwrap_or(0)
        };
        let rss = || field("RssAnon:");
        let n: usize = std::env::var("WEBPROBE_BENCH_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20_000);
        let before = rss();
        let body = "x".repeat(4096);
        let shared = crate::net::Shared::new();
        for i in 0..n {
            shared.push_history(crate::net::HistEntry {
                id: i as u64,
                method: "GET".into(),
                host: "app.test".into(),
                port: 80,
                path: format!("/item/{i}?q=1"),
                status: "200".into(),
                req_raw: format!("GET /item/{i}?q=1 HTTP/1.1\r\nHost: app.test\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}")
                        .into_bytes()
                        .into(),
                ),
                ..Default::default()
            });
        }
        let held = rss();
        // Not the temp dir: /tmp is often tmpfs (RAM).
        let dir = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".cache/webprobe")
            .join(format!("hist-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.json");
        let t0 = std::time::Instant::now();
        let data = ProjectData {
            history: shared
                .history
                .snapshot()
                .iter()
                .map(ProjectHistory::from_entry)
                .collect(),
            ..Default::default()
        };
        save(&path, &data).unwrap();
        let save_ms = t0.elapsed().as_millis();
        let peak = rss();
        let size = std::fs::metadata(&path).unwrap().len();
        let line = format!(
            "history n={n}: anonymous memory held {} MB (body store pages {} MB, reclaimable), during save {} MB more, save {save_ms} ms, file {} MB\n",
            held.saturating_sub(before) / 1024,
            field("RssFile:") / 1024,
            peak.saturating_sub(held) / 1024,
            size / 1_048_576
        );
        eprint!("{line}");
        std::fs::write("/tmp/history-bench.txt", line).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_and_issues_convert_both_ways() {
        let e = crate::net::HistEntry {
            id: 4,
            ts: 1_800_000_000,
            method: "POST".into(),
            host: "app.test".into(),
            port: 8443,
            https: true,
            path: "/login.php?x=1".into(),
            status: "200".into(),
            req_raw: b"POST /login.php?x=1 HTTP/1.1\r\nHost: app.test\r\n\r\nu=a"
                .to_vec()
                .into(),
            resp_raw: Some(vec![b'H', 0xff, 0x00, b'\n'].into()),
            note: Some("n".into()),
            ..Default::default()
        };
        let e = crate::net::HistEntry {
            highlight: Some(3),
            edited: true,
            ip: "192.0.2.7".into(),
            listener_port: 8443,
            ..e
        };
        let json = serde_json::to_string(&ProjectHistory::from_entry(&e)).unwrap();
        let back: ProjectHistory = serde_json::from_str(&json).unwrap();
        let back = back.to_entry();
        assert_eq!(
            (
                back.highlight,
                back.edited,
                back.ip.as_str(),
                back.listener_port
            ),
            (Some(3), true, "192.0.2.7", 8443),
            "table state survives a reopen"
        );
        assert_eq!(
            (
                back.id,
                back.ts,
                back.method.as_str(),
                back.port,
                back.https
            ),
            (4, 1_800_000_000, "POST", 8443, true)
        );
        assert_eq!(
            (back.req_raw.clone(), back.resp_raw.clone()),
            (e.req_raw.clone(), e.resp_raw.clone())
        );
        assert_eq!(back.resp_len, 4);
        assert!(back.params, "derived columns are recomputed");
        assert_eq!(back.extension, "php");
        let issue = webprobe_support::issues::ScanIssue {
            id: 9,
            sev: "high".into(),
            name: "SQL injection".into(),
            confidence: "Firm".into(),
            type_id: 1_049_088,
            evidence: vec![webprobe_support::issues::ScanEvidence::new(
                b"GET /?q=' HTTP/1.1\r\n\r\n",
                Some(&b"HTTP/1.1 500\r\n\r\n"[..]),
            )],
            ..Default::default()
        };
        let i2 = ProjectIssue::from_issue(&issue).to_issue();
        assert_eq!(
            (i2.id, i2.sev.as_str(), i2.type_id, i2.evidence.len()),
            (9, "high", 1_049_088, 1)
        );
        assert_eq!(&*i2.evidence[0].request, &*issue.evidence[0].request);
    }

    #[test]
    fn cookie_jar_round_trips_and_old_files_get_the_default_jar() {
        let mut jar = webprobe_session::cookie_jar::CookieJar::default();
        jar.set_cookie(
            "a.example.com",
            "/x/y",
            "sid=1; Domain=example.com; Path=/; Secure; Max-Age=100",
            1_000,
        );
        jar.set_cookie("a.example.com", "/x/y", "local=2", 1_000);
        jar.update_from.push("Intruder".into());
        let saved = ProjectCookieJar::from_jar(&jar);
        let json = serde_json::to_string(&saved).unwrap();
        let back: ProjectCookieJar = serde_json::from_str(&json).unwrap();
        assert_eq!(back.to_jar(), jar);
        // A session cookie writes no "expires" key.
        assert_eq!(json.matches("expires").count(), 1);
        // A project written before the jar existed has no such section.
        let old: ProjectData = serde_json::from_str(r#"{"version":1}"#).unwrap();
        assert!(old.cookie_jar.is_none());
    }

    #[test]
    fn the_audit_log_is_saved_and_restored_with_its_numbering() {
        // #1336 item 3: the Dashboard's Audit log goes into the project file
        // and comes back on open, and the next row numbers on from it.
        let shared = crate::net::Shared::new();
        let issue = |name: &str| webprobe_support::issues::ScanIssue {
            name: name.into(),
            host: "x.test".into(),
            path: "/a".into(),
            sev: "high".into(),
            confidence: "Certain".into(),
            ..Default::default()
        };
        crate::scan::audit_log_note_found(
            &shared,
            &[issue("SQL injection"), issue("XSS")],
            Some(4),
        );
        // #1336 item 4: a row's Comment is saved with it.
        assert!(crate::scan::audit_log_set_comment(
            &shared,
            2,
            "seen in the browser"
        ));
        let data = capture_engine(&shared);
        assert_eq!(data.audit_log.len(), 2);
        let json = serde_json::to_string(&data).unwrap();
        let back: ProjectData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.audit_log, data.audit_log);

        let other = crate::net::Shared::new();
        apply_engine_content(&other, &back);
        let rows = crate::scan::audit_log_rows(&other);
        assert_eq!(
            rows.iter()
                .map(|r| (r.n, r.issue.as_str(), r.task))
                .collect::<Vec<_>>(),
            [(1, "SQL injection", Some(4)), (2, "XSS", Some(4))]
        );
        assert_eq!(rows[0].comment, "");
        assert_eq!(rows[1].comment, "seen in the browser");
        // #1336 item 2: and the issue each row is about.
        assert_eq!(
            rows.iter().map(|r| r.issue_id).collect::<Vec<_>>(),
            crate::scan::audit_log_rows(&shared)
                .iter()
                .map(|r| r.issue_id)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            json.matches("\"comment\"").count(),
            1,
            "a row without a comment writes no comment key"
        );
        crate::scan::audit_log_note_found(&other, &[issue("Third")], None);
        assert_eq!(crate::scan::audit_log_rows(&other)[2].n, 3);

        // An older file has no key and opens with an empty log; an empty log
        // writes no key; a row with an action this build does not know is
        // skipped.
        let empty = serde_json::to_string(&capture_engine(&crate::net::Shared::new())).unwrap();
        assert!(!empty.contains("audit_log"));
        let mut odd = back.audit_log[0].clone();
        odd.action = "Removed issue".into();
        assert!(odd.to_entry().is_none());
    }

    #[test]
    fn issue_evidence_highlights_round_trip_and_old_evidence_loads_without_them() {
        let mut issue = webprobe_support::issues::ScanIssue {
            sev: "info".into(),
            name: "Manual".into(),
            host: "a".into(),
            path: "/".into(),
            confidence: "Certain".into(),
            ..Default::default()
        };
        issue.evidence = vec![
            webprobe_support::issues::ScanEvidence::new(
                b"GET /x HTTP/1.1",
                Some(b"HTTP/1.1 200 OK"),
            )
            .marked(&[(4, 6)], &[(9, 12)]),
            webprobe_support::issues::ScanEvidence::new(b"GET /y HTTP/1.1", None),
        ];
        let json = serde_json::to_string(&ProjectIssue::from_issue(&issue)).unwrap();
        let back: ProjectIssue = serde_json::from_str(&json).unwrap();
        let restored = back.to_issue();
        assert_eq!(restored.evidence[0].request_marks, [(4, 6)]);
        assert_eq!(restored.evidence[0].response_marks, [(9, 12)]);
        // Evidence without highlights writes no keys, so older readers and
        // older files are unaffected; a file without the keys loads with none.
        assert_eq!(json.matches("request_marks").count(), 1);
        let old = r#"{"request_b64":"R0VUIC8=","response_b64":null}"#;
        let ev: ProjectEvidence = serde_json::from_str(old).unwrap();
        assert!(ev.request_marks.is_empty() && ev.response_marks.is_empty());
    }

    #[test]
    fn issue_evidence_round_trips_and_old_issues_load_without_it() {
        let request = b"POST /upload HTTP/1.1\r\n\r\n\x00\xff\xfe binary".to_vec();
        let response = vec![b'H', b'T', 0x80, 0x00, b'\n'];
        let issue = ProjectIssue {
            id: 7,
            severity: "high".into(),
            name: "SQL injection".into(),
            host: "127.0.0.1".into(),
            path: "/item".into(),
            detail: "d".into(),
            false_positive: false,
            confidence: "Firm".into(),
            timestamp: 1,
            type_id: 1_049_088,
            evidence: vec![
                ProjectEvidence::encode(&request, Some(&response)),
                ProjectEvidence::encode(&request, None),
            ],
            ident: String::new(),
            insertion_point: "q parameter".into(),
        };
        let json = serde_json::to_string(&issue).unwrap();
        let back: ProjectIssue = serde_json::from_str(&json).unwrap();
        assert_eq!(back.type_id, 1_049_088);
        assert_eq!(back.insertion_point, "q parameter");
        assert_eq!(back.to_issue().insertion_point, "q parameter");
        assert_eq!(back.evidence.len(), 2);
        assert_eq!(
            back.evidence[0].decode(),
            Some((request.clone(), Some(response)))
        );
        assert_eq!(back.evidence[1].decode(), Some((request, None)));

        // A file written before evidence existed: both fields take defaults,
        // and an issue without evidence does not write the key at all.
        let old = r#"{"id":1,"severity":"low","name":"n","host":"h","path":"/","detail":""}"#;
        let old: ProjectIssue = serde_json::from_str(old).unwrap();
        assert_eq!((old.type_id, old.evidence.len()), (0, 0));
        assert!(!serde_json::to_string(&old).unwrap().contains("evidence"));
        assert!(old.insertion_point.is_empty());
        assert!(
            !serde_json::to_string(&old)
                .unwrap()
                .contains("insertion_point")
        );
        // Damaged base64 is skipped, not a panic.
        assert_eq!(
            ProjectEvidence {
                request_b64: "***".into(),
                response_b64: None,
                request_marks: Vec::new(),
                response_marks: Vec::new(),
            }
            .decode(),
            None
        );
    }

    #[test]
    fn binary_messages_round_trip_exactly() {
        let body: Vec<u8> = [
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".to_vec(),
            vec![0x89, b'P', b'N', b'G', 0xff, 0x00, 0xfe],
        ]
        .concat();
        let (text, b64) = encode_message(&body);
        assert!(b64.is_some(), "non-UTF-8 bytes are kept exactly");
        assert_eq!(decode_message(&text, b64.as_deref()), body);
        let (t2, none) = encode_message(b"GET / HTTP/1.1\r\n\r\n");
        assert!(none.is_none());
        assert_eq!(decode_message(&t2, None), b"GET / HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn a_copy_of_the_history_is_shared_until_one_side_changes_it() {
        let mut data = sample();
        let copy = data.clone();
        assert!(std::ptr::eq(&data.history[0], &copy.history[0]));
        data.history[0].note = Some("changed".into());
        assert_ne!(copy.history[0].note, data.history[0].note);
    }

    #[test]
    fn a_project_is_opened_with_one_copy_of_its_messages() {
        let path = temporary_project("one-copy");
        let mut data = sample();
        let body = "x".repeat(5000);
        data.history = (1..=3)
            .map(|id| ProjectHistory {
                id,
                request: format!("GET /{id} HTTP/1.1\r\n\r\n{body}").into(),
                response: Some(format!("HTTP/1.1 200 OK\r\n\r\n{id}{body}").into()),
                original_request: Some(format!("GET /was/{id} HTTP/1.1\r\n\r\n{body}").into()),
                ..data.history[0].clone()
            })
            .collect();
        save(&path, &data).unwrap();
        let loaded = load(&path).unwrap();
        let session = crate::net::Shared::in_memory();
        session.history.replace_with(prepare_history(&loaded));

        assert_eq!(loaded.history.ids(), [1, 2, 3]);
        for (read, saved) in loaded.history.iter().zip(&data.history) {
            assert_eq!(read.request, saved.request);
            assert_eq!(read.response, saved.response);
            assert_eq!(read.original_request, saved.original_request);
            assert_eq!(read.note, saved.note);
            // Written to the store as one record, not each message for itself,
            // and the session has that record.
            let place = |body: &webprobe_support::body::Body| body.stored_key().expect("stored");
            let (segment, at, len) = place(&read.request);
            let next = place(read.response.as_ref().unwrap());
            assert_eq!((next.0, next.1), (segment, at + len as u32));
            let entry = session.history.get(read.id).unwrap();
            assert!(entry.req_raw.same_place(&read.request));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn large_history_round_trips() {
        let path = temporary_project("large");
        let mut data = sample();
        data.history = (0..1000)
            .map(|i| ProjectHistory {
                item_uuid: Default::default(),
                id: i,
                timestamp: 1_760_000_000 + i,
                method: "GET".into(),
                host: format!("host{}.test", i % 17),
                port: 443,
                https: true,
                path: format!("/item/{i}"),
                status: "200".into(),
                request: format!("GET /item/{i} HTTP/1.1\r\nHost: h\r\n\r\n").into(),
                response: Some(format!("HTTP/1.1 200 OK\r\n\r\n{i}").into()),
                note: None,
                highlight: None,
                edited: false,
                ip: String::new(),
                listener_port: 0,
                original_request: None,
                original_response: None,
                timing: None,
                source: Default::default(),
                derived: None,
            })
            .collect();

        save(&path, &data).unwrap();
        let loaded = load(&path).unwrap();

        assert_eq!(loaded.history.len(), 1000);
        assert_eq!(loaded.history[0].id, 0);
        assert_eq!(loaded.history[999].path, "/item/999");
        assert_eq!(
            loaded.history[999].response.as_deref(),
            Some(&b"HTTP/1.1 200 OK\r\n\r\n999"[..])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_and_import_json_round_trip() {
        let data = sample();
        let text = export_json(&data).unwrap();
        assert!(text.starts_with(PROJECT_MAGIC));

        let loaded = import_json(&text).unwrap();
        assert_eq!(
            serde_json::to_value(&loaded).unwrap(),
            serde_json::to_value(&data).unwrap()
        );

        // Legacy text without a header is accepted too.
        let legacy = import_json("{\"version\":1,\"scope\":[]}").unwrap();
        assert!(legacy.scope.is_empty());
        assert_eq!(legacy.version, 1, "the format the text was written in");
    }

    #[test]
    fn load_rejects_oversized_project_before_mapping() {
        let path = temporary_project("oversized");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_PROJECT_FILE_BYTES + 1).unwrap();
        let err = match load(&path) {
            Ok(_) => panic!("oversized project was accepted"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("exceeds"), "{err}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn save_reports_rename_failure_and_keeps_existing_file() {
        let path = temporary_project("keep");
        save(&path, &sample()).unwrap();
        let original = std::fs::read(&path).unwrap();

        // A directory at the destination makes the rename fail; the existing
        // project bytes must be untouched and the destination unchanged.
        let blocked = temporary_project("keep-blocked");
        std::fs::create_dir(&blocked).unwrap();
        let err = match save(&blocked, &sample()) {
            Ok(()) => panic!("expected save to fail"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("replace"), "{err}");
        assert!(blocked.is_dir());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let _ = std::fs::remove_dir(&blocked);
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod engine_restore_tests {
    use super::*;

    #[test]
    fn what_waits_for_a_call_survives_save_and_load() {
        let session = webprobe_collab::oob::SavedSession {
            server: "oast.test".into(),
            correlation_id: "keptcid".into(),
            secret: "s".into(),
            private_key: "k".into(),
            created: webprobe_support::util::now_secs(),
        };
        let shared = crate::net::Shared::in_memory();
        shared.oob.keep(session);
        let issue = ProjectIssue {
            id: 1,
            severity: "high".into(),
            name: "SQL injection".into(),
            host: "h".into(),
            path: "/".into(),
            detail: "d".into(),
            false_positive: false,
            confidence: "Certain".into(),
            timestamp: 0,
            type_id: 0,
            evidence: Vec::new(),
            ident: String::new(),
            insertion_point: String::new(),
        };
        shared
            .oob
            .register("keptcid-one".into(), Some("DNS"), issue.to_issue());
        let data = capture_engine_over(&shared, ProjectData::default());
        assert_eq!(data.collaborator.server.as_deref(), Some("oast.test"));
        assert_eq!(data.collaborator.callbacks[0].waiting.len(), 1);

        // Settings from another file leave the project's sessions alone.
        let merged = apply_settings(&data, &ProjectData::default());
        assert_eq!(merged.collaborator.callbacks.len(), 1);

        let next = crate::net::Shared::in_memory();
        apply_engine_content(&next, &data);
        assert!(!next.oob.waits_for("keptcid"), "nothing is asked yet");
        assert_eq!(next.oob.take_up("keptcid"), 1);
        assert!(next.oob.waits_for("keptcid"));
    }
    use std::sync::atomic::Ordering;

    fn opened() -> ProjectData {
        let mut data = ProjectData {
            scope: vec![ProjectScope {
                enabled: true,
                include: true,
                pattern: "in.test".into(),
                is_regex: false,
            }],
            match_request: vec![ProjectRule {
                enabled: true,
                kind: "request".into(),
                match_text: "bob".into(),
                replacement: "alice".into(),
                comment: String::new(),
                is_regex: false,
                scope: "Request body".into(),
                script: None,
            }],
            repeaters: vec![ProjectRepeater {
                name: "kept".into(),
                host: "in.test".into(),
                port: 80,
                https: false,
                request: "GET / HTTP/1.1\r\nHost: in.test\r\n\r\n".into(),
                response: None,
                result_line: String::new(),
                response_b64: None,
                request_body_b64: None,
                history: Vec::new(),
                sni: None,
                made_by: None,
                options: None,
                text_tags: Vec::new(),
                ws: None,
            }],
            ..Default::default()
        };
        data.scanner.concurrency = Some(3);
        data.proxy.http1_keep_alive = false;
        data.history
            .push(ProjectHistory::from_entry(&crate::net::HistEntry {
                id: 7,
                method: "GET".into(),
                host: "in.test".into(),
                port: 80,
                path: "/old".into(),
                req_raw: b"GET /old HTTP/1.1\r\nHost: in.test\r\n\r\n"
                    .to_vec()
                    .into(),
                ..Default::default()
            }));
        data
    }

    /// Connection timeouts are saved in Burp's key names, and a file from
    /// before they were saved loads with Burp's defaults.
    #[test]
    fn hostname_resolution_overrides_are_saved_and_put_in_force() {
        let rows = vec![webprobe_support::dns::HostnameOverride {
            enabled: true,
            hostname: "saved.override.invalid".into(),
            ip_address: "192.0.2.9".into(),
        }];
        let data = ProjectData {
            hostname_resolution: rows.clone(),
            ..Default::default()
        };
        let json = serde_json::to_value(&data).unwrap();
        assert_eq!(json["hostname_resolution"][0]["ip_address"], "192.0.2.9");
        let back: ProjectData = serde_json::from_value(json).unwrap();
        assert_eq!(back.hostname_resolution, rows);
        // A project without any writes no key, and an older file loads.
        let none = serde_json::to_value(ProjectData::default()).unwrap();
        assert!(none.get("hostname_resolution").is_none());
        let settings = apply_settings(&ProjectData::default(), &back);
        assert_eq!(settings.hostname_resolution, rows);
    }

    #[test]
    fn opening_a_project_does_not_start_logging_traffic_to_its_files() {
        let mut logging = crate::traffic_log::TrafficLogging::default();
        logging.requests.all_tools = "/tmp/someone-elses-choice.log".into();
        let data = ProjectData {
            traffic_logging: Some(logging),
            ..Default::default()
        };
        let shared = crate::net::Shared::in_memory();
        apply_engine_settings(&shared, &data);
        assert!(crate::traffic_log::settings(&shared).is_empty());
    }

    #[test]
    fn connection_timeouts_are_saved_and_an_older_file_has_none() {
        let t = webprobe_support::dns::Timeouts {
            connect_timeout: 10_000,
            normal_timeout: 0,
            ..Default::default()
        };
        let data = ProjectData {
            connection_timeouts: Some(t),
            ..ProjectData::default()
        };
        let json = serde_json::to_value(&data).unwrap();
        assert_eq!(json["connection_timeouts"]["connect_timeout"], 10_000);
        let back: ProjectData = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back.connection_timeouts, Some(t));
        let mut older = json;
        older.as_object_mut().unwrap().remove("connection_timeouts");
        let back: ProjectData = serde_json::from_value(older).unwrap();
        assert_eq!(back.connection_timeouts, None);
        // "Load settings from project" carries them.
        let applied = apply_settings(&ProjectData::default(), &data);
        assert_eq!(applied.connection_timeouts, Some(t));
    }

    #[test]
    fn an_opened_project_gives_the_engine_its_settings_and_its_history() {
        let shared = crate::net::Shared::in_memory();
        let data = opened();
        apply_engine_settings(&shared, &data);
        apply_engine_content(&shared, &data);
        assert!(crate::net::in_scope(&shared, "http://in.test/a"));
        assert!(!crate::net::in_scope(&shared, "http://out.test/a"));
        assert_eq!(shared.scan_cfg.concurrency.load(Ordering::SeqCst), 3);
        assert!(!crate::scan_config::keep_alive(&shared));
        let rules = shared.mr.request.lock().clone();
        assert_eq!(rules.len(), 1);
        // The rule edits the body, as saved, not the headers.
        let sent =
            b"POST / HTTP/1.1\r\nHost: in.test\r\nX-Bob: bob\r\nContent-Length: 3\r\n\r\nbob";
        let out = String::from_utf8(rules.apply(sent)).unwrap_or_default();
        assert!(
            out.contains("X-Bob: bob\r\n") && out.ends_with("\r\n\r\nalice"),
            "{out}"
        );
        assert_eq!(shared.history.snapshot().len(), 1);
        // The next exchange does not reuse a restored id.
        assert_eq!(shared.ids.next_id.load(Ordering::SeqCst), 8);
    }

    /// UG-13: interim heads come back with their items from both file forms;
    /// those of a deleted item, and of the history before, do not.
    #[test]
    fn interim_responses_are_saved_with_their_history_items() {
        use crate::net::interim;
        let heads = b"HTTP/1.1 103 Early Hints\r\nX: \xff\r\n\r\n";
        let shared = crate::net::Shared::in_memory();
        apply_engine_content(&shared, &opened());
        interim::keep(&shared, 7, heads);
        interim::keep(&shared, 99, heads);
        let saved = capture_engine_over(&shared, opened());
        assert_eq!(saved.interim_responses, [ProjectInterim::new(7, heads)]);

        let dir = std::env::temp_dir().join(format!("wp-interim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["p.json", "p.wpdb"] {
            let path = dir.join(name);
            save(&path, &saved).unwrap();
            let fresh = crate::net::Shared::in_memory();
            interim::keep(&fresh, 5, heads);
            apply_engine_content(&fresh, &load(&path).unwrap());
            assert_eq!(
                interim::of_history(&fresh, 7).as_deref(),
                Some(&heads[..]),
                "{name}"
            );
            assert_eq!(interim::all(&fresh).len(), 1, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        // A project without any has no field for them.
        let plain = serde_json::to_string(&opened()).unwrap();
        assert!(!plain.contains("interim_responses"));
    }

    #[test]
    fn saving_after_a_headless_run_keeps_what_the_project_had() {
        let shared = crate::net::Shared::in_memory();
        let data = opened();
        apply_engine_settings(&shared, &data);
        apply_engine_content(&shared, &data);
        shared.history.push(crate::net::HistEntry {
            id: 8,
            method: "GET".into(),
            host: "in.test".into(),
            port: 80,
            path: "/new".into(),
            req_raw: b"GET /new HTTP/1.1\r\nHost: in.test\r\n\r\n"
                .to_vec()
                .into(),
            ..Default::default()
        });
        let saved = capture_engine_over(&shared, data);
        let paths: Vec<&str> = saved.history.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(paths, ["/old", "/new"]);
        assert_eq!(saved.scope.len(), 1);
        assert_eq!(saved.match_request.len(), 1);
        assert_eq!(saved.repeaters.len(), 1);
        assert_eq!(saved.scanner.concurrency, Some(3));
        assert!(!saved.proxy.http1_keep_alive);
    }

    /// A session without the desktop holds an opened project's tabs and
    /// Organizer, and its save keeps what only the desktop has of them.
    #[test]
    fn a_session_restores_and_saves_repeater_tabs_and_the_organizer() {
        let mut data = opened();
        let sent = ProjectRepeaterHistory {
            request: "GET /sent HTTP/1.1\r\n\r\n".into(),
            response: Some("HTTP/1.1 200 OK\r\n\r\n".into()),
            response_b64: None,
            status: "200".into(),
            request_body_b64: None,
        };
        data.repeaters[0].history = vec![sent];
        data.repeaters[0].sni = Some("front.test".into());
        data.repeaters[0].made_by = Some("Report helper".into());
        data.repeaters[0].text_tags = vec!["sign".into()];
        let mut socket = data.repeaters[0].clone();
        socket.name = "socket".into();
        socket.history.clear();
        socket.ws = Some(ProjectWsTab {
            host: "in.test".into(),
            port: 80,
            tls: false,
            handshake: "GET /ws HTTP/1.1\r\n\r\n".into(),
        });
        data.repeaters.insert(0, socket);
        data.repeater_groups = vec![ProjectRepeaterGroup {
            name: "both".into(),
            colour: 2,
            tabs: vec![0, 1],
        }];
        data.organizer_collections = vec![ProjectOrganizerCollection {
            id: 4,
            name: "mine".into(),
            description: "why".into(),
        }];
        data.organizer = vec![ProjectOrganizerItem {
            id: 9,
            timestamp: 5,
            title: "kept".into(),
            host: String::new(),
            path: String::new(),
            request: "GET /kept HTTP/1.1\r\n\r\n".into(),
            response: Some(String::new()),
            request_b64: None,
            response_b64: None,
            comment: "note".into(),
            collection: 4,
            status: "DONE".into(),
            highlight: Some(1),
            service_host: "in.test".into(),
            service_port: 80,
            service_https: false,
            tool: "Proxy".into(),
        }];
        let shared = crate::net::Shared::in_memory();
        apply_engine_content(&shared, &data);
        assert_eq!(shared.repeaters.lock().len(), 1);
        let json = |data: &ProjectData| {
            let value = serde_json::to_value(data).unwrap();
            [
                "repeaters",
                "repeater_groups",
                "organizer",
                "organizer_collections",
            ]
            .map(|key| value[key].clone())
        };
        assert_eq!(
            json(&capture_engine_over(&shared, data.clone())),
            json(&data)
        );

        // What the run adds is saved after them, under ids of its own.
        let id = shared
            .organizer()
            .lock()
            .add("new", "", "GET / HTTP/1.1", "", 6);
        assert_eq!(id, 10);
        // #1878: a message that is not text is saved with its bytes.
        let binary = b"POST /b HTTP/1.1\r\n\r\n\xff\xfe";
        let item = {
            let slot = shared.organizer();
            let mut organizer = slot.lock();
            let id = organizer.add_exchange("binary", "", binary, binary, 7, ("h", 80, false));
            let item = organizer.get(id).unwrap().clone();
            organizer.remove(id);
            item
        };
        let saved = serde_json::to_string(&saved_organizer_item(&item)).unwrap();
        let read: ProjectOrganizerItem = serde_json::from_str(&saved).unwrap();
        assert_eq!(session_organizer_item(&read), item);
        assert_eq!(read.request_bytes(), binary);
        assert_eq!(read.response_bytes().as_deref(), Some(&binary[..]));
        let mut tab = data.repeaters[1].clone();
        tab.name = "new".into();
        session_tools::add(&shared, &[tab], &[]);
        let saved = capture_engine_over(&shared, data.clone());
        let names: Vec<&str> = saved.repeaters.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["socket", "kept", "new"]);
        assert_eq!(saved.organizer.len(), 2);

        // A deleted tab leaves its group, and the others keep their places.
        shared.repeaters.lock().remove(0);
        let saved = capture_engine_over(&shared, data);
        let names: Vec<&str> = saved.repeaters.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["new", "socket"]);
        assert_eq!(saved.repeater_groups[0].tabs, [1]);
    }

    /// #642 review: a headless save writes the id in force, so an older
    /// file opened headless gets its migrated id and a saved one stays.
    #[test]
    fn a_headless_save_writes_the_project_id() {
        let shared = crate::net::Shared::in_memory();
        let data = opened();
        assert!(data.project_id.is_empty(), "an older file");
        let id = crate::ext_calls::open_project_identity(&shared, "/p/site.json", Some(""));
        assert_eq!(capture_engine_over(&shared, data.clone()).project_id, id);
        let saved = "0f1e2d3c-4b5a-4968-8776-655443322110";
        crate::ext_calls::open_project_identity(&shared, "/p/site.json", Some(saved));
        assert_eq!(capture_engine_over(&shared, data).project_id, saved);
    }

    /// A headless save keeps the network settings the run used, which a
    /// config file may have set with no project open.
    #[test]
    fn capture_engine_over_keeps_the_network_settings_in_force() {
        let shared = crate::net::Shared::in_memory();
        assert!(
            capture_engine_over(&shared, ProjectData::default())
                .platform_authentication
                .is_none()
        );
        let auth = crate::net::platform_auth::PlatformAuth {
            do_platform_authentication: false,
            ..Default::default()
        };
        crate::net::platform_auth::set(&shared, auth.clone());
        let negotiation = webprobe_support::tls::TlsNegotiation {
            disable_ssl_session_resume: true,
            ..Default::default()
        };
        crate::net::set_tls_negotiation(&shared, negotiation.clone()).unwrap();
        let saved = capture_engine_over(&shared, ProjectData::default());
        assert_eq!(saved.platform_authentication, Some(auth));
        assert_eq!(saved.tls_negotiation, Some(negotiation));
    }

    /// #698 a: a headless save follows the desktop's key rule (#571):
    /// without the opt-in no private key goes into the file, not even a
    /// legacy cleartext one; with it the key is kept.
    #[test]
    fn capture_engine_over_strips_keys_without_the_opt_in() {
        let shared = crate::net::Shared::in_memory();
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        let mut base = ProjectData::default();
        base.proxy.client_certificates = vec![ProjectClientCertificate {
            host: "h.test".into(),
            certificate_pem: format!("{cert_pem}{key_pem}"),
            key_pem: key_pem.clone(),
            cert_path: "/c/cert.pem".into(),
            key_path: "/k/key.pem".into(),
            key_keychain: String::new(),
        }];
        let saved = capture_engine_over(&shared, base.clone());
        let entry = &saved.proxy.client_certificates[0];
        assert!(entry.key_pem.is_empty(), "key saved without the opt-in");
        assert!(!has_private_key(&entry.certificate_pem));
        assert!(entry.certificate_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(entry.cert_path, "/c/cert.pem");
        assert_eq!(entry.key_path, "/k/key.pem");
        let mut opted = base.clone();
        opted.proxy.embed_client_keys = true;
        let saved = capture_engine_over(&shared, opted);
        let entry = &saved.proxy.client_certificates[0];
        assert_eq!(entry.key_pem, key_pem);
        assert!(has_private_key(&entry.certificate_pem));
    }
}

#[cfg(test)]
mod rule_scope_tests {
    use super::*;
    use webprobe_analysis::rules::{MrRule, MrScope};

    fn advanced_entry(include: bool, protocol: &str, host: &str) -> ProjectAdvancedScope {
        ProjectAdvancedScope {
            enabled: true,
            include,
            protocol: protocol.into(),
            host: host.into(),
            port: String::new(),
            file: String::new(),
        }
    }

    #[test]
    fn an_unknown_protocol_key_does_not_widen_the_scope() {
        use crate::net::ScopeRules;
        // Only include, "htps": nothing is in scope (not everything).
        let only = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced_entry(true, "htps", "").to_rule()],
            true,
        );
        assert!(!only.in_scope("https://other.test/"));
        assert!(!only.in_scope("http://other.test/"));
        // A valid include plus an exclude with a bad key: the exclude still
        // excludes.
        let both = ScopeRules::with_advanced(
            Vec::new(),
            vec![
                advanced_entry(true, "any", "").to_rule(),
                advanced_entry(false, "htps", "^bad\\.test$").to_rule(),
            ],
            true,
        );
        assert!(both.in_scope("https://other.test/"));
        assert!(!both.in_scope("https://bad.test/"));
        assert!(!both.in_scope("http://bad.test/"));
        assert!(advanced_entry(true, "htps", "").to_rule().enabled);
    }

    #[test]
    fn every_rule_type_survives_a_save_and_load() {
        for scope in MrScope::ALL {
            let kind = if scope.is_request() {
                "request"
            } else {
                "response"
            };
            let rule = MrRule {
                match_: "a".into(),
                replacement: "b".into(),
                ..MrRule::new(scope)
            };
            let saved = ProjectRule::from_rule(kind, &rule);
            let text = serde_json::to_string(&saved).unwrap_or_default();
            let back: ProjectRule = serde_json::from_str(&text).unwrap_or_else(|_| saved.clone());
            assert_eq!(back.to_rule(), rule, "{}", scope.label());
        }
    }

    #[test]
    fn a_rule_from_an_older_file_is_a_header_rule() {
        let old = r#"{"enabled":true,"kind":"response","match_text":"a","replacement":"b","comment":"","is_regex":false}"#;
        let rule: ProjectRule = serde_json::from_str(old).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rule.to_rule().scope, MrScope::ResponseHeader);
    }

    #[test]
    fn a_scope_of_the_other_side_falls_back() {
        let mut rule = ProjectRule::from_rule("request", &MrRule::new(MrScope::RequestBody));
        rule.scope = "Response body".into();
        assert_eq!(rule.to_rule().scope, MrScope::RequestHeader);
    }
}

#[cfg(test)]
mod intruder_settings_tests {
    use super::*;
    use crate::intruder_run::{AttackSettings, ExtractEnd, ExtractItem, ExtractStart};
    use webprobe_intruder::intruder::{NumberBase, PayloadSource};

    #[test]
    fn payload_types_and_attack_settings_survive_a_save_and_load() {
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 3;
        settings.pool.delay_enabled = true;
        settings.pool.delay_ms = 250;
        settings.retry.retries = 2;
        settings.grep_match.enabled = true;
        settings.grep_match.items = vec!["Welcome".into()];
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![ExtractItem {
            start: ExtractStart::After("token=".into()),
            end: ExtractEnd::Length(8),
            ..Default::default()
        }];
        settings.encoding.enabled = false;
        let sources = vec![
            PayloadSource::Numbers {
                random: false,
                from: "1".into(),
                to: "32".into(),
                step: "1".into(),
                how_many: 0,
                base: NumberBase::Hex,
                min_digits: 2,
                max_int_digits: 127,
                fraction_digits: 0,
                max_fraction_digits: 0,
            },
            PayloadSource::BruteForcer {
                charset: "ab".into(),
                min_len: 1,
                max_len: 2,
            },
        ];
        let data = ProjectData {
            intruder: ProjectIntruder {
                sources: sources.clone(),
                settings: Some(settings.clone()),
                extension_processors: vec!["proc".into()],
                update_host: Some(false),
                ..Default::default()
            },
            ..Default::default()
        };
        let text = export_json(&data).unwrap_or_else(|e| panic!("{e}"));
        let back = import_json(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back.intruder.sources, sources);
        assert_eq!(back.intruder.settings, Some(settings));
        assert_eq!(back.intruder.extension_processors, ["proc"]);
        assert_eq!(back.intruder.update_host, Some(false));
    }

    #[test]
    fn an_older_file_without_them_keeps_simple_lists_and_default_settings() {
        let old =
            r#"{"attack":"sniper","host":"","port":443,"base_request":"","payload_sets":["a"]}"#;
        let i: ProjectIntruder = serde_json::from_str(old).unwrap_or_else(|e| panic!("{e}"));
        assert!(i.sources.is_empty() && i.settings.is_none() && i.update_host.is_none());
        assert!(i.run_settings.is_none());
    }

    #[test]
    fn a_settings_block_missing_a_newer_field_still_loads() {
        let partial = r#"{"pool":{"max_concurrent":4}}"#;
        let s: AttackSettings = serde_json::from_str(partial).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.pool.max_concurrent, 4);
        assert_eq!(s.pool.delay_ms, AttackSettings::default().pool.delay_ms);
        assert_eq!(s.grep_match, AttackSettings::default().grep_match);
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[cfg(test)]
mod project_reset_tests {
    use super::*;

    fn changed() -> ProjectData {
        let mut data = ProjectData {
            scope_advanced_mode: true,
            repeater_options: Some(ProjectRepeaterOptions {
                update_cl: false,
                follow: 3,
                process_cookies: true,
                h2_alpn_override: true,
                h2_strip_connection: false,
                normalize_line_endings: false,
                enforce_protocol_in_redirections: true,
                reuse_h1: true,
                reuse_h2: false,
                unpack_responses: false,
            }),
            ..ProjectData::default()
        };
        data.proxy.ws_intercept_client = false;
        data.proxy.http1_keep_alive = true;
        data.appearance.palette = "dark".into();
        data
    }

    #[test]
    fn a_tool_reset_changes_only_that_tools_settings() {
        let out = with_project_reset(&changed(), ProjectReset::Target);
        assert!(!out.scope_advanced_mode);
        assert!(!out.proxy.ws_intercept_client);
        assert!(out.repeater_options.is_some());

        let out = with_project_reset(&changed(), ProjectReset::Proxy);
        assert!(out.proxy.ws_intercept_client);
        assert!(out.proxy.http1_keep_alive, "an HTTP setting stays");
        assert!(out.scope_advanced_mode);
        assert!(out.repeater_options.is_some());

        let out = with_project_reset(&changed(), ProjectReset::Repeater);
        assert!(out.repeater_options.is_none());
        assert!(out.scope_advanced_mode);

        let out = with_project_reset(&changed(), ProjectReset::Other);
        assert!(!out.proxy.http1_keep_alive);
        assert!(!out.proxy.ws_intercept_client);
        assert!(out.scope_advanced_mode);
    }

    #[test]
    fn resetting_all_project_settings_keeps_the_user_appearance() {
        let out = with_project_reset(&changed(), ProjectReset::All);
        assert!(!out.scope_advanced_mode);
        assert!(out.proxy.ws_intercept_client);
        assert!(!out.proxy.http1_keep_alive);
        assert!(out.repeater_options.is_none());
        assert_eq!(out.appearance.palette, "dark");
    }
}
